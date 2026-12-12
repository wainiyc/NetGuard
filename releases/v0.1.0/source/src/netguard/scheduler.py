# -*- coding: utf-8 -*-
"""主循环调度（3.2 部署方式 / 8 非功能需求 / FR-29 断线补偿）。

铁律：
- 进程启动后立即补跑一轮完整检测，并记录本次中断时长；
- 中断超过 5 分钟时，看板顶部标黄提示"监控曾中断 x 分钟，该时段可能漏报"；
- 单轮异常不中断循环，出错跳过并记录；
- 内存不增长：不在内存里累积历史，每轮只保留最新快照。
"""
import json
import os
import threading
import time
import traceback

from . import metrics, util
from .ai import DeepSeekAnalyzer
from .alerts import AlertManager, DingTalkSender
from .collectors.host import HostCollector
from .collectors.lan import LanCollector
from .collectors.site import SiteCollector
from .models import Finding
from .report.daily import DailyReport
from .store.db import LEVEL_NOTICE, Store

OUTAGE_THRESHOLD_SECONDS = 300  # 5 分钟


class Engine(object):
    """把配置、存储、采集器、告警、日报串起来的执行引擎。"""

    def __init__(self, cfg, logger=None):
        self.cfg = cfg
        self.log = logger
        self.store = Store(cfg.db_path)
        self.sender = DingTalkSender(cfg, logger)
        self.ai = DeepSeekAnalyzer(cfg, self.store, logger)
        self.alerts = AlertManager(cfg, self.store, self.sender, self.ai, logger)
        self.lan = LanCollector(cfg, self.store, logger)
        self.host = HostCollector(cfg, self.store, logger)
        self.site = SiteCollector(cfg, self.store, logger)
        self.report = DailyReport(cfg, self.store, self.ai, self.sender, logger)
        self._lock = threading.Lock()
        self.last_snapshot = {}
        self._stop = threading.Event()
        self._profile_lock = threading.Lock()

    # -- 快照 -------------------------------------------------------------
    @property
    def snapshot_path(self):
        return os.path.join(self.cfg.data_dir, "snapshot.json")

    def _write_snapshot(self, snapshot):
        try:
            util.save_json(self.snapshot_path, snapshot)
        except OSError:
            pass
        self.last_snapshot = snapshot

    def read_snapshot(self):
        if self.last_snapshot:
            return self.last_snapshot
        return util.load_json(self.snapshot_path, default={}) or {}

    # -- 单轮 -------------------------------------------------------------
    def run_once(self, ts=None):
        """执行一轮完整检测。返回本轮快照。"""
        ts = ts or util.now_ts()
        started = time.time()
        all_findings = []

        lan_snapshot = {"findings": [], "devices": [], "online_count": 0,
                        "unknown_count": 0, "random_mac_count": 0, "traffic_delta": 0}
        host_snapshot = {"findings": [], "ports": [], "new_ports": [], "enabled": False}
        site_snapshot = {"findings": [], "files": [], "lines_read": 0, "hits": 0,
                         "enabled": False}

        # 三域互相独立：任一域出错不影响其它域（8 稳定性）
        for name, collector, target in (
                ("局域网", self.lan, lan_snapshot),
                ("主机", self.host, host_snapshot),
                ("站点", self.site, site_snapshot)):
            try:
                findings, snapshot = collector.collect(ts)
                snapshot["findings"] = findings
                target.update(snapshot)
                all_findings.extend(findings)
            except Exception as exc:  # noqa: BLE001
                if self.log:
                    self.log.error("%s域采集异常：%s\n%s", name, exc, traceback.format_exc())
                err = Finding(
                    "SYS-ERROR", "system", LEVEL_NOTICE,
                    "%s域采集异常" % name,
                    "错误：%s\n本轮该域跳过，其它域照常。"
                    "若反复出现请看 logs/ 下的日志。" % exc,
                    target_key="collector-error-" + name,
                )
                target.setdefault("findings", []).append(err)
                target["error"] = str(exc)
                all_findings.append(err)

        # 站点高危命中数（安全评分用）
        site_snapshot["high_hits"] = len([
            f for f in site_snapshot.get("findings", [])
            if f.rule_id in ("FR-15", "FR-16")])
        lan_snapshot["traffic_surge"] = any(
            f.rule_id == "FR-05" for f in lan_snapshot.get("findings", []))

        gateway = self.store.get_gateway() or {}
        lan_snapshot["gateway_current_mac"] = gateway.get("current_mac", "")
        lan_snapshot["gateway_baseline"] = gateway.get("baseline_mac", "")
        lan_snapshot["gateway_ip"] = gateway.get("gateway_ip", "") or lan_snapshot.get("gateway_ip", "")

        # 在线设备峰值按小时记录
        try:
            self.store.add_device_sample(util.hour_key(ts), lan_snapshot.get("online_count", 0))
        except Exception:  # noqa: BLE001
            pass

        # 告警入库与推送
        ingest_result = {"created": [], "updated": [], "pushed": False}
        try:
            ingest_result = self.alerts.ingest(all_findings, ts)
        except Exception as exc:  # noqa: BLE001
            if self.log:
                self.log.error("告警入库异常：%s", exc)

        elapsed_ms = int((time.time() - started) * 1000)
        self.store.set_state("last_run_ts", ts)
        self.store.set_state("last_run_ms", elapsed_ms)
        self.store.set_state("last_run_ok", 1)

        snapshot = {
            "ts": ts,
            "elapsed_ms": elapsed_ms,
            "lan": _serialize(lan_snapshot),
            "host": _serialize(host_snapshot),
            "site": _serialize(site_snapshot),
            "ingest": {
                "created": len(ingest_result.get("created", [])),
                "updated": len(ingest_result.get("updated", [])),
                "pushed": ingest_result.get("pushed", False),
                "push_error": ingest_result.get("push_error", ""),
            },
            "overview": _safe_overview(self.store, lan_snapshot, host_snapshot, site_snapshot, ts),
        }
        self._write_snapshot(snapshot)
        # 设备类型识别丢到后台线程：AI 慢/失败都不能拖住扫描与告警
        self.profile_devices_async()
        return snapshot

    # -- 设备类型识别 -----------------------------------------------------
    def profile_devices_async(self):
        """后台补识别新增或特征变化的设备；同一时刻只跑一个任务。"""
        if not self.ai.enabled or not self.cfg.get("ai.device_profile_enabled", True):
            return False
        if not self._profile_lock.acquire(False):
            return False

        def worker():
            try:
                limit = util.safe_int(
                    self.cfg.get("ai.device_profile_per_round", 4), 4)
                devices = self.store.list_devices_for_profiling(max(1, min(20, limit)))
                for device in devices:
                    if self._stop.is_set():
                        break
                    try:
                        result = self.ai.profile_device(device)
                        if result:
                            self.store.set_device_ai_profile(
                                device["mac"], result["type"], result["reason"],
                                result["confidence"], result["fingerprint"])
                    except Exception as exc:  # noqa: BLE001 单台失败跳过
                        if self.log:
                            self.log.warning("设备 %s 类型识别失败：%s",
                                             device.get("mac"), exc)
            finally:
                self._profile_lock.release()

        threading.Thread(target=worker, name="netguard-device-profile", daemon=True).start()
        return True

    def profile_device_now(self, mac):
        """看板手动触发单台识别；同步返回结果，便于界面立即反馈。"""
        device = self.store.get_device(mac)
        if not device:
            return {"ok": False, "error": "找不到这台设备"}
        if not self.ai.enabled:
            return {"ok": False, "error": "AI 研判没有启用，请先到设置页配置 DeepSeek。"}
        # 先清掉旧结果，确保这次是重新推断而不是复用缓存
        self.store.clear_device_ai_profile(mac)
        result = self.ai.profile_device(device)
        if not result:
            return {"ok": False, "error": self.ai.last_error or "AI 没有返回可用结果"}
        self.store.set_device_ai_profile(
            mac, result["type"], result["reason"], result["confidence"],
            result["fingerprint"])
        return {"ok": True, "data": dict(device, **result)}

    # -- 断线补偿 ---------------------------------------------------------
    def compensate_outage(self):
        """启动时计算上次中断时长，超过 5 分钟则在看板标黄。"""
        now = util.now_ts()
        last_run = self.store.get_state_int("last_run_ts", 0)
        if not last_run:
            self.store.set_state("outage_banner", "")
            self.store.set_state("outage_seconds", 0)
            return {"first_run": True, "outage_seconds": 0, "banner": ""}

        outage = max(0, now - last_run)
        banner = ""
        if outage > OUTAGE_THRESHOLD_SECONDS:
            minutes = max(1, outage // 60)
            banner = "监控曾中断 %d 分钟，该时段可能漏报" % minutes
            try:
                self.alerts.ingest([Finding(
                    "SYS-OUTAGE", "system", LEVEL_NOTICE,
                    "监控曾中断 %d 分钟" % minutes,
                    "上次正常检测：%s\n本次启动：%s\n中断时长：%d 秒\n"
                    "该时段可能漏报，请结合路由器日志确认。" % (
                        util.fmt_ts(last_run), util.fmt_ts(now), outage),
                    target_key="outage-%s" % util.day_str(now),
                )], now)
            except Exception:  # noqa: BLE001
                pass
        self.store.set_state("outage_banner", banner)
        self.store.set_state("outage_seconds", outage)
        self.store.set_state("started_at", now)
        return {"first_run": False, "outage_seconds": outage, "banner": banner}

    # -- 每日任务 ---------------------------------------------------------
    def daily_tasks(self, ts=None):
        """日报与留存清理。到点执行一次。"""
        ts = ts or util.now_ts()
        result = {"report": None, "purged": False}

        report_time = self.cfg.get("report.time", "07:30") or "07:30"
        try:
            hour, minute = [int(x) for x in report_time.split(":")[:2]]
        except (ValueError, TypeError):
            hour, minute = 7, 30
        moment = time.localtime(ts)
        if moment.tm_hour == hour and moment.tm_min == minute:
            key = "report-sent-" + util.day_str(ts)
            if self.store.get_state(key, "") != "1":
                try:
                    result["report"] = self.report.generate_and_push()
                    self.store.set_state(key, 1)
                except Exception as exc:  # noqa: BLE001
                    if self.log:
                        self.log.error("日报生成失败：%s", exc)

        # 留存清理：每天 03:10 做一次
        if moment.tm_hour == 3 and moment.tm_min == 10:
            key = "purge-" + util.day_str(ts)
            if self.store.get_state(key, "") != "1":
                try:
                    self.store.purge(
                        util.safe_int(self.cfg.get("alerts.retention_days", 180), 180),
                        util.safe_int(self.cfg.get("alerts.public_ip_mask_days", 30), 30),
                        util.safe_int(self.cfg.get("report.retention_days", 180), 180),
                    )
                    result["purged"] = True
                    self.store.set_state(key, 1)
                except Exception as exc:  # noqa: BLE001
                    if self.log:
                        self.log.error("留存清理失败：%s", exc)
        return result

    # -- 主循环 -----------------------------------------------------------
    def serve(self, with_web=False, web_server=None):
        """常驻运行。with_web=True 时在同进程内起看板。"""
        self.store.set_state("started_at", util.now_ts())
        outage = self.compensate_outage()
        if self.log:
            if outage.get("first_run"):
                self.log.info("首次启动，立即执行一轮完整检测")
            elif outage.get("banner"):
                self.log.warning("检测到监控中断：%s", outage["banner"])
            else:
                self.log.info("上次中断 %d 秒，未超过 5 分钟阈值", outage["outage_seconds"])

        # 启动后立即补跑一轮完整检测（3.2 断线补偿）
        try:
            self.run_once()
        except Exception as exc:  # noqa: BLE001
            if self.log:
                self.log.error("首轮检测异常：%s", exc)

        if web_server is not None:
            web_server.start()

        interval = max(10, util.safe_int(self.cfg.get("network.interval_seconds", 60), 60))
        if self.log:
            self.log.info("进入主循环，轮询间隔 %d 秒", interval)

        while not self._stop.is_set():
            loop_start = time.time()
            try:
                self.run_once()
                self.daily_tasks()
            except Exception as exc:  # noqa: BLE001 单轮异常不中断循环
                if self.log:
                    self.log.error("主循环异常（已跳过本轮）：%s\n%s", exc, traceback.format_exc())
            elapsed = time.time() - loop_start
            wait = max(1.0, interval - elapsed)
            self._stop.wait(wait)

        if web_server is not None:
            web_server.stop()
        self.store.close()

    def stop(self):
        self._stop.set()


def _serialize(snapshot):
    """把含 Finding 对象的快照转成可 JSON 化的结构。"""
    out = {}
    for key, value in snapshot.items():
        if key == "findings":
            out[key] = [f.to_dict() for f in value]
        else:
            out[key] = value
    return out


def _safe_overview(store, lan_snapshot, host_snapshot, site_snapshot, ts):
    try:
        return metrics.overview(store, lan_snapshot, host_snapshot, site_snapshot, ts)
    except Exception:  # noqa: BLE001
        return {}
