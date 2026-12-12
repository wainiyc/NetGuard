# -*- coding: utf-8 -*-
"""告警管理（FR-20 ~ FR-24）。

职责：
- 三级分级（高危 / 注意 / 提示），颜色与图标双编码
- 去重：同类型 + 同描述 30 分钟内只记一条、只推一次
- 升级：同一异常累计超过 5 次，级别上调一级，并在提示中注明累计次数
- 夜间策略：23:00 至 07:00 只推确定性攻击，其余次日汇总
- 误报标记：标为误报后自动加入白名单，同类问题不再重复告警
- 推送：同轮多条合并成一条，失败降级备用通道并标记未送达
"""
import json

from .. import util
from ..models import Finding, rule_name
from ..store.db import (LEVEL_HIGH, LEVEL_NOTICE, NOTIFY_BACKUP, NOTIFY_FAILED,
                        NOTIFY_PENDING, NOTIFY_SENT, NOTIFY_SKIPPED_DEDUP,
                        NOTIFY_SKIPPED_NIGHT)

MAX_LEVEL = LEVEL_HIGH


class AlertManager(object):
    """告警入库、去重、升级与推送。"""

    def __init__(self, cfg, store, sender=None, ai=None, logger=None):
        self.cfg = cfg
        self.store = store
        self.sender = sender
        self.ai = ai
        self.log = logger

    # -- 主流程 -----------------------------------------------------------
    def ingest(self, findings, ts=None):
        """把一轮 Finding 变成告警记录并决定推送。

        返回 {'created': [...], 'updated': [...], 'pushed': bool, 'skipped': [...]}
        """
        ts = ts or util.now_ts()
        window = util.safe_int(self.cfg.get("alerts.dedup_window_minutes", 30), 30) * 60
        escalate_after = util.safe_int(self.cfg.get("alerts.escalate_after_count", 5), 5)
        night_always = set(self.cfg.get("alerts.night_always_push", []) or [])
        is_night = util.in_night(ts)

        created = []
        updated = []
        skipped = []
        to_push = []

        for finding in findings:
            if self.store.is_suppressed(finding.rule_id, finding.target_key):
                skipped.append({"rule_id": finding.rule_id, "reason": "suppressed"})
                continue

            recent = self.store.find_recent_alert(
                finding.rule_id, finding.target_key, ts - window)
            if recent:
                new_count = recent["count"] + 1
                level = recent["level"]
                detail = finding.detail
                if new_count > escalate_after and level < MAX_LEVEL:
                    level = min(MAX_LEVEL, level + 1)
                    detail = (finding.detail + "\n\n累计出现 %d 次，级别已上调一级。"
                              % new_count)
                self.store.bump_alert(recent["id"], level, ts, title=finding.title, detail=detail)
                updated.append({"id": recent["id"], "count": new_count, "level": level})
                continue

            record = {
                "level": finding.level,
                "rule_id": finding.rule_id,
                "category": finding.category,
                "title": finding.title,
                "detail": finding.detail,
                "target_key": finding.target_key,
                "device_mac": finding.device_mac,
                "src_ip": finding.src_ip,
                "first_ts": ts,
                "last_ts": ts,
                "count": 1,
                "status": "new",
                "notify_status": NOTIFY_PENDING,
                "ai_json": "",
                "created_ts": ts,
            }
            alert_id = self.store.insert_alert(record)
            record["id"] = alert_id
            created.append(record)

            # AI 研判（FR-30）：只对高危与注意做，失败不影响告警（FR-33）
            if self.ai and finding.level >= LEVEL_NOTICE:
                try:
                    ai_result = self.ai.analyze_alert(record, finding)
                    if ai_result:
                        self.store.set_alert_ai(alert_id, ai_result)
                        record["ai"] = ai_result
                except Exception as exc:  # noqa: BLE001 研判失败不得中断告警
                    if self.log:
                        self.log.warning("AI 研判失败，已降级为纯规则结论：%s", exc)

            if is_night and finding.rule_id not in night_always:
                self.store.set_notify(alert_id, NOTIFY_SKIPPED_NIGHT)
                record["notify_status"] = NOTIFY_SKIPPED_NIGHT
                skipped.append({"id": alert_id, "reason": "night"})
                continue
            to_push.append(record)

        pushed = False
        push_error = ""
        if to_push and self.sender and self.sender.enabled:
            title = "NetGuard 监测告警（%d 条）" % len(to_push)
            text = self.sender.build_alert_text(to_push, keyword=self.sender.keyword)
            ok, channel, err = self.sender.send(title, text)
            pushed = ok
            push_error = err
            for record in to_push:
                status = NOTIFY_SENT if channel == "primary" else (
                    NOTIFY_BACKUP if channel == "backup" else NOTIFY_FAILED)
                self.store.set_notify(record["id"], status)
                record["notify_status"] = status
        elif to_push:
            # 未配置推送通道：留在库里，看板可见，不算失败
            for record in to_push:
                self.store.set_notify(record["id"], NOTIFY_PENDING)

        return {
            "created": created,
            "updated": updated,
            "skipped": skipped,
            "pushed": pushed,
            "push_error": push_error,
            "to_push": to_push,
        }

    # -- 处置动作 ---------------------------------------------------------
    def mark_false_positive(self, alert_id, reason="用户标记误报"):
        """FR-24：标为误报 → 自动加白，同类问题不再重复告警。"""
        alert = self.store.get_alert(alert_id)
        if not alert:
            return None
        before = {"status": alert["status"]}
        self.store.set_alert_status(alert_id, "false_positive")
        self.store.add_suppression(alert["rule_id"], alert["target_key"], reason)
        device_trusted = False
        if alert.get("device_mac"):
            device = self.store.get_device(alert["device_mac"])
            if device and not device.get("trusted"):
                self.store.set_device_trust(alert["device_mac"], True)
                device_trusted = True
        audit_id = self.store.add_audit(
            "false_positive", str(alert_id),
            before=json.dumps(before, ensure_ascii=False),
            after=json.dumps({"status": "false_positive", "suppressed": True,
                              "device_trusted": device_trusted}, ensure_ascii=False),
        )
        return {"audit_id": audit_id, "device_trusted": device_trusted,
                "rule_id": alert["rule_id"], "target_key": alert["target_key"]}

    def undo_false_positive(self, audit_id):
        """撤销误报标记（10 秒内可撤销）。"""
        audit = self.store.get_audit(audit_id)
        if not audit or audit["undone"]:
            return False
        alert_id = util.safe_int(audit["target"], 0)
        alert = self.store.get_alert(alert_id) if alert_id else None
        if not alert:
            return False
        self.store.set_alert_status(alert_id, "new")
        self.store.remove_suppression(alert["rule_id"], alert["target_key"])
        self.store.mark_audit_undone(audit_id)
        return True

    def trust_device(self, mac, alias="", note=""):
        """FR-06：陌生设备一键加白并起别名，支持撤销。"""
        device = self.store.get_device(mac)
        if not device:
            return None
        before = {"trusted": device["trusted"], "alias": device["alias"], "note": device["note"]}
        self.store.set_device_trust(mac, True, alias=alias, note=note)
        self.store.remove_suppression("FR-02", mac)
        audit_id = self.store.add_audit(
            "trust_device", mac,
            before=json.dumps(before, ensure_ascii=False),
            after=json.dumps({"trusted": 1, "alias": alias, "note": note},
                             ensure_ascii=False),
        )
        return {"audit_id": audit_id, "mac": mac}

    def untrust_device(self, mac, audit_id=None):
        """撤销信任。"""
        device = self.store.get_device(mac)
        if not device:
            return False
        self.store.set_device_trust(mac, False, alias="", note="")
        if audit_id:
            self.store.mark_audit_undone(audit_id)
        else:
            self.store.add_audit("untrust_device", mac)
        return True

    # -- 汇总 -------------------------------------------------------------
    def night_deferred(self, since_ts, until_ts):
        """夜间被推迟的告警，供次日汇总（FR-23）。"""
        return self.store.query(
            "SELECT * FROM alerts WHERE notify_status=? AND last_ts>=? AND last_ts<? "
            "ORDER BY last_ts DESC",
            (NOTIFY_SKIPPED_NIGHT, since_ts, until_ts),
        )

    def unsent(self, limit=100):
        """未送达的告警，看板标记用。"""
        return self.store.query(
            "SELECT * FROM alerts WHERE notify_status IN (?,?) ORDER BY last_ts DESC LIMIT ?",
            (NOTIFY_FAILED, NOTIFY_PENDING, limit),
        )

    def summary(self, since_ts, until_ts):
        """按级别统计条数。"""
        out = {"high": 0, "notice": 0, "info": 0, "total": 0}
        for level, key in ((3, "high"), (2, "notice"), (1, "info")):
            count = self.store.count_alerts(since_ts, until_ts, level=level)
            out[key] = count
            out["total"] += count
        return out


def finding_from_alert(alert):
    """把库里的告警行还原成 Finding（日报与 AI 用）。"""
    return Finding(
        alert.get("rule_id", ""),
        alert.get("category", "system"),
        alert.get("level", 1),
        alert.get("title", ""),
        alert.get("detail", ""),
        target_key=alert.get("target_key", ""),
        device_mac=alert.get("device_mac", ""),
        src_ip=alert.get("src_ip", ""),
    )


def describe_rule(alert):
    return "%s（%s）" % (rule_name(alert.get("rule_id", "")), alert.get("rule_id", ""))
