# -*- coding: utf-8 -*-
"""每日日报（FR-31 / 第 6 章）。

规格：
- 推送时间：每天 07:30，时间可在设置中修改
- 数据范围：前一日 00:00 至 24:00 的聚合结果
- 数据内容：在线设备峰值、新增设备数、离线设备数、三级告警条数、
            流量峰值时段、站点异常前三条
- AI 内容：150 字以内的口语化总结、一条今日注意事项、针对异常设备的具体排查步骤
- 对比项：与上周同日对比，设备数或告警数明显变化时自动标出
- 长度控制：推送正文控制在 600 字以内，完整排查步骤存档在看板日报页
- 降级：AI 不可用时照发纯数据版，格式不变，仅去掉总结段落
- 存档：日报保留 180 天，可在看板按日期回看
"""
from datetime import datetime, timedelta

from .. import util
from ..models import rule_name

# 明显变化的判定阈值
DEVICE_DELTA_THRESHOLD = 3
ALERT_DELTA_THRESHOLD = 3


class DailyReport(object):
    """日报生成、推送与存档。"""

    def __init__(self, cfg, store, ai=None, sender=None, logger=None):
        self.cfg = cfg
        self.store = store
        self.ai = ai
        self.sender = sender
        self.log = logger

    # -- 数据 -------------------------------------------------------------
    def build(self, day=None):
        """生成某一天的日报数据。day 缺省为昨天。"""
        if day is None:
            day = util.day_str(util.now_ts() - 86400)
        start, end = util.parse_day_range(day)

        peak_online = self.store.device_peak(start, end)
        new_devices = self.store.query(
            "SELECT mac, ip, vendor, alias, is_random, first_seen FROM devices "
            "WHERE first_seen >= ? AND first_seen < ? ORDER BY first_seen",
            (start, end),
        )
        offline = self.store.query(
            "SELECT mac, ip, vendor, alias, last_seen FROM devices "
            "WHERE last_seen < ? ORDER BY last_seen DESC LIMIT 50",
            (end,),
        )
        alerts = {}
        for level, key in ((3, "high"), (2, "notice"), (1, "info")):
            alerts[key] = self.store.count_alerts(start, end, level=level)
        alerts["total"] = sum(alerts.values())

        traffic_peak = self.store.traffic_peak(start, end)

        site_rows = self.store.query(
            "SELECT rule_id, COUNT(*) AS n FROM site_hits WHERE ts>=? AND ts<? "
            "GROUP BY rule_id ORDER BY n DESC LIMIT 3",
            (start, end),
        )
        site_top3 = [{"rule_id": row["rule_id"], "name": rule_name(row["rule_id"]),
                      "count": row["n"]} for row in site_rows]

        night_deferred = self.store.query(
            "SELECT COUNT(*) AS n FROM alerts WHERE notify_status='skipped_night' "
            "AND last_ts>=? AND last_ts<?",
            (start, end),
        )
        night_count = night_deferred[0]["n"] if night_deferred else 0

        unknown_devices = self.store.query(
            "SELECT mac, ip, vendor, alias, is_random FROM devices "
            "WHERE trusted=0 AND last_seen >= ? AND last_seen < ? ORDER BY last_seen DESC",
            (start, end),
        )

        data = {
            "day": day,
            "range": [util.fmt_ts(start), util.fmt_ts(end)],
            "peak_online": peak_online,
            "new_device_count": len(new_devices),
            "new_devices": new_devices[:20],
            "offline_count": len(offline),
            "offline_devices": offline[:20],
            "alerts": alerts,
            "traffic_peak": {
                "hour": traffic_peak["hour"] if traffic_peak else "",
                "bytes": traffic_peak["bytes_total"] if traffic_peak else 0,
            },
            "site_top3": site_top3,
            "night_deferred": night_count,
            "unknown_devices": unknown_devices[:20],
        }

        compare = self._compare(day, peak_online, alerts["total"])
        payload = {
            "day": day,
            "data": data,
            "compare": compare,
            "ai": None,
            "generated_ts": util.now_ts(),
        }

        # AI 段落（失败即降级，不影响数据版）
        if self.ai and self.ai.enabled:
            try:
                ai_result = self.ai.summarize_daily({
                    "日期": day,
                    "在线设备峰值": peak_online,
                    "新增设备数": len(new_devices),
                    "离线设备数": len(offline),
                    "告警": alerts,
                    "流量峰值": data["traffic_peak"],
                    "站点异常前三条": site_top3,
                    "陌生设备": [{"IP": d["ip"], "厂商": d["vendor"]} for d in unknown_devices[:10]],
                    "夜间推迟告警数": night_count,
                })
                if ai_result:
                    payload["ai"] = ai_result
            except Exception as exc:  # noqa: BLE001
                if self.log:
                    self.log.warning("日报 AI 段落生成失败，改发纯数据版：%s", exc)

        self.store.save_report(day, payload, pushed=0)
        return payload

    def _compare(self, day, peak_online, alert_total):
        """与上周同日对比，明显变化时标出。"""
        try:
            target = datetime.strptime(day, "%Y-%m-%d") - timedelta(days=7)
        except ValueError:
            return {"available": False}
        last_day = target.strftime("%Y-%m-%d")
        record = self.store.get_report(last_day)
        if not record:
            return {"available": False, "last_week_day": last_day}
        last = record.get("payload", {}) or {}
        last_data = last.get("data", {}) or {}
        last_peak = util.safe_int(last_data.get("peak_online", 0), 0)
        last_alerts = util.safe_int((last_data.get("alerts") or {}).get("total", 0), 0)

        device_delta = peak_online - last_peak
        alert_delta = alert_total - last_alerts
        notes = []
        if abs(device_delta) >= DEVICE_DELTA_THRESHOLD:
            notes.append("设备数比上周同日%s %d 台" % (
                "多" if device_delta > 0 else "少", abs(device_delta)))
        if abs(alert_delta) >= ALERT_DELTA_THRESHOLD:
            notes.append("告警数比上周同日%s %d 条" % (
                "多" if alert_delta > 0 else "少", abs(alert_delta)))
        return {
            "available": True,
            "last_week_day": last_day,
            "last_week_peak_online": last_peak,
            "last_week_alerts": last_alerts,
            "device_delta": device_delta,
            "alert_delta": alert_delta,
            "flagged": bool(notes),
            "notes": notes,
        }

    # -- 文案 -------------------------------------------------------------
    def render_push_text(self, payload):
        """推送正文：Markdown + 表情分层排版，控制在配置的字数以内。"""
        data = payload["data"]
        alerts = data["alerts"]
        high = alerts.get("high", 0)
        notice = alerts.get("notice", 0)
        info = alerts.get("info", 0)
        verdict = ("🚨 **有高危告警，今天优先处理**" if high else
                   "⚠️ **有需要注意的变化**" if notice else
                   "✅ **昨天一切正常，家里网络很安稳**")

        lines = [
            "## 📊 NetGuard 日报 · %s" % payload["day"],
            "",
            verdict,
            "",
            "---",
            "",
            "### 📈 关键数据",
            "- 🖥️ 在线设备峰值：**%d** 台" % data["peak_online"],
            "- 🆕 新增 **%d** 台 ／ 📴 离线 **%d** 台" % (
                data["new_device_count"], data["offline_count"]),
            "- 🔔 告警：🔴 高危 %d ／ 🟡 注意 %d ／ 🟢 提示 %d" % (
                high, notice, info),
        ]
        peak = data.get("traffic_peak") or {}
        if peak.get("hour"):
            lines.append("- 🌊 流量峰值：%s（%s）" % (
                peak["hour"][-5:], util.human_bytes(peak.get("bytes", 0))))
        if data.get("site_top3"):
            lines.append("- 🌐 站点异常：" + "、".join(
                "%s %d 次" % (item["name"], item["count"])
                for item in data["site_top3"]))
        if data.get("night_deferred"):
            lines.append("- 🌙 夜间推迟告警 %d 条，已并入本日报" % data["night_deferred"])

        compare = payload.get("compare") or {}
        if compare.get("flagged"):
            lines.extend(["", "📅 **对比上周同日**",
                          "> " + "；".join(compare.get("notes", []))])

        ai = payload.get("ai") or {}
        if ai.get("summary"):
            lines.extend([
                "", "---", "", "### 🤖 AI 今日提醒",
                util.truncate(str(ai["summary"]), 150),
            ])
        if ai.get("notice"):
            lines.append("📌 注意：%s" % util.truncate(str(ai["notice"]), 60))
        lines.extend([
            "", "---", "",
            "📊 看板：[打开 NetGuard](http://<本机内网IP>:%s)" %
            self.cfg.get("web.port", 8765),
        ])
        text = "\n".join(lines)
        limit = util.safe_int(self.cfg.get("report.push_max_chars", 600), 600)
        return util.truncate(text, limit)

    # -- 推送 -------------------------------------------------------------
    def generate_and_push(self, day=None):
        """生成并推送。返回 {'payload','text','pushed','error'}。"""
        payload = self.build(day)
        text = self.render_push_text(payload)
        pushed = False
        error = ""
        channel = "none"
        if self.sender and self.sender.enabled:
            title = "NetGuard 日报 %s" % payload["day"]
            ok, channel, error = self.sender.send(title, text)
            pushed = ok
        else:
            error = "钉钉推送未启用或未配置 webhook，日报仅存档到看板"
        self.store.save_report(payload["day"], payload, pushed=1 if pushed else 0)
        return {"payload": payload, "text": text, "pushed": pushed,
                "error": error, "channel": channel}

    # -- 存档 -------------------------------------------------------------
    def list_days(self, limit=60):
        return self.store.list_reports(limit)

    def get(self, day):
        record = self.store.get_report(day)
        if not record:
            return None
        return record["payload"]

    def retention_days(self):
        return util.safe_int(self.cfg.get("report.retention_days", 180), 180)
