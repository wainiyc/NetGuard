# -*- coding: utf-8 -*-
"""钉钉机器人推送（FR-22）。

安全设置二选一：
- 自定义关键词：消息里必须包含关键词，不需要密钥；
- 加签：需要 secret，按钉钉规范计算 timestamp + HMAC-SHA256 签名。

发送失败自动降级到备用通道；两条都失败时返回失败，由调用方在看板标记未送达。
"""
import base64
import hashlib
import hmac
import json
import time
import urllib.parse
import urllib.request

from .. import util

# 级别 → 图标 + 文字（颜色与图标双编码，不单靠颜色区分）
LEVEL_BADGE = {
    3: "🔴 高危",
    2: "🟡 注意",
    1: "🟢 提示",
}

LEVEL_ICON = {3: "🔴", 2: "🟡", 1: "🟢"}


class DingTalkSender(object):
    """钉钉推送器。"""

    def __init__(self, cfg, logger=None):
        self.cfg = cfg
        self.log = logger

    # -- 配置 -------------------------------------------------------------
    @property
    def enabled(self):
        return bool(self.cfg.get("dingtalk.enabled", False)
                    and self.cfg.get("dingtalk.webhook", ""))

    @property
    def keyword(self):
        return self.cfg.get("dingtalk.keyword", "") or ""

    @property
    def secret(self):
        return self.cfg.get("dingtalk.secret", "") or ""

    @property
    def timeout(self):
        return util.safe_int(self.cfg.get("dingtalk.timeout_seconds", 8), 8)

    def _signed_url(self, webhook, secret):
        """按钉钉加签规范生成带签名的 URL。"""
        if not secret:
            return webhook
        timestamp = str(round(time.time() * 1000))
        string_to_sign = "%s\n%s" % (timestamp, secret)
        hmac_code = hmac.new(
            secret.encode("utf-8"),
            string_to_sign.encode("utf-8"),
            digestmod=hashlib.sha256,
        ).digest()
        sign = urllib.parse.quote_plus(base64.b64encode(hmac_code))
        sep = "&" if "?" in webhook else "?"
        return "%s%stimestamp=%s&sign=%s" % (webhook, sep, timestamp, sign)

    # -- 发送 -------------------------------------------------------------
    def _post(self, webhook, title, text, secret=""):
        url = self._signed_url(webhook, secret)
        payload = {
            "msgtype": "markdown",
            "markdown": {"title": title, "text": text},
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            url, data=body, headers={"Content-Type": "application/json; charset=utf-8"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except Exception as exc:  # 网络异常、超时、非 200
            return False, "请求失败：%s" % exc
        try:
            data = json.loads(raw)
        except ValueError:
            return False, "响应不是 JSON：%s" % util.truncate(raw, 120)
        if data.get("errcode") == 0:
            return True, ""
        return False, "钉钉返回 errcode=%s errmsg=%s" % (
            data.get("errcode"), data.get("errmsg"))

    def send(self, title, text):
        """发送一条消息。返回 (是否成功, 使用的通道, 错误信息)。

        通道取值：primary / backup / none
        """
        if not self.enabled:
            return False, "none", "钉钉推送未启用或未配置 webhook"

        # 自定义关键词校验：钉钉会拒收不含关键词的消息，这里提前兜底
        if self.keyword and self.keyword not in text and self.keyword not in title:
            title = "%s %s" % (self.keyword, title)
            text = "**%s**\n\n%s" % (self.keyword, text)

        ok, err = self._post(self.cfg.get("dingtalk.webhook", ""), title, text, self.secret)
        if ok:
            return True, "primary", ""

        backup = self.cfg.get("dingtalk.backup_webhook", "") or ""
        if backup:
            ok2, err2 = self._post(backup, title, text, "")
            if ok2:
                return True, "backup", "主通道失败：%s" % err
            return False, "none", "主通道：%s；备用通道：%s" % (err, err2)
        return False, "none", err

    # -- 文案 -------------------------------------------------------------
    @staticmethod
    def _ai_brief(alert):
        """从告警记录里取一句 AI 研判，失败则留空。"""
        raw = alert.get("ai")
        if not raw:
            return ""
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                return ""
        if not isinstance(raw, dict):
            return ""
        return util.truncate(str(raw.get("cause") or raw.get("risk") or ""), 60)

    def _dashboard_url(self):
        port = self.cfg.get("web.port", 8765)
        return "http://<本机内网IP>:%s" % port

    def build_alert_text(self, alerts, keyword=""):
        """把同轮多条告警合并成一条层次清晰、一屏能看完的 Markdown 消息。"""
        alerts = alerts or []
        levels = [util.safe_int(a.get("level"), 1) for a in alerts]
        if 3 in levels:
            verdict = "🚨 **有高危异常，建议立即处理**"
        elif 2 in levels:
            verdict = "⚠️ **有需要注意的异常，白天处理也来得及**"
        else:
            verdict = "✅ **本轮只有提示级事件，留意即可**"

        lines = [
            "## 🛡️ NetGuard 家庭网络告警",
            "",
            verdict,
            "",
            "---",
            "",
            "### 📋 本轮明细",
        ]
        for index, alert in enumerate(alerts[:8], 1):
            badge = LEVEL_BADGE.get(util.safe_int(alert.get("level"), 1), "🟢 提示")
            lines.append("%d. %s **%s**" % (index, badge, alert.get("title", "")))
            count = util.safe_int(alert.get("count"), 1)
            if count > 1:
                lines.append("   - 🔁 累计 %d 次" % count)
            brief = self._ai_brief(alert)
            if brief:
                lines.append("   - 🤖 AI 研判：%s" % brief)
        if len(alerts) > 8:
            lines.append("   - ➕ 另有 %d 条，详见看板" % (len(alerts) - 8))
        lines.extend([
            "",
            "---",
            "",
            "⏰ 检测时间：%s" % util.fmt_ts(util.now_ts()),
            "📊 打开看板：[NetGuard](%s)" % self._dashboard_url(),
        ])
        text = "\n".join(lines)
        if keyword and keyword not in text:
            text = "**%s**\n\n%s" % (keyword, text)
        return text

    def build_test_text(self):
        """设置页「发一条测试消息」使用的友好模板。"""
        return "\n".join([
            "## ✅ NetGuard 推送连通测试",
            "",
            "如果你在钉钉群里看到这条消息，说明推送通道已经配好了 🎉",
            "",
            "---",
            "",
            "🛡️ **监测范围**：局域网设备、Ubuntu 主机、宝塔站点",
            "🔔 **推送内容**：高危告警实时推送、每日 07:30 日报",
            "🤖 **AI 研判**：配置 DeepSeek 后会在这里附上简要分析",
            "",
            "⏰ 发送时间：%s" % util.fmt_ts(util.now_ts()),
        ])
