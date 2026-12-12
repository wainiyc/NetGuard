# -*- coding: utf-8 -*-
"""看板服务端（FR-25 ~ FR-29）。

- 六页看板：总览、设备、告警、日志检索、日报、设置，另加白名单管理
- 访问口令：首次访问设置口令，登录状态保持 30 天
- 数据可解释：每个指标带口径说明与一句用途
- 手机适配：窄屏切单列，表格转卡片（前端 CSS 负责）
- 断线标注：中断超过 5 分钟时顶部标黄

只用标准库 http.server，不引入任何第三方 Web 框架。
"""
import hmac
import hashlib
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .. import config as config_mod
from .. import metrics, util

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}

SESSION_COOKIE = "ng_session"

# 可以在看板里写入的密钥类配置。省略或空串 = 保持原值，null = 清除。
SECRET_FIELDS = (
    "dingtalk.webhook",
    "dingtalk.secret",
    "dingtalk.backup_webhook",
    "ai.api_key",
)


def _validate_secret(key, text):
    """返回问题描述；合法返回空串。"""
    if len(text) > 500:
        return "%s 太长了（超过 500 字符）" % key
    if key in ("dingtalk.webhook", "dingtalk.backup_webhook"):
        if not (text.startswith("http://") or text.startswith("https://")):
            return "钉钉 Webhook 必须以 http:// 或 https:// 开头"
        if "access_token=" not in text:
            return "钉钉 Webhook 里没有 access_token 参数，可能复制漏了"
    if key == "dingtalk.secret":
        if len(text) < 8:
            return "加签密钥太短，钉钉的加签密钥以 SEC 开头"
    if key == "ai.api_key":
        if " " in text:
            return "API Key 里不能有空格，检查是不是多复制了字符"
    return ""


def _as_bool(value):
    """把表单传来的开关值转成布尔，容忍字符串。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on", "开启")


class SessionStore(object):
    """口令会话：HMAC 签名的令牌，默认 30 天有效。"""

    def __init__(self, cfg):
        self.cfg = cfg
        self.secret_path = os.path.join(cfg.data_dir, "session_secret")
        self.secret = self._load_secret()
        self.days = util.safe_int(cfg.get("web.session_days", 30), 30)

    def _load_secret(self):
        text = util.read_text(self.secret_path)
        if text.strip():
            return text.strip().encode("utf-8")
        secret = secrets.token_hex(32)
        try:
            util.ensure_dir(os.path.dirname(self.secret_path))
            with open(self.secret_path, "w", encoding="utf-8") as fh:
                fh.write(secret)
            try:
                os.chmod(self.secret_path, 0o600)
            except OSError:
                pass
        except OSError:
            pass
        return secret.encode("utf-8")

    def issue(self):
        expiry = int(time.time()) + self.days * 86400
        nonce = secrets.token_hex(8)
        raw = "%d.%s" % (expiry, nonce)
        sig = hmac.new(self.secret, raw.encode("utf-8"), hashlib.sha256).hexdigest()
        return "%s.%s" % (raw, sig)

    def verify(self, token):
        if not token or token.count(".") != 2:
            return False
        expiry_str, nonce, sig = token.split(".")
        raw = "%s.%s" % (expiry_str, nonce)
        expect = hmac.new(self.secret, raw.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expect):
            return False
        try:
            return int(expiry_str) > int(time.time())
        except ValueError:
            return False


class WebContext(object):
    """服务端共享上下文。"""

    def __init__(self, engine):
        self.engine = engine
        self.cfg = engine.cfg
        self.store = engine.store
        self.sessions = SessionStore(engine.cfg)
        self.lock = threading.Lock()

    # -- 认证 -------------------------------------------------------------
    def password_configured(self):
        return bool(self.cfg.get("web.password_sha256", ""))

    def check_password(self, plain):
        return config_mod.verify_password(self.cfg, plain)

    def set_password(self, plain):
        self.cfg.set("web.password_sha256", config_mod.hash_password(plain))
        self.cfg.save()

    # -- 数据 -------------------------------------------------------------
    def snapshot(self):
        """快照里的设备补上 AI 类型字段，供总览的设备表标注。"""
        raw = self.engine.read_snapshot() or {}
        snap = dict(raw)
        lan = dict(raw.get("lan") or {})
        devices = [dict(d) for d in (lan.get("devices") or [])]
        if devices:
            profiles = {}
            for row in self.store.query(
                    "SELECT mac, ai_type, ai_type_reason, ai_type_confidence "
                    "FROM devices WHERE ai_type<>''"):
                profiles[row["mac"]] = row
            for device in devices:
                profile = profiles.get(device.get("mac"))
                if profile:
                    device.update(profile)
        lan["devices"] = devices
        snap["lan"] = lan
        return snap

    def overview(self):
        snap = self.snapshot()
        if snap.get("overview"):
            return snap["overview"]
        # 还没有快照（首次启动）时用库内数据兜底
        return metrics.overview(self.store, {"findings": []}, {"new_ports": []},
                                {"high_hits": 0}, util.now_ts())


class Handler(BaseHTTPRequestHandler):
    """HTTP 请求处理。"""

    server_version = "NetGuard"
    protocol_version = "HTTP/1.1"

    # -- 基础工具 ---------------------------------------------------------
    @property
    def ctx(self):
        return self.server.ctx

    def log_message(self, fmt, *args):  # noqa: A003 静默默认访问日志
        logger = getattr(self.server, "logger", None)
        if logger:
            logger.debug("%s - %s", self.address_string(), fmt % args)

    def _send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_error_json(self, message, status=400, hint=""):
        """错误态写清哪一步失败、可能原因、怎么处理，不只抛错误码。"""
        self._send_json({
            "ok": False,
            "error": message,
            "hint": hint or "请刷新页面重试；若反复出现请看 logs/ 下的日志。",
        }, status=status)

    def _send_file(self, path):
        try:
            with open(path, "rb") as fh:
                body = fh.read()
        except OSError:
            self._send_error_json("静态资源不存在：%s" % os.path.basename(path), 404)
            return
        ext = os.path.splitext(path)[1].lower()
        self.send_response(200)
        self.send_header("Content-Type", MIME.get(ext, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json(self):
        length = util.safe_int(self.headers.get("Content-Length", "0"), 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", "replace")
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def _cookies(self):
        raw = self.headers.get("Cookie", "") or ""
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                key, value = part.split("=", 1)
                out[key.strip()] = value.strip()
        return out

    def _authenticated(self):
        token = self._cookies().get(SESSION_COOKIE, "")
        return self.ctx.sessions.verify(token)

    # -- 路由 -------------------------------------------------------------
    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send_file(os.path.join(STATIC_DIR, "index.html"))
            return
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            safe = os.path.normpath(name).replace("\\", "/")
            if safe.startswith(".."):
                self._send_error_json("非法路径", 403)
                return
            self._send_file(os.path.join(STATIC_DIR, safe))
            return
        if path == "/api/health":
            self._send_json({"ok": True, "version": _version()})
            return
        if path == "/api/auth/status":
            self._send_json({
                "ok": True,
                "authenticated": self._authenticated(),
                "password_configured": self.ctx.password_configured(),
            })
            return

        if not self._authenticated():
            self._send_error_json("未登录或登录已过期", 401,
                                  "请重新输入访问口令。")
            return

        try:
            if path == "/api/overview":
                self._send_json({"ok": True, "data": self.ctx.overview(),
                                 "snapshot": self.ctx.snapshot()})
                return
            if path == "/api/devices":
                self._send_json({"ok": True, "data": self._devices(query)})
                return
            if path == "/api/alerts":
                self._send_json({"ok": True, "data": self._alerts(query)})
                return
            if path == "/api/logs":
                self._send_json({"ok": True, "data": self._logs(query)})
                return
            if path == "/api/reports":
                self._send_json({"ok": True, "data": self.ctx.engine.report.list_days(60)})
                return
            if path.startswith("/api/reports/"):
                day = path.rsplit("/", 1)[1]
                payload = self.ctx.engine.report.get(day)
                if not payload:
                    self._send_error_json("没有这一天的日报", 404,
                                          "日报每天 07:30 生成，只保留 180 天。")
                    return
                self._send_json({"ok": True, "data": payload})
                return
            if path == "/api/settings":
                self._send_json({"ok": True, "data": self._settings()})
                return
            if path == "/api/whitelist":
                self._send_json({"ok": True, "data": self._whitelist()})
                return
            if path == "/api/metrics":
                self._send_json({"ok": True, "data": metrics.METRICS})
                return
        except Exception as exc:  # noqa: BLE001
            self._send_error_json("读取数据失败：%s" % exc, 500)
            return

        self._send_error_json("接口不存在：%s" % path, 404)

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/login":
            self._handle_login()
            return
        if path == "/api/logout":
            self._send_json({"ok": True}, extra_headers={
                "Set-Cookie": "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
                              % SESSION_COOKIE})
            return

        if not self._authenticated():
            self._send_error_json("未登录或登录已过期", 401, "请重新输入访问口令。")
            return

        body = self._read_json()
        if body is None:
            self._send_error_json("请求体不是合法 JSON", 400)
            return

        try:
            if path == "/api/devices/trust":
                self._handle_trust(body)
                return
            if path == "/api/devices/untrust":
                self._handle_untrust(body)
                return
            if path == "/api/devices/profile":
                self._handle_device_profile(body)
                return
            if path == "/api/alerts/false-positive":
                self._handle_false_positive(body)
                return
            if path == "/api/undo":
                self._handle_undo(body)
                return
            if path == "/api/settings":
                self._handle_settings(body)
                return
            if path == "/api/settings/test-dingtalk":
                self._handle_test_dingtalk(body)
                return
            if path == "/api/settings/test-ai":
                self._handle_test_ai(body)
                return
            if path == "/api/scan":
                snapshot = self.ctx.engine.run_once()
                self._send_json({"ok": True, "data": snapshot})
                return
            if path == "/api/report/generate":
                result = self.ctx.engine.report.generate_and_push(body.get("day"))
                self._send_json({"ok": True, "data": result})
                return
        except Exception as exc:  # noqa: BLE001
            self._send_error_json("操作失败：%s" % exc, 500)
            return

        self._send_error_json("接口不存在：%s" % path, 404)

    # -- 登录 -------------------------------------------------------------
    def _handle_login(self):
        body = self._read_json()
        if body is None:
            self._send_error_json("请求体不是合法 JSON", 400)
            return
        password = str(body.get("password", ""))
        if not password:
            self._send_error_json("口令不能为空", 400, "请输入访问口令。")
            return

        if not self.ctx.password_configured():
            # 首次访问：设置口令（FR-26）
            if len(password) < 6:
                self._send_error_json("口令太短", 400,
                                      "首次设置口令请至少 6 位，避免访客连上 Wi-Fi 就能猜到。")
                return
            self.ctx.set_password(password)
            token = self.ctx.sessions.issue()
            self._send_json({"ok": True, "setup": True}, extra_headers={
                "Set-Cookie": "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                              % (SESSION_COOKIE, token, self.ctx.sessions.days * 86400)})
            return

        if not self.ctx.check_password(password):
            self._send_error_json("口令不对", 401,
                                  "请重新输入；如果忘了口令，删除 config/config.json 里的 "
                                  "web.password_sha256 后重新设置。")
            return
        token = self.ctx.sessions.issue()
        self._send_json({"ok": True}, extra_headers={
            "Set-Cookie": "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                          % (SESSION_COOKIE, token, self.ctx.sessions.days * 86400)})

    # -- 写操作 -----------------------------------------------------------
    def _handle_trust(self, body):
        mac = util.normalize_mac(body.get("mac", ""))
        if not mac:
            self._send_error_json("MAC 不合法", 400, "请从设备列表里点「信任」按钮。")
            return
        alias = str(body.get("alias", ""))[:40]
        note = str(body.get("note", ""))[:200]
        result = self.ctx.engine.alerts.trust_device(mac, alias, note)
        if not result:
            self._send_error_json("找不到这台设备", 404,
                                  "设备可能已经不在 ARP 表里，刷新页面再看。")
            return
        self._send_json({"ok": True, "data": result, "undo_seconds": 10})

    def _handle_device_profile(self, body):
        """手动触发一台设备的 AI 类型识别；失败给明确原因。"""
        mac = util.normalize_mac(body.get("mac", ""))
        if not mac:
            self._send_error_json("MAC 不合法", 400, "请从设备清单里点「AI 识别」。")
            return
        if not self.ctx.engine.ai.enabled:
            self._send_error_json("AI 研判没有启用", 400,
                                  "先到设置页填好 DeepSeek API Key 并打开开关。")
            return
        result = self.ctx.engine.profile_device_now(mac)
        if not result.get("ok"):
            self._send_error_json(result.get("error", "识别失败"), 502,
                                  "AI 接口超时或返回异常时不影响监测；稍后再试。")
            return
        self._send_json({"ok": True, "data": result["data"]})

    def _handle_untrust(self, body):
        mac = util.normalize_mac(body.get("mac", ""))
        if not mac:
            self._send_error_json("MAC 不合法", 400)
            return
        ok = self.ctx.engine.alerts.untrust_device(mac, body.get("audit_id"))
        self._send_json({"ok": True, "data": {"mac": mac, "ok": ok}})

    def _handle_false_positive(self, body):
        alert_id = util.safe_int(body.get("id"), 0)
        if not alert_id:
            self._send_error_json("缺少告警编号", 400)
            return
        result = self.ctx.engine.alerts.mark_false_positive(
            alert_id, str(body.get("reason", "用户标记误报"))[:200])
        if not result:
            self._send_error_json("找不到这条告警", 404)
            return
        self._send_json({"ok": True, "data": result, "undo_seconds": 10})

    def _handle_undo(self, body):
        audit_id = util.safe_int(body.get("audit_id"), 0)
        if not audit_id:
            self._send_error_json("缺少操作编号", 400)
            return
        audit = self.ctx.store.get_audit(audit_id)
        if not audit:
            self._send_error_json("没有这条操作记录", 404)
            return
        if util.now_ts() - audit["ts"] > 10:
            self._send_error_json("已经超过 10 秒，不能撤销", 400,
                                  "写操作只在 10 秒内可撤销。")
            return
        if audit["action"] == "trust_device":
            self.ctx.engine.alerts.untrust_device(audit["target"], audit_id)
        elif audit["action"] == "false_positive":
            self.ctx.engine.alerts.undo_false_positive(audit_id)
        else:
            self._send_error_json("这类操作不支持撤销", 400)
            return
        self._send_json({"ok": True})

    def _handle_settings(self, body):
        allowed = {
            "thresholds.traffic_surge_bytes": int,
            "thresholds.ssh_fail_count": int,
            "thresholds.site_404_count": int,
            "thresholds.site_login_fail_count": int,
            "thresholds.site_cc_requests": int,
            "thresholds.site_5xx_ratio": float,
            "thresholds.site_5xx_min_samples": int,
            "network.interval_seconds": int,
            "report.time": str,
            "alerts.dedup_window_minutes": int,
            "alerts.escalate_after_count": int,
            # 通道开关与非敏感项
            "dingtalk.enabled": bool,
            "dingtalk.keyword": str,
            "ai.enabled": bool,
            "ai.base_url": str,
            "ai.model": str,
            "ai.desensitize": bool,
            "ai.device_profile_enabled": bool,
            "ai.device_profile_per_round": int,
        }
        changed = []
        for key, caster in allowed.items():
            if key not in body:
                continue
            try:
                value = _as_bool(body[key]) if caster is bool else caster(body[key])
            except (TypeError, ValueError):
                self._send_error_json("配置项 %s 的值不合法" % key, 400)
                return
            if key == "report.time":
                parts = str(value).split(":")
                if len(parts) != 2 or not all(p.isdigit() for p in parts):
                    self._send_error_json("日报时间格式应为 HH:MM", 400)
                    return
            self.ctx.cfg.set(key, value)
            changed.append(key)

        # 密钥类：省略或空串表示保持原值，null 表示清除
        cleared = set()
        for key in SECRET_FIELDS:
            if key not in body:
                continue
            raw = body[key]
            if raw is None:
                self.ctx.cfg.set(key, "")
                changed.append(key)
                cleared.add(key)
                continue
            text = str(raw).strip()
            if not text:
                continue
            problem = _validate_secret(key, text)
            if problem:
                self._send_error_json(problem, 400,
                                      "改完再点保存；如果不确定该填什么，先点「测试」按钮验证。")
                return
            self.ctx.cfg.set(key, text)
            changed.append(key)

        # 清掉了主密钥就自动关掉对应通道，不能留下"开着但没密钥"的半配状态
        auto_disabled = []
        if "dingtalk.webhook" in cleared and self.ctx.cfg.get("dingtalk.enabled", False):
            self.ctx.cfg.set("dingtalk.enabled", False)
            changed.append("dingtalk.enabled")
            auto_disabled.append("钉钉推送")
        if "ai.api_key" in cleared and self.ctx.cfg.get("ai.enabled", False):
            self.ctx.cfg.set("ai.enabled", False)
            changed.append("ai.enabled")
            auto_disabled.append("AI 研判")

        # 启用但没配密钥：直接拒绝，避免"以为配好了其实没配"
        if self.ctx.cfg.get("dingtalk.enabled", False) \
                and not self.ctx.cfg.get("dingtalk.webhook", ""):
            self._send_error_json("钉钉已启用但没填 webhook", 400,
                                  "把机器人 Webhook 地址填上，或者先关掉启用开关。")
            return
        if self.ctx.cfg.get("ai.enabled", False) and not self.ctx.cfg.get("ai.api_key", ""):
            self._send_error_json("AI 研判已启用但没填 API Key", 400,
                                  "把 DeepSeek 的 API Key 填上，或者先关掉启用开关。")
            return

        if changed:
            self.ctx.cfg.save()
        self._send_json({"ok": True, "changed": changed,
                         "auto_disabled": auto_disabled})

    def _handle_test_dingtalk(self, body):
        """发一条测试消息，验证 webhook 与安全设置是否真的能用。"""
        sender = self.ctx.engine.sender
        if not sender.enabled:
            self._send_error_json(
                "钉钉推送没启用或没填 webhook", 400,
                "先在上面的表单里填好机器人 Webhook 并打开启用开关，保存后再测试。")
            return
        title = "✅ NetGuard 推送连通测试"
        text = sender.build_test_text()
        ok, channel, err = sender.send(title, text)
        if ok:
            self._send_json({"ok": True, "data": {
                "pushed": True,
                "channel": "备用通道" if channel == "backup" else "主通道",
                "note": "主通道失败，已走备用通道。" if channel == "backup" else "",
            }})
            return
        self._send_error_json(
            "钉钉没收到这条测试消息", 502,
            "原因：%s。常见情况：机器人被移出群、关键词和安全设置不匹配、"
            "webhook 复制漏了字符。" % err)

    def _handle_test_ai(self, body):
        """用一句最小提示验证 DeepSeek 密钥与地址。"""
        ai = self.ctx.engine.ai
        if not ai.enabled:
            self._send_error_json(
                "AI 研判没启用或没填 API Key", 400,
                "先在上面的表单里填好 DeepSeek API Key 并打开启用开关，保存后再测试。")
            return
        result = ai._call(
            "这是一次连通性测试。请只输出 JSON：{\"ok\": true, \"say\": \"一句话问候\"}", 120)
        if not result:
            self._send_error_json(
                "DeepSeek 没有返回可用结果", 502,
                "原因：%s。常见情况：API Key 填错或已失效、账户余额不足、"
                "base_url 写错。" % (ai.last_error or "未知错误"))
            return
        self._send_json({"ok": True, "data": {
            "model": self.ctx.cfg.get("ai.model", "deepseek-chat"),
            "reply": util.truncate(str(result.get("say", "")), 80),
        }})

    # -- 数据读取 ---------------------------------------------------------
    def _devices(self, query):
        online_since = util.now_ts() - 600
        rows = self.ctx.store.list_devices()
        out = []
        for row in rows:
            item = dict(row)
            item["online"] = row["last_seen"] >= online_since
            item["is_random"] = bool(row["is_random"])
            item["trusted"] = bool(row["trusted"])
            out.append(item)
        return {"devices": out, "online_since": online_since,
                "metric": metrics.METRICS["online_devices"]}

    def _alerts(self, query):
        def first(key, default=""):
            values = query.get(key)
            return values[0] if values else default

        level = util.safe_int(first("level"), 0) or None
        category = first("category") or None
        status = first("status") or None
        limit = min(500, util.safe_int(first("limit"), 100) or 100)
        offset = util.safe_int(first("offset"), 0)
        since = util.safe_int(first("since"), 0) or None
        until = util.safe_int(first("until"), 0) or None
        # 标为误报的告警从活动列表清除；白名单页仍可查看抑制规则并撤销
        exclude = None if status == "false_positive" else "false_positive"
        rows = self.ctx.store.list_alerts(since, until, level, category, status,
                                          limit, offset, exclude_status=exclude)
        for row in rows:
            row["level_name"] = {3: "高危", 2: "注意", 1: "提示"}.get(row["level"], "提示")
            row["ai"] = _safe_json(row.get("ai_json", ""))
            row["ai_json"] = ""
        return {"alerts": rows, "limit": limit, "offset": offset,
                "unsent": self.ctx.engine.alerts.unsent(20)}

    def _logs(self, query):
        def first(key, default=""):
            values = query.get(key)
            return values[0] if values else default

        since = util.safe_int(first("since"), 0) or None
        until = util.safe_int(first("until"), 0) or None
        rule_id = first("rule") or None
        src_ip = first("ip") or None
        keyword = first("q") or None
        limit = min(500, util.safe_int(first("limit"), 100) or 100)
        offset = util.safe_int(first("offset"), 0)
        rows = self.ctx.store.search_site_hits(since, until, rule_id, src_ip, keyword,
                                               limit, offset)
        for row in rows:
            row["rule_name"] = _rule_name(row["rule_id"])
        total = self.ctx.store.count_site_hits(since, until, rule_id)
        return {"hits": rows, "total": total, "limit": limit, "offset": offset}

    def _settings(self):
        cfg = self.ctx.cfg
        return {
            "thresholds": cfg.section("thresholds"),
            "network": {
                "interval_seconds": cfg.get("network.interval_seconds", 60),
                "cidr": cfg.get("network.cidr", "auto"),
            },
            "report": {"time": cfg.get("report.time", "07:30")},
            "alerts": {
                "dedup_window_minutes": cfg.get("alerts.dedup_window_minutes", 30),
                "escalate_after_count": cfg.get("alerts.escalate_after_count", 5),
                "retention_days": cfg.get("alerts.retention_days", 180),
            },
            "dingtalk": {
                "enabled": bool(cfg.get("dingtalk.enabled", False)),
                "configured": bool(cfg.get("dingtalk.webhook", "")),
                "keyword": cfg.get("dingtalk.keyword", ""),
                "has_secret": bool(cfg.get("dingtalk.secret", "")),
                "has_backup": bool(cfg.get("dingtalk.backup_webhook", "")),
            },
            "ai": dict(self.ctx.engine.ai.status(), **{
                "device_profile_enabled": bool(cfg.get("ai.device_profile_enabled", True)),
                "device_profile_per_round": util.safe_int(
                    cfg.get("ai.device_profile_per_round", 4), 4),
                "device_profile_count": util.safe_int(self.ctx.store.query_one(
                    "SELECT COUNT(*) AS n FROM devices WHERE ai_type<>''")["n"], 0),
                "device_count": util.safe_int(self.ctx.store.query_one(
                    "SELECT COUNT(*) AS n FROM devices")["n"], 0),
            }),
            "web": {
                "port": cfg.get("web.port", 8765),
                "refresh_seconds": cfg.get("web.refresh_seconds", 30),
                "session_days": cfg.get("web.session_days", 30),
                "password_configured": self.ctx.password_configured(),
            },
            "site": {"enabled": bool(cfg.get("site.enabled", True))},
            "host": {"enabled": bool(cfg.get("host.enabled", True))},
        }

    def _whitelist(self):
        out = []
        for item in self.ctx.cfg.get("whitelist", []) or []:
            mac = util.normalize_mac((item or {}).get("mac", ""))
            if mac:
                out.append({"mac": mac, "alias": (item or {}).get("alias", ""),
                            "source": "配置文件"})
        for row in self.ctx.store.query(
                "SELECT mac, alias, note, first_seen FROM devices WHERE trusted=1"):
            out.append({"mac": row["mac"], "alias": row["alias"], "note": row["note"],
                        "first_seen": row["first_seen"], "source": "设备库"})
        suppressions = self.ctx.store.list_suppressions()
        return {"whitelist": out, "suppressions": suppressions}


def _safe_json(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _rule_name(rule_id):
    from ..models import rule_name
    return rule_name(rule_id)


def _version():
    from .. import __version__
    return __version__


class WebServer(object):
    """看板服务封装。"""

    def __init__(self, engine, logger=None):
        self.engine = engine
        self.logger = logger
        self.httpd = None
        self.thread = None
        self.ctx = WebContext(engine)

    @property
    def port(self):
        return util.safe_int(self.ctx.cfg.get("web.port", 8765), 8765)

    def start(self, block=False):
        host = self.ctx.cfg.get("web.host", "0.0.0.0")
        self.httpd = ThreadingHTTPServer((host, self.port), Handler)
        self.httpd.ctx = self.ctx
        self.httpd.logger = self.logger
        self.httpd.daemon_threads = True
        if self.logger:
            self.logger.info("看板已启动：http://%s:%d", host, self.port)
        if block:
            self.httpd.serve_forever()
            return
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.httpd:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
        if self.logger:
            self.logger.info("看板已停止")
