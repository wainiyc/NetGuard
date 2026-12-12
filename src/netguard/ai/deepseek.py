# -*- coding: utf-8 -*-
"""DeepSeek 研判（FR-30 / FR-33 / FR-34）。

定位：只负责解释与串联，不做判据。规则判定与 AI 研判在结果里分开标注
（source 字段），看板上也会分开显示。

降级铁律：接口超时、欠费、返回不合法时，一律退回纯规则结论，
绝不能因为接口失败而停止告警。
"""
import hashlib
import json
import re
import urllib.error
import urllib.request

from .. import util
from .desensitize import Desensitizer, build_context

SYSTEM_PROMPT = (
    "你是家庭网络安全助手的分析模块。你的输出只用于解释已经由规则判定命中的异常，"
    "不作为判据。要求：\n"
    "1. 绝对禁止输出任何 CVE 编号、漏洞编号或你不确定存在的技术细节；\n"
    "2. 不确定就直说「不知道」，不要编造；\n"
    "3. 只依据给出的事实推断，不要假设你没看到的东西；\n"
    "4. 用口语化中文，给普通家庭用户看得懂；\n"
    "5. 严格输出 JSON，不要任何多余文字。"
)

ALERT_PROMPT = (
    "下面是一条已经由规则命中的异常，请研判。\n"
    "请输出 JSON，字段固定为：\n"
    "{\"risk\": \"高危|注意|提示\", \"cause\": \"可能原因，60字以内\", "
    "\"actions\": [\"处置建议1\", \"处置建议2\", \"处置建议3\"]}\n"
    "三条处置建议要具体到用户能照着做，不要写「加强安全意识」这种空话。\n\n"
    "异常上下文：\n%s"
)

DAILY_PROMPT = (
    "下面是昨天家庭网络的监测统计，请写一份日报总结。\n"
    "请输出 JSON，字段固定为：\n"
    "{\"summary\": \"150字以内的口语化总结\", \"notice\": \"今日一条注意事项，40字以内\", "
    "\"steps\": [\"针对异常设备的具体排查步骤1\", \"步骤2\", \"步骤3\"]}\n"
    "不要编造统计里没有的东西；没有异常就说「昨天一切正常」。\n\n"
    "统计：\n%s"
)

PROFILE_PROMPT = (
    "下面是聚合后的站点异常统计，请归纳攻击手法。\n"
    "请输出 JSON，字段固定为：\n"
    "{\"patterns\": [{\"name\": \"手法名称\", \"evidence\": \"依据\", \"advice\": \"应对建议\"}]}\n"
    "最多三条，不确定就少写。\n\n"
    "统计：\n%s"
)

# 设备类型识别（用户可见的参考信息，不作为告警判据）
DEVICE_TYPES = (
    "手机", "平板", "笔记本", "台式机", "电视", "摄像头", "路由器",
    "打印机", "智能音箱", "游戏机", "智能家居", "服务器/NAS", "其他设备",
)
DEVICE_TYPE_EMOJI = {
    "手机": "📱", "平板": "📲", "笔记本": "💻", "台式机": "🖥️",
    "电视": "📺", "摄像头": "📷", "路由器": "📡", "打印机": "🖨️",
    "智能音箱": "🔊", "游戏机": "🎮", "智能家居": "🏠",
    "服务器/NAS": "🗄️", "其他设备": "📦",
}

DEVICE_PROMPT = (
    "下面是一台家庭局域网设备的客观特征。请推断它的设备类型，供用户参考。\n"
    "只允许从这些类型里选一个：%s。\n"
    "请输出 JSON，字段固定为：\n"
    "{\"type\": \"类型\", \"confidence\": \"高|中|低\", \"reason\": \"一句话依据，30字以内\"}\n"
    "要求：只依据给出的特征，不要编造型号；依据不足时选「其他设备」并把置信度写「低」；"
    "不要输出 CVE 编号或任何攻击手法。\n\n"
    "设备特征：\n%s"
)

# 主机名里能在本地提取的线索，避免把原始主机名发给模型
_HOSTNAME_HINTS = (
    ("手机", ("phone", "iphone", "android", "mobile")),
    ("平板", ("ipad", "tablet", "pad")),
    ("笔记本", ("laptop", "notebook", "macbook", "book")),
    ("台式机", ("desktop", "pc-", "workstation")),
    ("电视", ("tv", "television", "电视")),
    ("摄像头", ("camera", "cam-", "ipc", "监控")),
    ("路由器", ("router", "gateway", "openwrt")),
    ("打印机", ("printer", "print", "hp-", "epson")),
    ("智能音箱", ("speaker", "alexa", "echo", "homepod")),
    ("游戏机", ("ps4", "ps5", "switch", "xbox", "steamdeck")),
    ("智能家居", ("sensor", "plug", "light", "hub", "thermostat")),
    ("服务器/NAS", ("nas", "server", "synology", "qnap", "raspberrypi", "docker")),
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


class DeepSeekAnalyzer(object):
    """DeepSeek 调用封装。"""

    def __init__(self, cfg, store=None, logger=None):
        self.cfg = cfg
        self.store = store
        self.log = logger
        self.desensitizer = Desensitizer(enabled=bool(cfg.get("ai.desensitize", True)))
        self.last_error = ""

    # -- 配置 -------------------------------------------------------------
    @property
    def desensitize(self):
        """脱敏开关实时读取，改完配置立即生效。"""
        return bool(self.cfg.get("ai.desensitize", True))

    def _sync_desensitizer(self):
        self.desensitizer.enabled = self.desensitize
        self.desensitizer.reset()

    @property
    def enabled(self):
        return bool(self.cfg.get("ai.enabled", False) and self.cfg.get("ai.api_key", ""))

    @property
    def timeout(self):
        return util.safe_int(self.cfg.get("ai.timeout_seconds", 20), 20)

    def _endpoint(self):
        base = (self.cfg.get("ai.base_url", "https://api.deepseek.com") or "").rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1"):
            return base + "/chat/completions"
        return base + "/v1/chat/completions"

    # -- 调用 -------------------------------------------------------------
    def _call(self, prompt, max_tokens=None, timeout=None):
        """调用接口，返回解析后的 dict；失败返回 None。"""
        if not self.enabled:
            self.last_error = "AI 未启用或未配置 api_key"
            return None
        payload = {
            "model": self.cfg.get("ai.model", "deepseek-chat"),
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
            "max_tokens": max_tokens or util.safe_int(self.cfg.get("ai.max_tokens", 700), 700),
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self._endpoint(),
            data=body,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Authorization": "Bearer %s" % self.cfg.get("ai.api_key", ""),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            self.last_error = "HTTP %s（可能是欠费或密钥错误）" % exc.code
            return None
        except Exception as exc:  # noqa: BLE001 超时、断网都走降级
            self.last_error = "请求失败：%s" % exc
            return None

        try:
            data = json.loads(raw)
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError):
            self.last_error = "响应结构不符合预期"
            return None
        return self._parse_json(content)

    def _parse_json(self, content):
        """模型可能把 JSON 包在代码块里，这里做容错解析。"""
        text = (content or "").strip()
        text = re.sub(r"^```(?:json)?", "", text).strip()
        text = re.sub(r"```$", "", text).strip()
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            self.last_error = "模型没有返回 JSON"
            return None
        try:
            data = json.loads(text[start:end + 1])
        except ValueError:
            self.last_error = "模型返回的 JSON 无法解析"
            return None
        return self._scrub(data)

    def _scrub(self, data):
        """强制去掉 CVE 编号（风险与约束：AI 会编造细节）。"""
        def walk(node):
            if isinstance(node, dict):
                return {k: walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [walk(item) for item in node]
            if isinstance(node, str):
                return _CVE_RE.sub("（已过滤漏洞编号）", node)
            return node
        return walk(data)

    # -- 业务 -------------------------------------------------------------
    def analyze_alert(self, alert, finding=None):
        """FR-30：规则命中后打包上下文调用模型。返回 JSON 字符串或空串。"""
        device = None
        if self.store and alert.get("device_mac"):
            device = self.store.get_device(alert["device_mac"])
        context = build_context(alert, finding, device)

        # 脱敏：主机名编号化、公网 IP 打码
        hostnames = []
        if device and device.get("hostname"):
            hostnames.append(device["hostname"])
        self._sync_desensitizer()
        self.desensitizer.register_hostnames(hostnames)
        safe_context = self.desensitizer.payload(context)

        prompt = ALERT_PROMPT % json.dumps(safe_context, ensure_ascii=False, indent=2)
        result = self._call(prompt)
        if not result:
            return ""
        result["source"] = "ai"
        result["model"] = self.cfg.get("ai.model", "deepseek-chat")
        return json.dumps(result, ensure_ascii=False)

    def summarize_daily(self, stats):
        """FR-31：日报 AI 段落。失败返回 None，由调用方发纯数据版。"""
        self._sync_desensitizer()
        safe = self.desensitizer.payload(stats)
        prompt = DAILY_PROMPT % json.dumps(safe, ensure_ascii=False, indent=2)
        result = self._call(prompt)
        if not result:
            return None
        limit = util.safe_int(self.cfg.get("report.ai_summary_max_chars", 150), 150)
        summary = util.truncate(str(result.get("summary", "")), limit)
        result["summary"] = summary
        result["source"] = "ai"
        return result

    def profile_logs(self, stats):
        """FR-32（P2）：把聚合后的异常统计交给模型归纳攻击手法。"""
        self._sync_desensitizer()
        safe = self.desensitizer.payload(stats)
        prompt = PROFILE_PROMPT % json.dumps(safe, ensure_ascii=False, indent=2)
        result = self._call(prompt)
        if not result:
            return None
        result["source"] = "ai"
        return result

    # -- 设备类型识别 -----------------------------------------------------
    @staticmethod
    def _fingerprint(device):
        """设备特征变了才需要重新识别，避免每轮都花钱调用。"""
        raw = "|".join([
            str(device.get("hostname") or ""),
            str(device.get("vendor") or ""),
            str(bool(device.get("is_random"))),
        ])
        return hashlib.md5(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _hostname_hints(hostname):
        text = str(hostname or "").lower()
        hints = []
        for label, needles in _HOSTNAME_HINTS:
            if any(word in text for word in needles):
                hints.append(label)
        return hints

    def profile_device(self, device):
        """FR 扩展：推断设备类型。失败返回 None，绝不阻塞采集与告警。"""
        if not self.enabled:
            self.last_error = "AI 未启用或未配置 api_key"
            return None
        if not device or not device.get("mac"):
            return None
        # 主机名只发本地提取的类别线索，不把原始主机名发出去
        hints = self._hostname_hints(device.get("hostname"))
        features = {
            "厂商": device.get("vendor") or "未知",
            "是否随机MAC": bool(device.get("is_random")),
            "主机名线索": hints,
            "网段类型": "家庭内网",
        }
        self._sync_desensitizer()
        prompt = DEVICE_PROMPT % ("/".join(DEVICE_TYPES),
                                  json.dumps(features, ensure_ascii=False))
        timeout = util.safe_int(
            self.cfg.get("ai.device_profile_timeout_seconds", 10), 10)
        result = self._call(prompt, max_tokens=160, timeout=timeout)
        if not result:
            return None
        type_name = str(result.get("type") or "").strip()
        if type_name not in DEVICE_TYPES:
            type_name = "其他设备"
        confidence = str(result.get("confidence") or "低").strip()
        if confidence not in ("高", "中", "低"):
            confidence = "低"
        return {
            "type": type_name,
            "icon": DEVICE_TYPE_EMOJI.get(type_name, "📦"),
            "confidence": confidence,
            "reason": util.truncate(str(result.get("reason") or ""), 60),
            "fingerprint": self._fingerprint(device),
            "source": "ai",
            "model": self.cfg.get("ai.model", "deepseek-chat"),
            "profiled_ts": util.now_ts(),
        }

    def status(self):
        """给看板与自检用的状态描述。不回传任何密钥明文。"""
        if not self.cfg.get("ai.enabled", False):
            return {"enabled": False, "state": "未启用", "last_error": "",
                    "model": self.cfg.get("ai.model", "deepseek-chat"),
                    "base_url": self.cfg.get("ai.base_url", ""),
                    "has_key": bool(self.cfg.get("ai.api_key", "")),
                    "desensitize": self.desensitize}
        if not self.cfg.get("ai.api_key", ""):
            return {"enabled": False, "state": "未配置 API Key", "last_error": "",
                    "model": self.cfg.get("ai.model", "deepseek-chat"),
                    "base_url": self.cfg.get("ai.base_url", ""),
                    "has_key": False,
                    "desensitize": self.desensitize}
        return {"enabled": True, "state": "已配置", "last_error": self.last_error,
                "model": self.cfg.get("ai.model", "deepseek-chat"),
                "base_url": self.cfg.get("ai.base_url", ""),
                "has_key": True,
                "desensitize": self.desensitize}
