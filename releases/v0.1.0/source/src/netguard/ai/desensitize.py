# -*- coding: utf-8 -*-
"""脱敏层（FR-33 / 7.3）。

发给 AI 的内容只发特征不发原文：
- 主机名替换为编号（主机1、主机2…）
- 公网 IP 打码（前三段 + x）
- 内网 IP 与设备厂商保留（这些是判断依据，遮了就没法研判）
"""
import re

from .. import util

_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


class Desensitizer(object):
    """把一段文本里的敏感信息替换成占位符。"""

    def __init__(self, enabled=True):
        self.enabled = enabled
        self._host_map = {}
        self._counter = 0

    def reset(self):
        self._host_map = {}
        self._counter = 0

    def register_hostnames(self, names):
        """登记需要编号化的主机名。"""
        for name in names or []:
            if not name:
                continue
            if name not in self._host_map:
                self._counter += 1
                self._host_map[name] = "主机%d" % self._counter

    def host_label(self, name):
        if not name:
            return ""
        if name not in self._host_map:
            self._counter += 1
            self._host_map[name] = "主机%d" % self._counter
        return self._host_map[name]

    def mask_ips(self, text):
        def repl(match):
            ip = match.group(0)
            return util.mask_public_ip(ip) if util.is_public_ip(ip) else ip
        return _IPV4_RE.sub(repl, text or "")

    def text(self, content):
        """对一段文本做脱敏。"""
        if not self.enabled or not content:
            return content or ""
        out = content
        for name, label in self._host_map.items():
            if name and name in out:
                out = out.replace(name, label)
        out = self.mask_ips(out)
        return out

    def payload(self, data):
        """对结构化数据做脱敏（递归）。"""
        if not self.enabled:
            return data
        if isinstance(data, dict):
            return {key: self.payload(value) for key, value in data.items()}
        if isinstance(data, (list, tuple)):
            return [self.payload(item) for item in data]
        if isinstance(data, str):
            return self.text(data)
        return data


def build_context(alert, finding=None, device=None, extra=None):
    """把一条告警打包成发给模型的上下文字典（脱敏前）。"""
    context = {
        "规则编号": alert.get("rule_id", ""),
        "规则名称": alert.get("title", ""),
        "级别": alert.get("level", 1),
        "类别": alert.get("category", ""),
        "发生时间": util.fmt_ts(alert.get("last_ts")),
        "累计次数": alert.get("count", 1),
        "来源IP": alert.get("src_ip", ""),
        "关联设备MAC": alert.get("device_mac", ""),
        "明细": util.truncate(alert.get("detail", ""), 1200),
    }
    if device:
        context["设备"] = {
            "IP": device.get("ip", ""),
            "主机名": device.get("hostname", ""),
            "厂商": device.get("vendor", ""),
            "是否随机MAC": bool(device.get("is_random")),
            "是否已信任": bool(device.get("trusted")),
        }
    if extra:
        context.update(extra)
    return context
