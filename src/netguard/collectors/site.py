# -*- coding: utf-8 -*-
"""宝塔站点域采集器（FR-14 ~ FR-19）。

读取 Nginx 访问日志，必须增量采集：记录文件 inode 与读取偏移，日志轮转后
自动重新定位，禁止每轮全量读取。URL 去掉查询参数后再分析。

只把"命中的记录"入库，不保存访问原文（7.3 留存与隐私）。
"""
import os
import re
from datetime import datetime

from .. import util
from ..models import Finding
from ..store.db import LEVEL_HIGH, LEVEL_NOTICE

# 组合日志格式：remote_addr - remote_user [time_local] "request" status bytes "referer" "ua"
_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+(?P<proto>\S+))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_TIME_FMT = "%d/%b/%Y:%H:%M:%S"

# 脚本扩展名：出现在上传目录即判 webshell 特征
SCRIPT_EXTS = (".php", ".php3", ".php4", ".php5", ".phtml", ".pht",
               ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".py")

# 请求参数里出现这些说明在尝试执行命令
EXEC_MARKERS = ("cmd=", "exec=", "eval(", "system(", "passthru(", "shell_exec(",
                "base64_decode(", "whoami", "uname", "/bin/sh", "cmd.php", "antSword",
                "chopper", "behinder", "godzilla")

# 单文件单轮最多读多少行（性能保护）
MAX_LINES_PER_FILE = 50000


def _strip_query(target):
    """去掉查询参数与片段，只留路径。"""
    if not target:
        return ""
    path = target.split("?", 1)[0].split("#", 1)[0]
    return path


def _parse_time(text):
    """解析 Nginx time_local，失败返回当前时间。"""
    if not text:
        return util.now_ts()
    core = text.split()[0] if " " in text else text
    try:
        return int(datetime.strptime(core, _TIME_FMT).timestamp())
    except ValueError:
        return util.now_ts()


def parse_line(line):
    """解析一行访问日志。失败返回 None。"""
    match = _LOG_RE.match(line.strip())
    if not match:
        return None
    target = match.group("target") or ""
    return {
        "ip": match.group("ip"),
        "ts": _parse_time(match.group("time")),
        "method": match.group("method") or "",
        "target": target,
        "path": _strip_query(target),
        "status": util.safe_int(match.group("status"), 0),
        "bytes": 0 if match.group("bytes") == "-" else util.safe_int(match.group("bytes"), 0),
        "referer": match.group("referer") or "",
        "ua": match.group("ua") or "",
    }


def discover_log_files(cfg):
    """探测站点访问日志文件。返回 [(路径, 站点名)]。"""
    explicit = cfg.get("site.log_files", []) or []
    found = []
    seen = set()

    for path in explicit:
        if path and os.path.isfile(path) and path not in seen:
            seen.add(path)
            found.append((path, _site_name(path)))

    for directory in cfg.get("site.log_dirs", []) or []:
        if not directory or not os.path.isdir(directory):
            continue
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            full = os.path.join(directory, name)
            if not os.path.isfile(full) or full in seen:
                continue
            lowered = name.lower()
            if "error" in lowered:
                continue
            if not lowered.endswith(".log"):
                continue
            seen.add(full)
            found.append((full, _site_name(full)))

    disabled = cfg.get("site.disabled_sites", {}) or {}
    return [(p, s) for (p, s) in found if not disabled.get(s)]


def _site_name(path):
    base = os.path.basename(path)
    for suffix in (".log", ".access.log", "-access.log"):
        if base.endswith(suffix):
            return base[: -len(suffix)] or base
    return os.path.splitext(base)[0]


class SiteCollector(object):
    """宝塔站点域。"""

    category = "site"

    def __init__(self, cfg, store, logger=None):
        self.cfg = cfg
        self.store = store
        self.log = logger
        self.suspicious = [k.lower() for k in (cfg.get("site.suspicious_paths", []) or [])]
        self.upload_kw = [k.lower() for k in (cfg.get("site.upload_dir_keywords", []) or [])]
        self.login_kw = [k.lower() for k in (cfg.get("site.login_path_keywords", []) or [])]

    def enabled(self):
        return bool(self.cfg.get("site.enabled", True))

    # -- 主流程 -----------------------------------------------------------
    def collect(self, ts=None):
        """执行一轮采集。返回 (findings, snapshot)。"""
        ts = ts or util.now_ts()
        findings = []
        snapshot = {
            "enabled": self.enabled(),
            "files": [],
            "lines_read": 0,
            "hits": 0,
            "degraded_reason": "",
        }
        if not self.enabled():
            snapshot["degraded_reason"] = "site.enabled=false，站点域已在配置中关闭"
            return findings, snapshot

        files = discover_log_files(self.cfg)
        if not files:
            snapshot["degraded_reason"] = (
                "没有探测到站点访问日志。宝塔默认在 /www/wwwlogs/，"
                "若路径不同请在 config/config.json 的 site.log_dirs 或 site.log_files 里指定。")
            return findings, snapshot

        per_ip = {}          # ip -> 统计
        hits_rows = []
        total_lines = 0

        for path, site in files:
            stat = self._read_incremental(path)
            snapshot["files"].append({
                "path": path, "site": site,
                "lines": stat["lines"], "offset": stat["offset"],
                "rotated": stat["rotated"], "skipped": stat["skipped"],
                "baseline": stat.get("baseline", False),
            })
            total_lines += stat["lines"]
            for entry in stat["entries"]:
                rule = self._match_entry(entry)
                agg = per_ip.setdefault(entry["ip"], {
                    "total": 0, "404": 0, "login_fail": 0, "5xx": 0,
                    "bytes": 0, "site": site, "paths": {},
                })
                agg["total"] += 1
                agg["bytes"] += entry["bytes"]
                if entry["status"] == 404:
                    agg["404"] += 1
                if entry["status"] >= 500:
                    agg["5xx"] += 1
                if self._is_login_path(entry["path"]) and entry["status"] in (401, 403, 429):
                    agg["login_fail"] += 1
                if rule:
                    hits_rows.append((
                        entry["ts"], entry["ip"], entry["method"], entry["path"],
                        entry["status"], entry["bytes"], rule, site, util.truncate(entry["ua"], 200),
                    ))
                    agg["paths"][rule] = agg["paths"].get(rule, 0) + 1
                    if rule == "FR-16":
                        findings.append(Finding(
                            "FR-16", "site", LEVEL_HIGH,
                            "站点疑似被植入 Webshell",
                            "站点：%s\n来源 IP：%s\n请求：%s %s\n状态码：%d\n时间：%s\n"
                            "这是最确定的入侵信号：上传目录里出现了脚本执行请求。"
                            "立刻去网站目录看这个文件是不是你放的，不是就删除并排查后门。" % (
                                site, entry["ip"], entry["method"], entry["path"],
                                entry["status"], util.fmt_ts(entry["ts"])),
                            target_key="%s|%s" % (site, entry["path"]),
                            src_ip=entry["ip"],
                        ))
                    elif rule == "FR-15":
                        findings.append(Finding(
                            "FR-15", "site", LEVEL_HIGH,
                            "可疑路径探测：%s" % util.truncate(entry["path"], 60),
                            "站点：%s\n来源 IP：%s\n请求：%s %s\n状态码：%d\n时间：%s\n"
                            "有人在试探敏感文件（配置、备份、后台入口）。"
                            "状态码 200 说明文件真的存在，要立刻删掉或加访问限制。" % (
                                site, entry["ip"], entry["method"], entry["path"],
                                entry["status"], util.fmt_ts(entry["ts"])),
                            target_key="%s|%s" % (site, entry["path"]),
                            src_ip=entry["ip"],
                        ))

        snapshot["lines_read"] = total_lines
        snapshot["hits"] = len(hits_rows)
        if hits_rows:
            self.store.insert_site_hits(hits_rows)

        findings.extend(self._aggregate(per_ip))
        return findings, snapshot

    # -- 增量读取 ---------------------------------------------------------
    def _read_incremental(self, path):
        """按 inode + 偏移增量读取。返回 dict。

        首次见到某个日志文件时，默认只把偏移记到文件末尾、不分析历史内容
        （site.first_run_skip_history）。否则部署当天会把过去几个月积压的扫描
        记录一次性全判成"新告警"，把真正需要看的信号淹掉。
        """
        result = {"lines": 0, "offset": 0, "rotated": False, "skipped": 0,
                  "entries": [], "baseline": False}
        sig = util.file_sig(path)
        if not sig:
            return result
        inode, size, _mtime = sig
        record = self.store.get_offset(path)
        offset = 0
        if record:
            if record["inode"] != inode:
                result["rotated"] = True   # 日志轮转：换文件了，从头读
                offset = 0
            elif record["offset"] > size:
                result["rotated"] = True   # 被截断
                offset = 0
            else:
                offset = record["offset"]
        elif self.cfg.get("site.first_run_skip_history", True):
            # 首次运行：只建基线，从现在往后的新访问才算数
            result["baseline"] = True
            result["offset"] = size
            result["skipped"] = size
            self.store.set_offset(path, inode, size, util.now_ts())
            return result

        entries = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                for _ in range(MAX_LINES_PER_FILE):
                    line = fh.readline()
                    if not line:
                        break
                    result["lines"] += 1
                    parsed = parse_line(line)
                    if parsed:
                        entries.append(parsed)
                new_offset = fh.tell()
        except OSError:
            return result

        # 本轮读满上限说明还有积压，下一轮继续（不丢数据，只是延后）
        if result["lines"] >= MAX_LINES_PER_FILE and new_offset < size:
            result["skipped"] = size - new_offset

        result["offset"] = new_offset
        result["entries"] = entries
        self.store.set_offset(path, inode, new_offset, util.now_ts())
        return result

    # -- 规则匹配 ---------------------------------------------------------
    def _is_login_path(self, path):
        lowered = (path or "").lower()
        return any(kw in lowered for kw in self.login_kw)

    def _is_upload_path(self, path):
        lowered = (path or "").lower()
        return any(kw in lowered for kw in self.upload_kw)

    def _match_entry(self, entry):
        """返回命中的规则编号，未命中返回空串。"""
        path = (entry.get("path") or "").lower()
        target = (entry.get("target") or "").lower()

        # FR-16 Webshell 特征：上传目录 + 脚本扩展名，或参数里带执行痕迹
        if self._is_upload_path(path) and path.endswith(SCRIPT_EXTS):
            return "FR-16"
        if any(marker in target for marker in EXEC_MARKERS):
            return "FR-16"
        if path.endswith(SCRIPT_EXTS) and any(
                marker in path for marker in ("shell", "cmd", "eval", "assert", "hack", "backdoor")):
            return "FR-16"

        # FR-15 可疑路径探测
        for keyword in self.suspicious:
            if keyword and keyword in path:
                return "FR-15"
        return ""

    # -- 聚合判定 ---------------------------------------------------------
    def _aggregate(self, per_ip):
        findings = []
        thr_404 = util.safe_int(self.cfg.get("thresholds.site_404_count", 20), 20)
        thr_login = util.safe_int(self.cfg.get("thresholds.site_login_fail_count", 10), 10)
        thr_cc = util.safe_int(self.cfg.get("thresholds.site_cc_requests", 120), 120)
        thr_5xx_ratio = float(self.cfg.get("thresholds.site_5xx_ratio", 0.3) or 0.3)
        thr_5xx_min = util.safe_int(self.cfg.get("thresholds.site_5xx_min_samples", 20), 20)

        total_requests = sum(a["total"] for a in per_ip.values())
        total_5xx = sum(a["5xx"] for a in per_ip.values())

        for ip, agg in sorted(per_ip.items(), key=lambda kv: -kv[1]["total"]):
            if agg["404"] >= thr_404 and not self.store.is_suppressed("FR-17", "404:" + ip):
                findings.append(Finding(
                    "FR-17", "site", LEVEL_NOTICE,
                    "站点被扫描：%s 产生 %d 次 404" % (ip, agg["404"]),
                    "来源 IP：%s\n站点：%s\n404 次数：%d\n阈值：%d\n"
                    "处置：这是典型的目录扫描。确认不是自己在测试，"
                    "可以在 Nginx 里对这个 IP 加限速或直接拉黑。" % (
                        ip, agg["site"], agg["404"], thr_404),
                    target_key="404:" + ip,
                    src_ip=ip,
                ))
            if agg["login_fail"] >= thr_login and not self.store.is_suppressed("FR-17", "login:" + ip):
                findings.append(Finding(
                    "FR-17", "site", LEVEL_NOTICE,
                    "后台登录被爆破：%s 失败 %d 次" % (ip, agg["login_fail"]),
                    "来源 IP：%s\n站点：%s\n失败次数：%d\n阈值：%d\n"
                    "处置：确认不是自己输错密码。建议给后台加验证码或限速，"
                    "并把默认后台路径改掉。" % (ip, agg["site"], agg["login_fail"], thr_login),
                    target_key="login:" + ip,
                    src_ip=ip,
                ))
            if agg["total"] >= thr_cc and not self.store.is_suppressed("FR-18", "cc:" + ip):
                findings.append(Finding(
                    "FR-18", "site", LEVEL_NOTICE,
                    "疑似 CC：%s 单轮请求 %d 次" % (ip, agg["total"]),
                    "来源 IP：%s\n站点：%s\n请求数：%d\n流量：%s\n阈值：%d\n"
                    "处置：先看是不是爬虫或自己的压测；"
                    "确认是攻击就在 Nginx 里限速或拉黑这个 IP。" % (
                        ip, agg["site"], agg["total"], util.human_bytes(agg["bytes"]), thr_cc),
                    target_key="cc:" + ip,
                    src_ip=ip,
                ))

        if (total_requests >= thr_5xx_min and total_5xx > 0
                and (total_5xx / float(total_requests)) >= thr_5xx_ratio):
            key = "5xx-%s" % util.day_str()
            if not self.store.is_suppressed("FR-18", key):
                findings.append(Finding(
                    "FR-18", "site", LEVEL_NOTICE,
                    "站点 5xx 比例异常：%.0f%%" % (100.0 * total_5xx / total_requests),
                    "本轮请求：%d\n5xx 响应：%d\n比例阈值：%.0f%%\n"
                    "处置：5xx 说明后端服务在报错。先看 PHP/Nginx 错误日志，"
                    "确认是服务挂了还是被人打爆。" % (
                        total_requests, total_5xx, 100.0 * thr_5xx_ratio),
                    target_key=key,
                ))
        return findings
