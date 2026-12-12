# -*- coding: utf-8 -*-
"""Ubuntu 主机域采集器（FR-08 ~ FR-13）。

只做行为面监测，全程只读，不修改任何系统配置。覆盖五类：
监听端口、SSH 爆破与异地登录、账号与提权变更、计划任务新增、防火墙规则变更。
宝塔面板自身的常规变更按 FR-13 默认视为正常，避免淹没真实告警。

非 Linux 平台（Windows 开发机）整体降级：返回空结果并注明原因，
不产生误报。
"""
import os
import re

from .. import util
from ..models import Finding
from ..store.db import LEVEL_HIGH, LEVEL_NOTICE

# --------------------------------------------------------------------------
# 监听端口
# --------------------------------------------------------------------------
def _ports_from_ss():
    """优先用 `ss -lntup`，能拿到进程名。"""
    ports = {}
    code, out, _ = util.run_cmd(["ss", "-lntupH"], timeout=8)
    if code != 0:
        code, out, _ = util.run_cmd(["ss", "-lntup"], timeout=8)
    if code != 0:
        return ports
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        netid = parts[0].lower()
        if netid not in ("tcp", "udp"):
            continue
        local = parts[4] if parts[1].upper() in ("LISTEN", "UNCONN") else parts[3]
        if ":" not in local:
            continue
        port_str = local.rsplit(":", 1)[1]
        if not port_str.isdigit():
            continue
        port = int(port_str)
        proc = ""
        match = re.search(r'\("([^"]+)"', line)
        if match:
            proc = match.group(1)
        proto = "tcp" if netid == "tcp" else "udp"
        key = "%s/%d" % (proto, port)
        if key not in ports or (proc and not ports[key]["process"]):
            ports[key] = {"proto": proto, "port": port, "process": proc}
    return ports


def _ports_from_proc():
    """退路：解析 /proc/net/tcp 与 tcp6，只拿端口，拿不到进程名。"""
    ports = {}
    for name, proto in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        text = util.read_text("/proc/net/" + name)
        if not text:
            continue
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            state = parts[3]
            if proto == "tcp" and state != "0A":  # 0A = LISTEN
                continue
            local = parts[1]
            if ":" not in local:
                continue
            try:
                port = int(local.rsplit(":", 1)[1], 16)
            except ValueError:
                continue
            key = "%s/%d" % (proto, port)
            ports.setdefault(key, {"proto": proto, "port": port, "process": ""})
    return ports


def read_listening_ports():
    if not util.IS_LINUX:
        return {}
    ports = _ports_from_ss()
    if not ports:
        ports = _ports_from_proc()
    return ports


# --------------------------------------------------------------------------
# 认证日志
# --------------------------------------------------------------------------
_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive) for (?P<user>\S+) "
    r"from (?P<ip>\S+)")
_INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")


class AuthLogResult(object):
    """认证日志增量解析结果。"""

    def __init__(self):
        self.failures = {}       # ip -> 次数
        self.failure_users = {}  # ip -> set(用户名)
        self.success = []        # [(ip, user)]
        self.lines_read = 0
        self.path = ""
        self.baseline = False    # 本轮只建了基线，没有解析历史行


def read_auth_log(store, paths, max_lines=20000, skip_history=False):
    """按 inode + 偏移增量读取认证日志，解析失败与成功登录。

    skip_history=True 时，首次见到该文件只把偏移记到末尾、不解析历史行，
    避免部署当天把过去几个月积压的爆破记录一次性全判成新告警。
    """
    result = AuthLogResult()
    path = ""
    for candidate in paths or []:
        if candidate and os.path.exists(candidate):
            path = candidate
            break
    if not path:
        return result
    result.path = path

    sig = util.file_sig(path)
    if not sig:
        return result
    inode, size, _mtime = sig
    record = store.get_offset(path)
    offset = 0
    if record and record["inode"] == inode and record["offset"] <= size:
        offset = record["offset"]
    elif record and record["inode"] == inode and record["offset"] > size:
        offset = 0  # 日志被截断（轮转后重建），从头读
    elif not record and skip_history:
        result.baseline = True
        store.set_offset(path, inode, size, util.now_ts())
        return result

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            lines = []
            for _ in range(max_lines):
                line = fh.readline()
                if not line:
                    break
                lines.append(line)
            new_offset = fh.tell()
    except OSError:
        return result

    for line in lines:
        result.lines_read += 1
        match = _FAILED_RE.search(line) or _INVALID_USER_RE.search(line)
        if match:
            ip = match.group("ip")
            result.failures[ip] = result.failures.get(ip, 0) + 1
            result.failure_users.setdefault(ip, set()).add(match.group("user"))
            continue
        match = _ACCEPTED_RE.search(line)
        if match:
            result.success.append((match.group("ip"), match.group("user")))

    store.set_offset(path, inode, new_offset, util.now_ts())
    return result


# --------------------------------------------------------------------------
# 账号与提权
# --------------------------------------------------------------------------
def read_accounts():
    """读取账号快照。返回 {'users': {...}, 'sudo': [...], 'sig': {...}}。"""
    users = {}
    passwd = util.read_text("/etc/passwd")
    for line in passwd.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, uid = parts[0], parts[1], parts[2]
        try:
            uid_int = int(uid)
        except ValueError:
            continue
        users[name] = {"uid": uid_int, "shell": parts[6], "home": parts[5]}

    sudo_members = []
    group = util.read_text("/etc/group")
    for line in group.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        if parts[0] in ("sudo", "wheel", "admin"):
            members = [m for m in parts[3].split(",") if m]
            sudo_members.extend(members)

    sig = {}
    for path in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers"):
        meta = util.file_sig(path)
        if meta:
            sig[path] = {"mtime": meta[2], "size": meta[1]}
    return {"users": users, "sudo": sorted(set(sudo_members)), "sig": sig}


# --------------------------------------------------------------------------
# 计划任务
# --------------------------------------------------------------------------
_CRON_COMMENT = re.compile(r"^\s*#")


def _read_cron_file(path):
    """返回文件内有效条目列表。"""
    entries = []
    text = util.read_text(path)
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or _CRON_COMMENT.match(stripped):
            continue
        entries.append(stripped)
    return entries


def read_cron_entries(paths):
    """收集 crontab 条目。返回 {位置: [条目]}。"""
    out = {}
    for path in paths or []:
        if not path:
            continue
        if os.path.isdir(path):
            try:
                names = sorted(os.listdir(path))
            except OSError:
                continue
            for name in names:
                full = os.path.join(path, name)
                if not os.path.isfile(full):
                    continue
                entries = _read_cron_file(full)
                if entries:
                    out[full] = entries
        elif os.path.isfile(path):
            entries = _read_cron_file(path)
            if entries:
                out[path] = entries
    # root 用户的 crontab
    spool = "/var/spool/cron/crontabs/root"
    if os.path.isfile(spool):
        entries = _read_cron_file(spool)
        if entries:
            out[spool] = entries
    return out


def read_systemd_timers(dirs):
    """收集 systemd 定时器单元。返回 {单元名: 文件路径}。"""
    out = {}
    for directory in dirs or []:
        if not os.path.isdir(directory):
            continue
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            if name.endswith(".timer"):
                out[name] = os.path.join(directory, name)
    return out


# --------------------------------------------------------------------------
# 防火墙
# --------------------------------------------------------------------------
def _firewall_snapshot(cmd_hint=""):
    """返回 (来源, 文本快照)。探测顺序：iptables-save → ufw → firewall-cmd。"""
    candidates = []
    if cmd_hint:
        candidates.append((cmd_hint, cmd_hint.split()))
    candidates.extend([
        ("iptables-save", ["iptables-save"]),
        ("ufw", ["ufw", "status", "numbered"]),
        ("firewall-cmd", ["firewall-cmd", "--list-all"]),
    ])
    for label, args in candidates:
        if not util.which(args[0]):
            continue
        code, out, _ = util.run_cmd(args, timeout=10)
        if code == 0 and out.strip():
            return label, out
    return "", ""


def _normalize_firewall(text):
    """去掉计数器与注释，让快照只反映规则本身。"""
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        stripped = re.sub(r"\[\d+:\d+\]", "[]", stripped)
        lines.append(stripped)
    return lines


def _is_bt_related(text, bt_paths):
    """判断变更是否与宝塔面板自身操作相关（FR-13）。"""
    lowered = (text or "").lower()
    markers = ["/www/server/panel", "bt-", "panel", "/www/server", "baota", "宝塔"]
    for path in bt_paths or []:
        markers.append(path.lower())
    return any(marker in lowered for marker in markers)


# --------------------------------------------------------------------------
# 采集器
# --------------------------------------------------------------------------
class HostCollector(object):
    """Ubuntu 主机域。"""

    category = "host"

    def __init__(self, cfg, store, logger=None):
        self.cfg = cfg
        self.store = store
        self.log = logger

    def enabled(self):
        if not util.IS_LINUX:
            return False
        return bool(self.cfg.get("host.enabled", True))

    def collect(self, ts=None):
        """执行一轮采集。返回 (findings, snapshot)。"""
        ts = ts or util.now_ts()
        findings = []
        snapshot = {
            "enabled": self.enabled(),
            "ports": [],
            "new_ports": [],
            "auth": {},
            "accounts": {},
            "cron": {},
            "firewall": {},
            "degraded_reason": "",
        }

        if not util.IS_LINUX:
            snapshot["degraded_reason"] = "当前不是 Linux 系统，主机域整体降级（仅局域网功能可用）"
            return findings, snapshot
        if not self.enabled():
            snapshot["degraded_reason"] = "host.enabled=false，主机域已在配置中关闭"
            return findings, snapshot

        findings.extend(self._check_ports(ts, snapshot))
        findings.extend(self._check_auth(ts, snapshot))
        findings.extend(self._check_accounts(ts, snapshot))
        findings.extend(self._check_cron(ts, snapshot))
        findings.extend(self._check_firewall(ts, snapshot))
        return findings, snapshot

    # -- FR-08 监听端口 ---------------------------------------------------
    def _check_ports(self, ts, snapshot):
        findings = []
        ports = read_listening_ports()
        snapshot["ports"] = sorted(ports.values(), key=lambda p: (p["proto"], p["port"]))

        baseline = self.store.get_baseline("host.ports", default=None)
        configured = self.cfg.get("host.baseline_ports", []) or []
        if configured:
            baseline = {}
            for item in configured:
                if isinstance(item, str) and "/" in item:
                    proto, port = item.split("/", 1)
                    if port.isdigit():
                        baseline["%s/%d" % (proto.lower(), int(port))] = {
                            "proto": proto.lower(), "port": int(port), "process": ""}
                elif isinstance(item, dict) and "port" in item:
                    proto = (item.get("proto") or "tcp").lower()
                    baseline["%s/%d" % (proto, int(item["port"]))] = {
                        "proto": proto, "port": int(item["port"]),
                        "process": item.get("process", "")}

        if baseline is None:
            # 首次运行：把当前端口快照记为基线
            self.store.set_baseline("host.ports", ports)
            snapshot["baseline_just_created"] = True
            return findings

        new_keys = sorted(set(ports) - set(baseline))
        snapshot["new_ports"] = [ports[k] for k in new_keys]
        for key in new_keys:
            info = ports[key]
            if self.store.is_suppressed("FR-08", key):
                continue
            findings.append(Finding(
                "FR-08", "host", LEVEL_NOTICE,
                "新增监听端口 %s" % key,
                "端口：%d\n协议：%s\n进程：%s\n"
                "处置：确认是不是自己刚启动的服务；不是的话用 `ss -lntup | grep :%d` "
                "看清是哪个进程，再决定要不要停掉。" % (
                    info["port"], info["proto"], info["process"] or "未知（需 root 才能看到）",
                    info["port"]),
                target_key=key,
            ))
        # 基线里已经消失的端口：更新基线但不告警（属于正常停服）
        if new_keys:
            merged = dict(baseline)
            merged.update(ports)
            self.store.set_baseline("host.ports", merged)
        return findings

    # -- FR-09 SSH 爆破与异地登录 ----------------------------------------
    def _check_auth(self, ts, snapshot):
        findings = []
        paths = self.cfg.get("host.auth_log_paths", []) or []
        skip_history = bool(self.cfg.get("host.auth_first_run_skip_history", True))
        result = read_auth_log(self.store, paths, skip_history=skip_history)
        snapshot["auth"] = {
            "path": result.path,
            "lines_read": result.lines_read,
            "failures": result.failures,
            "success": result.success,
            "baseline": result.baseline,
        }
        if not result.path:
            return findings

        threshold = util.safe_int(self.cfg.get("thresholds.ssh_fail_count", 8), 8)
        for ip, count in sorted(result.failures.items(), key=lambda kv: -kv[1]):
            if count < threshold:
                continue
            if self.store.is_suppressed("FR-09", ip):
                continue
            users = "、".join(sorted(result.failure_users.get(ip, []))) or "未知"
            findings.append(Finding(
                "FR-09", "host", LEVEL_NOTICE,
                "SSH 认证失败 %d 次（%s）" % (count, ip),
                "来源 IP：%s\n失败次数：%d\n尝试账号：%s\n阈值：%d\n"
                "处置：如果这是外网 IP，说明有人在爆破你的 SSH；"
                "确认自己没在输错密码的话，建议改端口或关掉密码登录只留密钥。" % (
                    ip, count, users, threshold),
                target_key=ip,
                src_ip=ip,
            ))

        for ip, user in result.success:
            if self.store.is_suppressed("FR-09-LOGIN", ip):
                continue
            findings.append(Finding(
                "FR-09-LOGIN", "host", LEVEL_HIGH,
                "SSH 成功登录：%s@%s" % (user, ip),
                "来源 IP：%s\n登录账号：%s\n时间：%s\n"
                "处置：确认这次登录是不是你自己或家人做的；"
                "不是的话立刻改密码、踢掉会话，并检查 /home/%s 下的 authorized_keys。" % (
                    ip, user, util.fmt_ts(ts), user),
                target_key=ip,
                src_ip=ip,
            ))
        return findings

    # -- FR-10 账号与提权 -------------------------------------------------
    def _check_accounts(self, ts, snapshot):
        findings = []
        current = read_accounts()
        snapshot["accounts"] = {
            "user_count": len(current["users"]),
            "sudo_members": current["sudo"],
        }
        baseline = self.store.get_baseline("host.accounts", default=None)
        if baseline is None:
            self.store.set_baseline("host.accounts", current)
            snapshot["baseline_just_created"] = True
            return findings

        old_users = set(baseline.get("users", {}))
        new_users = sorted(set(current["users"]) - old_users)
        for name in new_users:
            if self.store.is_suppressed("FR-10", "user:" + name):
                continue
            info = current["users"][name]
            findings.append(Finding(
                "FR-10", "host", LEVEL_HIGH,
                "新增系统账号 %s" % name,
                "账号：%s\nUID：%d\n家目录：%s\nShell：%s\n"
                "处置：不是你自己建的就立刻 `userdel -r %s`，"
                "并检查 /etc/passwd 里还有没有别的陌生账号。" % (
                    name, info["uid"], info["home"], info["shell"], name),
                target_key="user:" + name,
            ))

        old_sudo = set(baseline.get("sudo", []))
        new_sudo = sorted(set(current["sudo"]) - old_sudo)
        for name in new_sudo:
            if self.store.is_suppressed("FR-10", "sudo:" + name):
                continue
            findings.append(Finding(
                "FR-10", "host", LEVEL_HIGH,
                "账号 %s 被加入提权组" % name,
                "账号：%s\n变更：加入 sudo/wheel/admin 组\n"
                "处置：不是你自己加的，立刻 `gpasswd -d %s sudo` 撤销，"
                "并确认这个账号是谁建的。" % (name, name),
                target_key="sudo:" + name,
            ))

        old_sig = baseline.get("sig", {})
        for path, meta in current["sig"].items():
            old = old_sig.get(path)
            if old and old.get("mtime") != meta.get("mtime"):
                if self.store.is_suppressed("FR-10", "file:" + path):
                    continue
                findings.append(Finding(
                    "FR-10", "host", LEVEL_HIGH,
                    "密码/权限文件被修改：%s" % path,
                    "文件：%s\n上次修改：%s\n本次修改：%s\n"
                    "处置：用 `ls -l %s` 看属主有没有变，"
                    "再对照备份确认改了什么。" % (
                        path, util.fmt_ts(old.get("mtime")), util.fmt_ts(meta.get("mtime")),
                        path),
                    target_key="file:" + path,
                ))

        # 每次都刷新基线，避免同一变更反复告警
        self.store.set_baseline("host.accounts", current)
        return findings

    # -- FR-11 计划任务 ---------------------------------------------------
    def _check_cron(self, ts, snapshot):
        findings = []
        cron_paths = self.cfg.get("host.cron_paths", []) or []
        timer_dirs = self.cfg.get("host.systemd_timer_dirs", []) or []
        bt_paths = self.cfg.get("host.bt_panel_paths", []) or []

        crons = read_cron_entries(cron_paths)
        timers = read_systemd_timers(timer_dirs)
        snapshot["cron"] = {
            "files": len(crons),
            "entries": sum(len(v) for v in crons.values()),
            "timers": sorted(timers),
        }

        baseline = self.store.get_baseline("host.cron", default=None)
        current = {"crons": crons, "timers": sorted(timers)}
        if baseline is None:
            self.store.set_baseline("host.cron", current)
            snapshot["baseline_just_created"] = True
            return findings

        old_crons = baseline.get("crons", {})
        for path, entries in crons.items():
            old_entries = set(old_crons.get(path, []))
            for entry in entries:
                if entry in old_entries:
                    continue
                key = "%s|%s" % (path, entry)
                if self.store.is_suppressed("FR-11", key):
                    continue
                if _is_bt_related(entry, bt_paths):
                    continue  # FR-13 宝塔活动白名单
                findings.append(Finding(
                    "FR-11", "host", LEVEL_NOTICE,
                    "计划任务新增条目",
                    "位置：%s\n条目：%s\n"
                    "处置：不是你自己加的，先看它执行什么命令，"
                    "确认无害再决定留不留。" % (path, util.truncate(entry, 300)),
                    target_key=key,
                ))

        old_timers = set(baseline.get("timers", []))
        for name in sorted(set(timers) - old_timers):
            if self.store.is_suppressed("FR-11", "timer:" + name):
                continue
            if _is_bt_related(name, bt_paths):
                continue
            findings.append(Finding(
                "FR-11", "host", LEVEL_NOTICE,
                "新增 systemd 定时器 %s" % name,
                "单元：%s\n路径：%s\n"
                "处置：用 `systemctl cat %s` 看它跑什么，"
                "再用 `systemctl status %s` 看是否在运行。" % (
                    name, timers[name], name, name),
                target_key="timer:" + name,
            ))

        self.store.set_baseline("host.cron", current)
        return findings

    # -- FR-12 防火墙规则 -------------------------------------------------
    def _check_firewall(self, ts, snapshot):
        findings = []
        hint = self.cfg.get("host.firewall_cmd", "") or ""
        label, text = _firewall_snapshot(hint)
        snapshot["firewall"] = {"source": label, "rule_count": len(_normalize_firewall(text))}
        if not label:
            return findings

        lines = _normalize_firewall(text)
        current = {"source": label, "lines": lines}
        baseline = self.store.get_baseline("host.firewall", default=None)
        if baseline is None:
            self.store.set_baseline("host.firewall", current)
            snapshot["baseline_just_created"] = True
            return findings

        old_lines = set(baseline.get("lines", []))
        added = [ln for ln in lines if ln not in old_lines]
        removed = [ln for ln in baseline.get("lines", []) if ln not in set(lines)]
        if not added and not removed:
            self.store.set_baseline("host.firewall", current)
            return findings

        bt_paths = self.cfg.get("host.bt_panel_paths", []) or []
        added_bt = [ln for ln in added if _is_bt_related(ln, bt_paths)]
        added_real = [ln for ln in added if ln not in added_bt]
        removed_real = [ln for ln in removed if not _is_bt_related(ln, bt_paths)]

        if added_real or removed_real:
            key = "fw-%s" % util.sha256_text("\n".join(sorted(added_real + removed_real)))[:12]
            if not self.store.is_suppressed("FR-12", key):
                detail = ["来源：%s" % label]
                if added_real:
                    detail.append("新增规则：\n  " + "\n  ".join(
                        util.truncate(x, 200) for x in added_real[:10]))
                if removed_real:
                    detail.append("移除规则：\n  " + "\n  ".join(
                        util.truncate(x, 200) for x in removed_real[:10]))
                detail.append("处置：确认是不是你自己或宝塔面板刚做的调整；"
                              "不是的话立刻检查这台机器是不是被人动过。")
                findings.append(Finding(
                    "FR-12", "host", LEVEL_NOTICE,
                    "防火墙规则变更（%d 增 %d 删）" % (len(added_real), len(removed_real)),
                    "\n".join(detail),
                    target_key=key,
                ))
        if added_bt:
            snapshot["firewall"]["bt_ignored"] = len(added_bt)

        self.store.set_baseline("host.firewall", current)
        return findings
