# -*- coding: utf-8 -*-
"""通用工具：命令执行、文件读取、IP/MAC 处理、时间与脱敏。

全部只用标准库，兼容 Python 3.8+，Linux 为主要平台，Windows 降级运行。
"""
import hashlib
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time
from datetime import datetime, timedelta

IS_WINDOWS = platform.system().lower().startswith("win")
IS_LINUX = platform.system().lower() == "linux"

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


# --------------------------------------------------------------------------
# 时间
# --------------------------------------------------------------------------
def now_ts():
    """当前 Unix 秒（整数）。"""
    return int(time.time())


def fmt_ts(ts, fmt="%Y-%m-%d %H:%M:%S"):
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(int(ts)).strftime(fmt)
    except (ValueError, OSError, OverflowError):
        return "-"


def day_str(ts=None):
    """返回 YYYY-MM-DD。"""
    if ts is None:
        ts = now_ts()
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d")


def hour_key(ts=None):
    """返回 YYYY-MM-DD HH:00，用于流量按小时聚合。"""
    if ts is None:
        ts = now_ts()
    return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:00")


def parse_day_range(day):
    """把 'YYYY-MM-DD' 解析成 (起, 止) Unix 秒，左闭右开。"""
    start = datetime.strptime(day, "%Y-%m-%d")
    end = start + timedelta(days=1)
    return int(start.timestamp()), int(end.timestamp())


def in_night(ts=None):
    """夜间策略窗口：23:00 至次日 07:00。"""
    if ts is None:
        ts = now_ts()
    hour = datetime.fromtimestamp(int(ts)).hour
    return hour >= 23 or hour < 7


# --------------------------------------------------------------------------
# 命令与文件
# --------------------------------------------------------------------------
def run_cmd(args, timeout=8):
    """执行命令，返回 (returncode, stdout, stderr)。永不抛异常。"""
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return -1, "", "timeout"
        return (
            proc.returncode,
            out.decode("utf-8", "replace"),
            err.decode("utf-8", "replace"),
        )
    except (OSError, ValueError) as exc:  # 命令不存在等
        return -2, "", str(exc)


def which(name):
    """判断命令是否可用。"""
    for path in os.environ.get("PATH", "").split(os.pathsep):
        if not path:
            continue
        full = os.path.join(path, name)
        if os.path.isfile(full) and os.access(full, os.X_OK):
            return full
        if IS_WINDOWS and os.path.isfile(full + ".exe"):
            return full + ".exe"
    return None


def read_text(path, default=""):
    """读取文本文件，失败返回 default。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except (OSError, IOError):
        return default


def read_lines(path, default=None):
    text = read_text(path)
    if not text:
        return default if default is not None else []
    return text.splitlines()


def file_sig(path):
    """返回 (inode, size, mtime)；文件不存在返回 None。"""
    try:
        st = os.stat(path)
        return (int(st.st_ino), int(st.st_size), int(st.st_mtime))
    except OSError:
        return None


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def ensure_dir(path):
    if path and not os.path.isdir(path):
        try:
            os.makedirs(path)
        except OSError:
            pass
    return path


def load_json(path, default=None):
    text = read_text(path)
    if not text.strip():
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


def save_json(path, data):
    ensure_dir(os.path.dirname(path))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


# --------------------------------------------------------------------------
# IP / MAC
# --------------------------------------------------------------------------
def normalize_mac(mac):
    """统一成小写冒号分隔；非法返回空串。"""
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(cleaned) != 12:
        return ""
    out = ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))
    return out if _MAC_RE.match(out) else ""


def is_random_mac(mac):
    """本地管理地址（第二个十六进制位为 2/6/A/E），常见于手机隐私随机 MAC。"""
    mac = normalize_mac(mac)
    if not mac:
        return False
    return mac[1] in ("2", "6", "a", "e")


def mac_oui(mac):
    mac = normalize_mac(mac)
    return mac[:8].upper() if mac else ""


def is_private_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def mask_public_ip(ip):
    """公网 IP 打码：保留前三段，末段替换为 x（FR-33 / 7.3）。"""
    if not ip or not is_public_ip(ip):
        return ip
    if ":" in ip:  # IPv6 简化处理
        parts = ip.split(":")
        return ":".join(parts[:3]) + ":x"
    parts = ip.split(".")
    if len(parts) != 4:
        return ip
    return ".".join(parts[:3]) + ".x"


def same_subnet(ip, net):
    """判断 ip 是否属于网段（net 形如 '192.168.1.0/24'）。"""
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)
    except (ValueError, TypeError):
        return False


def is_broadcast_or_network(ip, net):
    try:
        network = ipaddress.ip_network(net, strict=False)
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return True
    return addr == network.network_address or addr == network.broadcast_address


def reverse_lookup(ip, timeout=1.0):
    """反向解析主机名，失败返回空串。"""
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, socket.timeout, OSError):
        return ""
    finally:
        socket.setdefaulttimeout(old)


# --------------------------------------------------------------------------
# 杂项
# --------------------------------------------------------------------------
def human_bytes(num):
    try:
        num = float(num)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024.0:
            return "%.1f %s" % (num, unit)
        num /= 1024.0
    return "%.1f PB" % num


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def truncate(text, limit):
    text = text or ""
    return text if len(text) <= limit else text[: limit - 1] + "…"


class Periodic(object):
    """简单的"到点执行"判定器，用于日报与清理等每日任务。"""

    def __init__(self, hour, minute):
        self.hour = hour
        self.minute = minute
        self._last = None

    def due(self, ts=None):
        if ts is None:
            ts = now_ts()
        moment = datetime.fromtimestamp(int(ts))
        key = moment.strftime("%Y-%m-%d")
        if self._last == key:
            return False
        if moment.hour == self.hour and moment.minute == self.minute:
            self._last = key
            return True
        return False


class Debouncer(object):
    """线程安全的"每日只做一次"标记。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._done = set()

    def once(self, key):
        with self._lock:
            if key in self._done:
                return False
            self._done.add(key)
            return True

    def reset(self):
        with self._lock:
            self._done.clear()
