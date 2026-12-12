# -*- coding: utf-8 -*-
"""局域网设备域采集器（FR-01 ~ FR-07）。

全部基于被动读取 ARP 表与路由表 + ping 唤醒，不主动发包攻击、不做跨网段发现。
产出 Finding 列表与本轮设备快照，供引擎与看板使用。
"""
import ipaddress
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .. import util
from ..models import Finding
from ..store.db import LEVEL_HIGH, LEVEL_INFO, LEVEL_NOTICE
from .oui import OuiTable

# --------------------------------------------------------------------------
# 网络拓扑推断
# --------------------------------------------------------------------------
def _linux_default_route():
    """从 /proc/net/route 读默认网关与出接口。返回 (gateway_ip, iface) 或 ('','')。"""
    text = util.read_text("/proc/net/route")
    if not text:
        return "", ""
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        iface, dest, gateway = parts[0], parts[1], parts[2]
        if dest != "00000000":
            continue
        try:
            gw_int = int(gateway, 16)
        except ValueError:
            continue
        gw_ip = ".".join(str((gw_int >> shift) & 0xFF) for shift in (0, 8, 16, 24))
        return gw_ip, iface
    return "", ""


def _windows_default_route():
    code, out, _ = util.run_cmd(["route", "print", "-4"], timeout=6)
    if code != 0:
        return "", ""
    for line in out.splitlines():
        if line.strip().startswith("0.0.0.0"):
            parts = line.split()
            if len(parts) >= 5:
                return parts[2], parts[-1]
    return "", ""


def _iface_cidr_linux(iface):
    """从 `ip -4 addr show` 推断接口网段。"""
    code, out, _ = util.run_cmd(["ip", "-4", "addr", "show", "dev", iface], timeout=5)
    if code != 0:
        return ""
    match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", out)
    if not match:
        return ""
    try:
        net = ipaddress.ip_network("%s/%s" % (match.group(1), match.group(2)), strict=False)
        return str(net)
    except ValueError:
        return ""


def _iface_cidr_windows():
    """从 ipconfig 推断网段。

    不依赖中英文标签（Windows 控制台编码可能是 GBK，标签会变成乱码），
    只按"地址 / 掩码"的数值特征配对：255. 开头的是掩码，其余是地址，
    每个地址后面出现的第一个掩码就是它的掩码。
    """
    code, out, _ = util.run_cmd(["ipconfig"], timeout=6)
    if code != 0 or not out:
        return ""
    ipv4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    entries = []  # (行号, 是否掩码, 地址)
    for index, line in enumerate(out.splitlines()):
        for match in ipv4.finditer(line):
            addr = match.group(1)
            is_mask = addr.startswith("255.")
            entries.append((index, is_mask, addr))

    for index, is_mask, addr in entries:
        if is_mask:
            continue
        for index2, is_mask2, mask in entries:
            if index2 > index and is_mask2:
                try:
                    return str(ipaddress.ip_network("%s/%s" % (addr, mask), strict=False))
                except ValueError:
                    break
    return ""


def detect_topology(cfg):
    """返回 (cidr, gateway_ip, iface)。配置写死时优先用配置。"""
    cidr = cfg.get("network.cidr", "auto")
    gateway = cfg.get("network.gateway_ip", "auto")
    iface = ""

    if util.IS_LINUX:
        gw, iface = _linux_default_route()
        if gateway == "auto":
            gateway = gw
        if cidr == "auto":
            cidr = _iface_cidr_linux(iface) if iface else ""
    else:
        gw, iface = _windows_default_route()
        if gateway == "auto":
            gateway = gw
        if cidr == "auto":
            cidr = _iface_cidr_windows()

    if cidr in ("auto", "", None):
        cidr = ""
    if gateway in ("auto", "", None):
        gateway = ""
    # 兜底：网段推断失败但拿到了网关，按网关所在 /24 处理（家庭网络绝大多数是 /24）
    if not cidr and gateway:
        try:
            cidr = str(ipaddress.ip_network(gateway + "/24", strict=False))
        except ValueError:
            cidr = ""
    return cidr, gateway, iface


# --------------------------------------------------------------------------
# ARP 表读取
# --------------------------------------------------------------------------
def _arp_from_proc():
    """读 /proc/net/arp。返回 {ip: (mac, iface)}。"""
    out = {}
    text = util.read_text("/proc/net/arp")
    if not text:
        return out
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw, flags, mac, _mask, device = parts[:6]
        if flags == "0x0":  # 不完整条目
            continue
        norm = util.normalize_mac(mac)
        if not norm or norm == "00:00:00:00:00:00":
            continue
        out[ip] = (norm, device)
    return out


def _arp_from_ip_neigh():
    """读 `ip neigh`，能拿到状态更全的条目。"""
    out = {}
    code, text, _ = util.run_cmd(["ip", "neigh", "show"], timeout=5)
    if code != 0:
        return out
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        ip = parts[0]
        if "lladdr" not in parts:
            continue
        if "FAILED" in parts or "INCOMPLETE" in parts:
            continue
        mac = util.normalize_mac(parts[parts.index("lladdr") + 1])
        if not mac:
            continue
        iface = parts[parts.index("dev") + 1] if "dev" in parts else ""
        out[ip] = (mac, iface)
    return out


def _arp_from_windows():
    out = {}
    code, text, _ = util.run_cmd(["arp", "-a"], timeout=6)
    if code != 0:
        return out
    for line in text.splitlines():
        match = re.search(
            r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
        if not match:
            continue
        mac = util.normalize_mac(match.group(2))
        if mac and mac != "00:00:00:00:00:00":
            out[match.group(1)] = (mac, "")
    return out


def read_arp():
    """读取本机 ARP 表，返回 {ip: (mac, iface)}。"""
    if util.IS_LINUX:
        table = _arp_from_ip_neigh()
        if table:
            return table
        return _arp_from_proc()
    return _arp_from_windows()


# --------------------------------------------------------------------------
# ping 唤醒
# --------------------------------------------------------------------------
def _ping_one(ip, timeout_ms):
    if util.IS_WINDOWS:
        args = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        args = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    code, _, _ = util.run_cmd(args, timeout=max(2, timeout_ms // 1000 + 2))
    return code == 0


def ping_sweep(cidr, workers=64, timeout_ms=600):
    """并发 ping 唤醒本网段主机。返回可达 IP 集合。

    /24 网段 254 个地址、64 并发、单次超时 600ms，实测单轮 2~4 秒，满足
    "单轮扫描不超过 5 秒"的性能要求。
    """
    reachable = set()
    if not cidr:
        return reachable
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return reachable
    hosts = [str(ip) for ip in net.hosts()]
    if not hosts:
        return reachable
    # 大网段保护：只扫前 1024 个地址，避免 /16 之类的误配拖垮机器
    hosts = hosts[:1024]
    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
        for ip, ok in zip(hosts, pool.map(lambda h: _ping_one(h, timeout_ms), hosts)):
            if ok:
                reachable.add(ip)
    return reachable


def _resolve_batch(items, timeout=1.2, workers=16):
    """并发反向解析，整体限时。返回 {mac: 主机名}。

    DNS 解析在部分平台上不遵守 socket 超时（Windows 实测单次可达 4 秒以上），
    所以这里用守护线程 + 共享截止时间，超时就放弃：宁可主机名留空，
    也不能拖慢整轮扫描，更不能卡住进程退出。
    """
    out = {}
    if not items:
        return out
    results = {}
    lock = threading.Lock()

    def work(mac, ip):
        name = util.reverse_lookup(ip, 0.8)
        with lock:
            results[mac] = name or ""

    threads = []
    for mac, ip in list(items)[: max(1, workers) * 4]:
        thread = threading.Thread(target=work, args=(mac, ip), daemon=True)
        thread.start()
        threads.append(thread)

    deadline = time.time() + timeout
    for thread in threads:
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        thread.join(remaining)

    with lock:
        out.update(results)
    return out


# --------------------------------------------------------------------------
# 流量读取
# --------------------------------------------------------------------------
def _traffic_linux(iface=""):
    """读取指定网卡的累计收发字节数；iface 为空时统计除 lo 外的全部网卡。"""
    total = 0
    text = util.read_text("/proc/net/dev")
    if not text:
        return None
    matched = False
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        name = name.strip()
        if name == "lo":
            continue
        if iface and name != iface:
            continue
        matched = True
        parts = rest.split()
        if len(parts) < 9:
            continue
        try:
            rx = int(parts[0])
            tx = int(parts[8])
        except ValueError:
            continue
        total += rx + tx
    if iface and not matched:
        return None   # 指定的网卡不存在，别退回去统计全部，否则会重复计数
    return total


def _traffic_windows():
    code, out, _ = util.run_cmd(["netstat", "-e"], timeout=6)
    if code != 0:
        return None
    for line in out.splitlines():
        if "Bytes" in line or "字节" in line:
            parts = line.split()
            for token in parts:
                if token.isdigit():
                    return int(token)
    return None


def read_traffic_total(iface=""):
    """读取累计收发字节数（不含 loopback）。读不到返回 None。

    传入 iface 时只统计该网卡：宿主机上常有 docker0、br-* 等虚拟网卡，
    它们的流量与物理网卡重叠，全量相加会把同一份流量算两遍，触发假的流量突增。
    """
    if util.IS_LINUX:
        return _traffic_linux(iface)
    return _traffic_windows()


# --------------------------------------------------------------------------
# 采集器
# --------------------------------------------------------------------------
class LanCollector(object):
    """局域网设备域。"""

    category = "lan"

    def __init__(self, cfg, store, logger=None):
        self.cfg = cfg
        self.store = store
        self.log = logger
        self.oui = OuiTable(os.path.join(cfg.root, "config", "oui.json"))
        self._lock = threading.Lock()
        self._last_traffic = None
        self._last_traffic_ts = None

    # -- 白名单 -----------------------------------------------------------
    def whitelist_macs(self):
        """配置白名单 + 库内已信任设备。"""
        macs = set()
        for item in self.cfg.get("whitelist", []) or []:
            norm = util.normalize_mac((item or {}).get("mac", ""))
            if norm:
                macs.add(norm)
        for row in self.store.query("SELECT mac FROM devices WHERE trusted=1"):
            macs.add(row["mac"])
        return macs

    def alias_map(self):
        out = {}
        for item in self.cfg.get("whitelist", []) or []:
            norm = util.normalize_mac((item or {}).get("mac", ""))
            if norm and (item or {}).get("alias"):
                out[norm] = item["alias"]
        for row in self.store.query("SELECT mac, alias FROM devices WHERE alias != ''"):
            out[row["mac"]] = row["alias"]
        return out

    # -- 主流程 -----------------------------------------------------------
    def collect(self, ts=None):
        """执行一轮采集。返回 (findings, snapshot)。"""
        ts = ts or util.now_ts()
        findings = []
        cidr, gateway_ip, iface = detect_topology(self.cfg)
        snapshot = {
            "cidr": cidr,
            "gateway_ip": gateway_ip,
            "iface": iface,
            "devices": [],
            "online_count": 0,
            "unknown_count": 0,
            "random_mac_count": 0,
            "traffic_delta": 0,
            "reachable": True,
        }

        if not cidr:
            findings.append(Finding(
                "SYS-ERROR", "system", LEVEL_NOTICE,
                "无法推断本机网段",
                "既读不到路由表也读不到网卡地址，局域网监测本轮跳过。"
                "请在 config/config.json 的 network.cidr 写死网段，如 192.168.1.0/24。",
                target_key="lan-no-cidr",
            ))
            return findings, snapshot

        # 1) ping 唤醒
        workers = util.safe_int(self.cfg.get("network.scan_workers", 64), 64)
        timeout_ms = util.safe_int(self.cfg.get("network.ping_timeout_ms", 600), 600)
        reachable = ping_sweep(cidr, workers, timeout_ms)

        # 2) 读 ARP 表
        arp = read_arp()
        whitelist = self.whitelist_macs()
        aliases = self.alias_map()
        resolve = bool(self.cfg.get("network.resolve_hostname", True))

        devices = []
        mac_to_ips = {}
        need_resolve = []
        for ip, (mac, dev_iface) in arp.items():
            if not util.same_subnet(ip, cidr):
                continue
            if util.is_broadcast_or_network(ip, cidr):
                continue
            mac_to_ips.setdefault(mac, []).append(ip)
            is_random = util.is_random_mac(mac)
            vendor = self.oui.lookup(mac)
            is_new, first_seen, last_seen = self.store.upsert_device(
                mac, ip, "", vendor, is_random, ts)
            row = self.store.get_device(mac) or {}
            if resolve and is_new and not row.get("hostname"):
                need_resolve.append((mac, ip))
            trusted = bool(row.get("trusted")) or mac in whitelist
            devices.append({
                "mac": mac,
                "ip": ip,
                "hostname": row.get("hostname") or "",
                "vendor": vendor,
                "is_random": is_random,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "trusted": trusted,
                "alias": aliases.get(mac, row.get("alias") or ""),
                "is_new": is_new,
                "ping_ok": ip in reachable,
            })

        # 反向解析：并发 + 整体限时，避免 DNS 阻塞拖慢整轮扫描
        if need_resolve:
            resolved = _resolve_batch(need_resolve, timeout=1.5)
            for mac, hostname in resolved.items():
                if not hostname:
                    continue
                self.store.execute("UPDATE devices SET hostname=? WHERE mac=?", (hostname, mac))
                for dev in devices:
                    if dev["mac"] == mac:
                        dev["hostname"] = hostname

        # 同一 MAC 多 IP 只计一次在线（7.2 口径）
        online_macs = set(d["mac"] for d in devices)
        snapshot["devices"] = devices
        snapshot["online_count"] = len(online_macs)
        snapshot["random_mac_count"] = len(set(
            d["mac"] for d in devices if d["is_random"]))

        unknown = [d for d in devices if not d["trusted"]]
        snapshot["unknown_count"] = len(set(d["mac"] for d in unknown))

        # 3) FR-02 陌生设备即时告警（不等连续多轮，直接高危）
        for dev in unknown:
            if self.store.is_suppressed("FR-02", dev["mac"]):
                continue
            random_note = "（随机 MAC，可能是手机隐私功能）" if dev["is_random"] else ""
            findings.append(Finding(
                "FR-02", "lan", LEVEL_HIGH,
                "发现陌生设备 %s" % (dev["alias"] or dev["ip"]),
                "IP：%s\nMAC：%s\n厂商：%s%s\n首次出现：%s\n"
                "处置：确认是自己或家人的设备后，在看板设备页点「信任」并起别名；"
                "不认识就先在路由器里把它踢下线。" % (
                    dev["ip"], dev["mac"], dev["vendor"] or "未知厂商", random_note,
                    util.fmt_ts(dev["first_seen"])),
                target_key=dev["mac"],
                device_mac=dev["mac"],
            ))

        # 4) FR-07 随机 MAC 识别（单独标注，提示手机隐私功能）
        for dev in devices:
            if not dev["is_random"]:
                continue
            findings.append(Finding(
                "FR-07", "lan", LEVEL_INFO,
                "随机 MAC 设备 %s" % dev["ip"],
                "MAC：%s\n厂商：%s\n本地管理地址，通常是手机/平板的隐私随机 MAC 功能。"
                "若这是家人的设备，建议在该设备 Wi-Fi 设置里为家里网络关闭随机 MAC，"
                "否则每次换地址都会触发陌生设备告警。" % (
                    dev["mac"], dev["vendor"] or "未知厂商"),
                target_key="random-" + dev["mac"],
                device_mac=dev["mac"],
            ))

        # 5) FR-04 一 MAC 多 IP
        for mac, ips in mac_to_ips.items():
            if len(ips) < 2:
                continue
            if self.store.is_suppressed("FR-04", mac):
                continue
            findings.append(Finding(
                "FR-04", "lan", LEVEL_NOTICE,
                "同一网卡占用 %d 个地址" % len(ips),
                "MAC：%s\n占用 IP：%s\n同一张网卡占多个地址，可能是冒充多台主机，"
                "也可能是虚拟机或双栈配置。先确认这台设备是不是你的。" % (
                    mac, "、".join(sorted(ips))),
                target_key=mac,
                device_mac=mac,
            ))

        # 6) FR-03 网关 MAC 比对
        findings.extend(self._check_gateway(gateway_ip, arp, ts, snapshot))

        # 7) FR-05 流量突增
        findings.extend(self._check_traffic(ts, snapshot))

        return findings, snapshot

    # -- 网关 -------------------------------------------------------------
    def _check_gateway(self, gateway_ip, arp, ts, snapshot):
        findings = []
        if not gateway_ip:
            return findings
        entry = arp.get(gateway_ip)
        current_mac = entry[0] if entry else ""
        reachable = bool(current_mac)
        snapshot["gateway_reachable"] = reachable

        row = self.store.get_gateway() or {}
        baseline = util.normalize_mac(self.cfg.get("gateway.baseline_mac", "")) \
            or (row.get("baseline_mac") or "")
        changed_at = row.get("changed_at") or 0

        if not baseline:
            # 首次运行：把当前网关 MAC 记为基线
            if current_mac:
                self.store.save_gateway(gateway_ip, current_mac, current_mac, reachable, 0, ts)
                snapshot["gateway_baseline"] = current_mac
            return findings

        if current_mac and current_mac != baseline:
            changed_at = ts
            self.store.save_gateway(gateway_ip, current_mac, baseline, reachable, changed_at, ts)
            snapshot["gateway_baseline"] = baseline
            findings.append(Finding(
                "FR-03", "lan", LEVEL_HIGH,
                "网关 MAC 与基线不符",
                "网关 IP：%s\n基线 MAC：%s\n当前 MAC：%s\n发生时间：%s\n"
                "这可能是有人在做中间人窃听。先别转账、别登网银，"
                "确认是不是刚换了路由器或光猫；不是的话立刻断网排查。" % (
                    gateway_ip, baseline, current_mac, util.fmt_ts(ts)),
                target_key=gateway_ip,
            ))
        else:
            self.store.save_gateway(gateway_ip, current_mac or baseline, baseline,
                                    reachable, changed_at, ts)
            snapshot["gateway_baseline"] = baseline

        if not reachable:
            findings.append(Finding(
                "FR-03", "lan", LEVEL_NOTICE,
                "网关不可达",
                "网关 IP：%s\nARP 表中查不到网关 MAC，可能是断网、"
                "路由器重启，或这台机器的网线松了。" % gateway_ip,
                target_key="gw-unreachable-" + gateway_ip,
            ))
        return findings

    # -- 流量 -------------------------------------------------------------
    def _check_traffic(self, ts, snapshot):
        findings = []
        total = read_traffic_total(snapshot.get("iface") or "")
        if total is None:
            return findings
        with self._lock:
            prev = self._last_traffic
            prev_ts = self._last_traffic_ts
            self._last_traffic = total
            self._last_traffic_ts = ts
        if prev is None or prev_ts is None or total < prev:
            return findings  # 首轮或计数器回绕，不判定
        delta = total - prev
        elapsed = max(1, ts - prev_ts)
        snapshot["traffic_delta"] = delta
        self.store.add_traffic(util.hour_key(ts), delta)

        threshold = util.safe_int(
            self.cfg.get("thresholds.traffic_surge_bytes", 524288000), 524288000)
        if delta > threshold:
            findings.append(Finding(
                "FR-05", "lan", LEVEL_NOTICE,
                "流量突增 %s" % util.human_bytes(delta),
                "本轮增量：%s（%d 秒内）\n阈值：%s\n"
                "先想是不是在下载大文件或看高清视频；都不是的话，"
                "去设备页看谁在线。" % (
                    util.human_bytes(delta), elapsed, util.human_bytes(threshold)),
                target_key="traffic-surge",
            ))
        return findings
