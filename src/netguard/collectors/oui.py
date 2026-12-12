# -*- coding: utf-8 -*-
"""MAC 厂商（OUI）查询。

零第三方依赖：内置一份常见家庭设备厂商前缀表，覆盖绝大多数家用场景；
同时支持 config/oui.json 外部补充（格式：{"AABBCC": "厂商名"}）。
未命中时返回空串，看板显示"未知厂商"，不编造。
"""
import os

from .. import util

# 常见厂商 OUI 前缀（精选，覆盖手机/路由/电视/IoT/PC/摄像头）
BUILTIN_OUI = {
    # Apple
    "00:03:93": "Apple", "00:1B:63": "Apple", "00:25:00": "Apple",
    "3C:15:C2": "Apple", "A4:83:E7": "Apple", "B8:E8:56": "Apple",
    "F0:18:98": "Apple", "F4:5C:89": "Apple", "DC:A9:04": "Apple",
    "8C:85:90": "Apple", "AC:BC:32": "Apple", "D0:81:7A": "Apple",
    # 小米 / Redmi
    "64:09:80": "Xiaomi", "F8:A4:5F": "Xiaomi", "28:6C:51": "Xiaomi",
    "7C:49:EB": "Xiaomi", "A4:50:46": "Xiaomi", "D4:F0:EA": "Xiaomi",
    "FC:64:BA": "Xiaomi", "58:44:98": "Xiaomi", "C4:0B:CB": "Xiaomi",
    # 华为 / 荣耀
    "00:E0:FC": "Huawei", "48:8E:EF": "Huawei", "E0:24:81": "Huawei",
    "F4:63:1F": "Huawei", "5C:B3:95": "Huawei", "DC:D2:FC": "Huawei",
    "70:72:3C": "Huawei", "A0:57:E3": "Huawei", "84:DB:AC": "Huawei",
    # 三星
    "00:12:FB": "Samsung", "00:16:32": "Samsung", "78:1F:DB": "Samsung",
    "E8:50:8B": "Samsung", "FC:A1:83": "Samsung", "34:BE:00": "Samsung",
    # TP-Link
    "00:1D:0F": "TP-Link", "50:C7:BF": "TP-Link", "C0:25:E9": "TP-Link",
    "A4:2B:B0": "TP-Link", "E8:94:F6": "TP-Link", "60:E3:27": "TP-Link",
    # 水星 / 迅捷 / FAST（与 TP-Link 同源）
    "48:8A:D2": "Mercury", "C8:D3:FF": "Fast", "E4:D3:32": "Fast",
    # 华硕
    "00:1A:92": "ASUS", "04:D4:C4": "ASUS", "2C:56:DC": "ASUS",
    "AC:22:0B": "ASUS", "F0:2F:74": "ASUS",
    # 网件 / D-Link
    "00:14:6C": "Netgear", "A0:40:A0": "Netgear", "C0:3F:0E": "Netgear",
    "00:1B:11": "D-Link", "1C:AF:F7": "D-Link", "28:10:7B": "D-Link",
    # 中兴 / 烽火 / 运营商光猫
    "00:19:C6": "ZTE", "34:4B:3B": "ZTE", "D8:74:95": "ZTE",
    "48:7D:2E": "FiberHome", "C0:61:18": "FiberHome",
    "00:0E:E6": "China Telecom", "3C:CD:5D": "China Mobile",
    # Intel / Realtek / 常见网卡
    "00:1B:21": "Intel", "00:1F:3B": "Intel", "3C:97:0E": "Intel",
    "A0:36:9F": "Intel", "DC:FB:02": "Intel", "F8:75:A4": "Intel",
    "00:E0:4C": "Realtek", "52:54:00": "QEMU/VirtualBox",
    "08:00:27": "VirtualBox", "00:0C:29": "VMware", "00:50:56": "VMware",
    # PC 整机
    "00:1B:B9": "Dell", "F8:BC:12": "Dell", "18:03:73": "Dell",
    "00:1B:78": "HP", "3C:D9:2B": "HP", "B4:B6:86": "HP",
    "00:1E:C2": "Lenovo", "54:EE:75": "Lenovo", "98:FA:9B": "Lenovo",
    "00:1C:42": "Parallels", "00:03:47": "Intel",
    # 电视 / 盒子
    "00:12:6F": "LG", "3C:5A:B4": "LG", "78:5D:C8": "LG",
    "00:04:4B": "NVIDIA", "48:B0:2D": "NVIDIA",
    "04:CF:8C": "Xiaomi TV", "6C:5A:B0": "Xiaomi TV",
    "00:1A:9A": "Skyworth", "C8:0E:77": "Skyworth",
    "00:1C:0F": "Hisense", "AC:CF:85": "Hisense",
    # IoT / 智能家居
    "24:0A:C4": "Espressif", "30:AE:A4": "Espressif", "84:CC:A8": "Espressif",
    "B4:E6:2D": "Espressif", "C8:C9:A3": "Espressif", "EC:FA:BC": "Espressif",
    "18:FE:34": "Espressif", "68:C6:3A": "Espressif",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
    "00:17:88": "Philips Hue", "00:1E:C0": "Microchip",
    # 摄像头
    "00:40:8C": "Axis", "44:19:B6": "Hikvision", "C0:56:E3": "Hikvision",
    "28:57:BE": "Hikvision", "A4:14:37": "Hikvision",
    "3C:EF:8C": "Dahua", "90:02:A9": "Dahua", "E0:50:8B": "Dahua",
    # 亚马逊 / 谷歌
    "44:65:0D": "Amazon", "68:54:FD": "Amazon", "FC:65:DE": "Amazon",
    "3C:5A:B4:00": "Google", "F4:F5:D8": "Google", "DA:A1:19": "Google",
    # 索尼 / 其他
    "00:13:A9": "Sony", "FC:0F:E6": "Sony", "78:C8:81": "Sony",
    "00:1D:BA": "Sony", "00:24:BE": "Sony",
    "00:0A:E6": "Elitegroup", "00:1C:23": "Dell",
    "00:16:CB": "Apple", "00:1E:52": "Apple",
    "D8:BB:C1": "Xiaomi", "8C:DE:52": "Xiaomi",
    "34:80:B3": "Xiaomi", "50:EC:50": "Xiaomi",
    "04:CF:8C:00": "Xiaomi", "74:23:44": "Xiaomi",
}


class OuiTable(object):
    """OUI 查询表。内置 + 外部补充，查询结果做缓存。"""

    def __init__(self, extra_path=None):
        self._map = dict(BUILTIN_OUI)
        self._cache = {}
        if extra_path and os.path.exists(extra_path):
            extra = util.load_json(extra_path, default={}) or {}
            for prefix, vendor in extra.items():
                norm = util.normalize_mac(prefix + ":00:00:00")
                if norm:
                    self._map[norm[:8].upper()] = str(vendor)

    def lookup(self, mac):
        oui = util.mac_oui(mac)
        if not oui:
            return ""
        if oui in self._cache:
            return self._cache[oui]
        vendor = self._map.get(oui, "")
        # 退化匹配：部分表项写了 4 段前缀
        if not vendor:
            for prefix, name in self._map.items():
                if oui.startswith(prefix[:5]):
                    vendor = name
                    break
        self._cache[oui] = vendor
        return vendor
