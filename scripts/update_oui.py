# -*- coding: utf-8 -*-
"""生成 config/oui.json（MAC 厂商表）。

内置表只覆盖常见家用设备（collectors/oui.py），实际家庭网络里的 MAC 前缀远不止这些。
本脚本从 IEEE 公开的 OUI 注册表拉全量数据，生成 config/oui.json 供 OuiTable 补充查询。

用法：
    python3 scripts/update_oui.py                    # 下载并生成
    python3 scripts/update_oui.py --from-file oui.csv  # 用本地文件生成

生成物 config/oui.json 不入 git（体积大、属于可再生数据），
需要时重跑本脚本即可。
"""
import argparse
import csv
import io
import json
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(ROOT, "config", "oui.json")

SOURCES = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "http://standards-oui.ieee.org/oui/oui.csv",
]

UA = "NetGuard-OUI-Updater/1.0"


def download(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def parse_csv(text):
    """返回 {前缀: 厂商名}。前缀统一成 AA:BB:CC。"""
    out = {}
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        prefix = (row.get("Assignment") or "").strip().upper()
        org = (row.get("Organization Name") or "").strip()
        if not prefix or not org:
            continue
        if len(prefix) != 6 or any(c not in "0123456789ABCDEF" for c in prefix):
            continue
        key = ":".join(prefix[i:i + 2] for i in range(0, 6, 2))
        # 去掉私有/保留条目，避免把 "Private" 当成厂商显示
        if org.lower() in ("private", "ieee registration authority"):
            continue
        out[key] = org
    return out


def main():
    parser = argparse.ArgumentParser(description="生成 config/oui.json")
    parser.add_argument("--from-file", help="用本地 CSV 文件生成，不联网")
    parser.add_argument("--out", default=DEFAULT_OUT, help="输出路径")
    args = parser.parse_args()

    text = ""
    if args.from_file:
        with open(args.from_file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        print("读取本地文件：%s" % args.from_file)
    else:
        for url in SOURCES:
            try:
                print("下载：%s" % url)
                text = download(url).decode("utf-8", "replace")
                break
            except Exception as exc:  # noqa: BLE001
                print("  失败：%s" % exc, file=sys.stderr)
        if not text:
            print("所有来源都失败，内置表继续可用。", file=sys.stderr)
            return 1

    table = parse_csv(text)
    if not table:
        print("没有解析出任何条目，CSV 格式可能变了。", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(table, fh, ensure_ascii=False, indent=0, sort_keys=True)
    os.replace(tmp, args.out)
    size = os.path.getsize(args.out)
    print("生成 %s：%d 条厂商前缀（%.1f MB）" % (args.out, len(table), size / 1048576.0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
