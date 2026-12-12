#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NetGuard 启动入口。

宝塔 Python 项目启动命令：
    python3 netguard.py watch web

零第三方依赖，直接用系统 Python 解释器运行，不需要虚拟环境。
"""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

from netguard.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
