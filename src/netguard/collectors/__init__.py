# -*- coding: utf-8 -*-
"""采集器包：三域监测。

- lan  局域网设备域（FR-01 ~ FR-07）
- host Ubuntu 主机域（FR-08 ~ FR-13）
- site 宝塔站点域（FR-14 ~ FR-19）

每个采集器只负责"取事实 + 判定异常"，产出统一结构的 Finding，
由 rules/engine.py 汇总、alerts/manager.py 去重升级与推送。
"""
