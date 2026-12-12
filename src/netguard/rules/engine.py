# -*- coding: utf-8 -*-
"""规则引擎。

规则本身散落在各采集器里（判定逻辑离数据最近），这里负责统一收口：
- 规则注册表：编号 → 名称、默认级别、类别、口径说明
- 入库前过滤：已被标为误报的同类问题不再上抛
- 级别归一：不允许出现 3 级以外的值
"""
from ..models import RULE_META, Finding, rule_category, rule_desc, rule_name
from ..store.db import LEVEL_HIGH, LEVEL_INFO

MAX_LEVEL = LEVEL_HIGH


class RuleEngine(object):
    """规则收口层。"""

    def __init__(self, store=None):
        self.store = store

    # -- 注册表 -----------------------------------------------------------
    @staticmethod
    def rules():
        return dict(RULE_META)

    @staticmethod
    def describe(rule_id):
        return {
            "rule_id": rule_id,
            "name": rule_name(rule_id),
            "category": rule_category(rule_id),
            "desc": rule_desc(rule_id),
        }

    # -- 过滤 -------------------------------------------------------------
    def filter(self, findings):
        """去掉已抑制的同类问题，并归一级别。"""
        out = []
        for finding in findings:
            if self.store and self.store.is_suppressed(finding.rule_id, finding.target_key):
                continue
            if finding.level > MAX_LEVEL:
                finding.level = MAX_LEVEL
            if finding.level < LEVEL_INFO:
                finding.level = LEVEL_INFO
            out.append(finding)
        return out

    def evaluate(self, findings):
        """入口：过滤 + 按级别降序排序（高危在前）。"""
        kept = self.filter(findings)
        kept.sort(key=lambda f: -f.level)
        return kept

    # -- 校验 -------------------------------------------------------------
    @staticmethod
    def validate(finding):
        """检查一条 Finding 是否完整，缺项返回错误说明列表。"""
        problems = []
        if not finding.rule_id:
            problems.append("缺少 rule_id")
        if finding.rule_id not in RULE_META:
            problems.append("规则编号未注册：%s" % finding.rule_id)
        if not finding.title:
            problems.append("缺少标题")
        if finding.category not in ("lan", "host", "site", "system", "alert", "web", "ai", "report"):
            problems.append("类别不合法：%s" % finding.category)
        if not (LEVEL_INFO <= finding.level <= MAX_LEVEL):
            problems.append("级别不合法：%s" % finding.level)
        return problems


def make_finding(rule_id, title, detail="", target_key="", device_mac="", src_ip="",
                 level=None, extra=None):
    """按注册表默认级别构造 Finding。"""
    meta = RULE_META.get(rule_id)
    category = meta[2] if meta else "system"
    default_level = meta[1] if meta else LEVEL_INFO
    return Finding(
        rule_id, category, level if level is not None else default_level,
        title, detail, target_key=target_key, device_mac=device_mac,
        src_ip=src_ip, extra=extra,
    )
