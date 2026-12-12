# -*- coding: utf-8 -*-
"""统一数据结构：Finding（一条异常事实）。

采集器只产出 Finding，不直接写库、不直接推送。
字段含义见 docs/DEV_GUIDE.md「核心数据结构」。
"""
from .store.db import LEVEL_HIGH, LEVEL_INFO, LEVEL_NOTICE


class Finding(object):
    """一条待告警的异常。

    rule_id   规则编号，如 FR-02、FR-09-LOGIN
    category  lan / host / site / system
    level     3 高危 / 2 注意 / 1 提示
    title     一句话结论（看板与推送标题）
    detail    明细，可多行
    target_key 去重键：同规则 + 同目标视为同一告警
    device_mac 关联设备 MAC（局域网域）
    src_ip     来源 IP（主机域 / 站点域）
    """

    __slots__ = ("rule_id", "category", "level", "title", "detail",
                 "target_key", "device_mac", "src_ip", "extra")

    def __init__(self, rule_id, category, level, title, detail="",
                 target_key="", device_mac="", src_ip="", extra=None):
        self.rule_id = rule_id
        self.category = category
        self.level = level
        self.title = title
        self.detail = detail
        self.target_key = target_key or title
        self.device_mac = device_mac
        self.src_ip = src_ip
        self.extra = extra or {}

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "level": self.level,
            "title": self.title,
            "detail": self.detail,
            "target_key": self.target_key,
            "device_mac": self.device_mac,
            "src_ip": self.src_ip,
            "extra": self.extra,
        }

    def __repr__(self):
        return "<Finding %s L%d %s>" % (self.rule_id, self.level, self.title)


# 规则元数据：编号 → （名称, 默认级别, 类别, 口径说明）
RULE_META = {
    "FR-01": ("设备发现", LEVEL_INFO, "lan", "每轮 ping 唤醒后读取 ARP 表"),
    "FR-02": ("陌生设备", LEVEL_HIGH, "lan", "MAC 不在白名单即触发，不等连续多轮"),
    "FR-03": ("网关 MAC 比对", LEVEL_HIGH, "lan", "与基线不符立即高危"),
    "FR-04": ("一 MAC 多 IP", LEVEL_NOTICE, "lan", "同一网卡占用多个地址"),
    "FR-05": ("流量突增", LEVEL_NOTICE, "lan", "单轮增量超阈值"),
    "FR-06": ("设备信任与备注", LEVEL_INFO, "lan", "陌生设备可一键加白并起别名"),
    "FR-07": ("随机 MAC 识别", LEVEL_INFO, "lan", "本地管理地址单独标注"),
    "FR-08": ("监听端口监测", LEVEL_NOTICE, "host", "对比基线发现新增监听端口"),
    "FR-09": ("SSH 爆破", LEVEL_NOTICE, "host", "认证失败次数超阈值"),
    "FR-09-LOGIN": ("SSH 成功登录", LEVEL_HIGH, "host", "出现成功登录立即高危"),
    "FR-10": ("账号与提权变更", LEVEL_HIGH, "host", "新增用户、加入 sudo 组、密码文件变更"),
    "FR-11": ("计划任务新增", LEVEL_NOTICE, "host", "crontab 与 systemd 定时器新增条目"),
    "FR-12": ("防火墙规则变更", LEVEL_NOTICE, "host", "监听策略或放行规则变化"),
    "FR-13": ("宝塔活动白名单", LEVEL_INFO, "host", "面板目录下的常规变更视为正常"),
    "FR-14": ("日志增量采集", LEVEL_INFO, "site", "按 inode 与偏移增量读取"),
    "FR-15": ("可疑路径探测", LEVEL_HIGH, "site", "命中 .env、.git、phpmyadmin、备份包等"),
    "FR-16": ("Webshell 特征", LEVEL_HIGH, "site", "上传目录中出现脚本执行请求"),
    "FR-17": ("扫描与爆破", LEVEL_NOTICE, "site", "单 IP 短时间大量 404 或后台登录失败"),
    "FR-18": ("CC 与 5xx 突增", LEVEL_NOTICE, "site", "单 IP 高频请求或 5xx 比例异常"),
    "FR-19": ("日志检索", LEVEL_INFO, "site", "全部命中记录可按时间、类型、来源 IP 检索"),
    "FR-20": ("三级分级", LEVEL_INFO, "alert", "高危、注意、提示三级，颜色与图标双编码"),
    "FR-21": ("去重与升级", LEVEL_INFO, "alert", "30 分钟内只记一条只推一次，超 5 次升一级"),
    "FR-22": ("钉钉推送", LEVEL_INFO, "alert", "一屏内看完，同轮多条合并，失败降级"),
    "FR-23": ("夜间策略", LEVEL_INFO, "alert", "23:00 至 07:00 只推确定性攻击"),
    "FR-24": ("误报标记", LEVEL_INFO, "alert", "标为误报后自动加入白名单"),
    "FR-25": ("六页看板", LEVEL_INFO, "web", "总览、设备、告警、日志检索、日报、设置"),
    "FR-26": ("访问口令", LEVEL_INFO, "web", "首次访问输入口令，登录保持 30 天"),
    "FR-27": ("数据可解释", LEVEL_INFO, "web", "每个指标有口径说明与一句用途"),
    "FR-28": ("手机适配", LEVEL_INFO, "web", "窄屏切单列，表格转卡片"),
    "FR-29": ("断线标注", LEVEL_INFO, "web", "中断超过 5 分钟顶部标黄"),
    "FR-30": ("告警研判", LEVEL_INFO, "ai", "规则命中后打包上下文调用 DeepSeek"),
    "FR-31": ("每日日报", LEVEL_INFO, "report", "每天 07:30 生成并推送"),
    "FR-32": ("日志画像", LEVEL_INFO, "ai", "聚合异常统计交给模型归纳攻击手法（P2）"),
    "FR-33": ("脱敏与降级", LEVEL_INFO, "ai", "只发特征不发原文，失败退回纯规则结论"),
    "FR-34": ("来源标注", LEVEL_INFO, "ai", "区分规则判定与 AI 研判"),
    "SYS-OUTAGE": ("监控中断", LEVEL_NOTICE, "system", "进程中断超过 5 分钟"),
    "SYS-ERROR": ("采集异常", LEVEL_NOTICE, "system", "单轮采集出错，跳过并记录"),
}


def rule_name(rule_id):
    meta = RULE_META.get(rule_id)
    return meta[0] if meta else rule_id


def rule_desc(rule_id):
    meta = RULE_META.get(rule_id)
    return meta[3] if meta else ""


def rule_category(rule_id):
    meta = RULE_META.get(rule_id)
    return meta[2] if meta else "system"
