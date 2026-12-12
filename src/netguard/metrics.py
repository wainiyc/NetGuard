# -*- coding: utf-8 -*-
"""指标口径与安全评分（FR-27 / 5.3 / 7.2）。

三层要求，缺一层不算合格：
1. 名称准确，不用"风险指数"这类模糊词；
2. 口径可见，每个指标写明定义、算法、来源、频率；
3. 用途一句话，写清这个数字能拿来干什么。
"""
from . import util
from .store.db import LEVEL_HIGH

# --------------------------------------------------------------------------
# 指标口径表（看板指标卡的"说明"入口直接读这张表）
# --------------------------------------------------------------------------
METRICS = {
    "online_devices": {
        "name": "在线设备",
        "definition": "本轮 ARP 表中属于本网段且非广播地址的条目数",
        "algorithm": "同一 MAC 占多个 IP 只计一次",
        "source": "本机 ARP 表（Linux 读 ip neigh / /proc/net/arp，Windows 读 arp -a）",
        "frequency": "每轮扫描更新，默认 60 秒一轮",
        "usage": "比平时多出设备，先想是不是有人蹭网或新买了电器",
    },
    "unknown_devices": {
        "name": "陌生设备",
        "definition": "MAC 不在白名单中的设备数，含随机 MAC 设备",
        "algorithm": "按 MAC 去重计数；配置白名单与库内已信任设备都算白名单",
        "source": "ARP 表 + config/config.json 的 whitelist + 设备库 trusted 标记",
        "frequency": "每轮扫描更新",
        "usage": "非零就要处理，要么信任，要么排查",
    },
    "gateway_status": {
        "name": "网关状态",
        "definition": "网关 MAC 与基线是否一致，网关是否可达",
        "algorithm": "当前网关 MAC 与基线逐字节比对；ARP 表查不到网关视为不可达",
        "source": "路由表取网关 IP，ARP 表取当前 MAC，基线存事件库",
        "frequency": "每轮扫描更新",
        "usage": "异常说明有人在中间人窃听，先别转账和登网银",
    },
    "site_anomalies": {
        "name": "站点异常",
        "definition": "昨日命中站点规则的记录数，按类型分组",
        "algorithm": "对 site_hits 表按 rule_id 分组计数，时间范围为昨日 00:00–24:00",
        "source": "Nginx 访问日志增量采集后的命中记录",
        "frequency": "每轮增量采集，指标按天汇总",
        "usage": "出现 webshell 特征说明网站已被拿下，要立刻看代码",
    },
    "security_score": {
        "name": "安全评分",
        "definition": "满分 100，按扣分项累减，扣分明细逐条列出",
        "algorithm": "网关 MAC 不符扣 40；每台陌生设备扣 15；每个新增监听端口扣 10；"
                     "每条站点高危命中扣 10；流量突增扣 5。最低 0 分，90 分以上显示良好",
        "source": "本轮三域采集结果",
        "frequency": "每轮扫描更新",
        "usage": "用一个数看趋势，掉分时点开看是哪一项在扣",
    },
    "alert_counts": {
        "name": "告警条数",
        "definition": "按高危、注意、提示三级分别统计的告警条数",
        "algorithm": "对 alerts 表按 level 分组计数，同类告警 30 分钟内只记一条",
        "source": "规则引擎入库的告警记录",
        "frequency": "实时，随每轮扫描更新",
        "usage": "高危非零就要动手；注意是提醒；提示可以攒到白天看",
    },
    "traffic": {
        "name": "流量趋势",
        "definition": "按小时聚合的本机收发字节数",
        "algorithm": "每轮读取网卡累计字节数做差，累加到所在小时桶",
        "source": "Linux 读 /proc/net/dev，Windows 读 netstat -e",
        "frequency": "每轮采样，按小时聚合后长期保留",
        "usage": "看哪个时段流量异常，配合设备列表定位是谁在下载",
    },
    "monitor_health": {
        "name": "监控自身状态",
        "definition": "运行时长、单轮耗时、事件库体积、中断记录",
        "algorithm": "进程启动时间与当前时间做差；每轮记录耗时；统计数据库文件大小",
        "source": "进程与文件系统",
        "frequency": "每轮更新",
        "usage": "判断监控本身是否可靠，中断过要能看见",
    },
}


def metric(key):
    return METRICS.get(key, {})


# --------------------------------------------------------------------------
# 安全评分
# --------------------------------------------------------------------------
SCORE_RULES = [
    ("gateway_mismatch", "网关 MAC 与基线不符", 40),
    ("unknown_device", "陌生设备", 15),
    ("new_port", "新增监听端口", 10),
    ("site_high", "站点高危命中", 10),
    ("traffic_surge", "流量突增", 5),
]


def security_score(snapshot_lan, snapshot_host, snapshot_site):
    """按 7.2 口径计算安全评分。

    返回 {'score': int, 'grade': str, 'deductions': [{'key','label','count','points'}]}
    """
    deductions = []

    # 网关 MAC 不符：扣 40（一次性，不按次数累加）
    gateway_bad = 0
    for finding in snapshot_lan.get("findings", []):
        if finding.rule_id == "FR-03" and "不符" in finding.title:
            gateway_bad = 1
            break
    if gateway_bad:
        deductions.append({"key": "gateway_mismatch", "label": "网关 MAC 与基线不符",
                           "count": 1, "points": 40})

    unknown = int(snapshot_lan.get("unknown_count", 0) or 0)
    if unknown:
        deductions.append({"key": "unknown_device", "label": "陌生设备",
                           "count": unknown, "points": 15 * unknown})

    new_ports = len(snapshot_host.get("new_ports", []) or [])
    if new_ports:
        deductions.append({"key": "new_port", "label": "新增监听端口",
                           "count": new_ports, "points": 10 * new_ports})

    site_high = int(snapshot_site.get("high_hits", 0) or 0)
    if site_high:
        deductions.append({"key": "site_high", "label": "站点高危命中",
                           "count": site_high, "points": 10 * site_high})

    surge = 1 if snapshot_lan.get("traffic_surge") else 0
    if surge:
        deductions.append({"key": "traffic_surge", "label": "流量突增",
                           "count": 1, "points": 5})

    total = sum(item["points"] for item in deductions)
    score = max(0, 100 - total)
    if score >= 90:
        grade = "良好"
    elif score >= 70:
        grade = "一般"
    elif score >= 40:
        grade = "偏弱"
    else:
        grade = "危险"
    return {"score": score, "grade": grade, "deductions": deductions}


# --------------------------------------------------------------------------
# 汇总视图
# --------------------------------------------------------------------------
def overview(store, lan_snapshot, host_snapshot, site_snapshot, now=None):
    """总览页需要的全部数字，每个都带口径。"""
    now = now or util.now_ts()
    day_start, day_end = util.parse_day_range(util.day_str(now - 86400))
    today_start, _ = util.parse_day_range(util.day_str(now))

    score = security_score(lan_snapshot, host_snapshot, site_snapshot)

    counts_today = {}
    for level, key in ((3, "high"), (2, "notice"), (1, "info")):
        counts_today[key] = store.count_alerts(today_start, None, level=level)

    site_yesterday = store.query(
        "SELECT rule_id, COUNT(*) AS n FROM site_hits WHERE ts>=? AND ts<? GROUP BY rule_id",
        (day_start, day_end),
    )
    site_today = store.query(
        "SELECT rule_id, COUNT(*) AS n FROM site_hits WHERE ts>=? GROUP BY rule_id",
        (today_start,),
    )

    return {
        "online_devices": {
            "value": lan_snapshot.get("online_count", 0),
            "metric": METRICS["online_devices"],
        },
        "unknown_devices": {
            "value": lan_snapshot.get("unknown_count", 0),
            "metric": METRICS["unknown_devices"],
        },
        "gateway": {
            "value": "正常" if not any(
                f.rule_id == "FR-03" for f in lan_snapshot.get("findings", [])) else "异常",
            "reachable": lan_snapshot.get("gateway_reachable", True),
            "gateway_ip": lan_snapshot.get("gateway_ip", ""),
            "current_mac": lan_snapshot.get("gateway_current_mac", ""),
            "baseline_mac": lan_snapshot.get("gateway_baseline", ""),
            "metric": METRICS["gateway_status"],
        },
        "site_anomalies": {
            "value": sum(row["n"] for row in site_today),
            "yesterday": site_yesterday,
            "today": site_today,
            "metric": METRICS["site_anomalies"],
        },
        "security_score": {
            "value": score["score"],
            "grade": score["grade"],
            "deductions": score["deductions"],
            "metric": METRICS["security_score"],
        },
        "alert_counts": {
            "value": counts_today,
            "metric": METRICS["alert_counts"],
        },
        "traffic": {
            "value": store.traffic_series(24),
            "metric": METRICS["traffic"],
        },
        "monitor_health": {
            "value": {
                "uptime_seconds": now - store.get_state_int("started_at", now),
                "last_run_ts": store.get_state_int("last_run_ts", 0),
                "last_run_ms": store.get_state_int("last_run_ms", 0),
                "db_size": store.db_size(),
                "outage": store.get_state("outage_banner", ""),
            },
            "metric": METRICS["monitor_health"],
        },
        "level_high": LEVEL_HIGH,
    }
