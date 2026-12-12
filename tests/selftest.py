# -*- coding: utf-8 -*-
"""NetGuard 静态自检与规则单测。

用法：python3 netguard.py selftest
全部用标准库，不依赖 pytest；在 Windows 开发机上也能跑（主机域/站点域只测逻辑）。
"""
import json
import os
import shutil
import sys
import tempfile
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from netguard import config as config_mod  # noqa: E402
from netguard import metrics, util  # noqa: E402
from netguard.ai.desensitize import Desensitizer  # noqa: E402
from netguard.alerts.dingtalk import DingTalkSender  # noqa: E402
from netguard.alerts.manager import AlertManager  # noqa: E402
from netguard.collectors import host as host_mod  # noqa: E402
from netguard.collectors import lan as lan_mod  # noqa: E402
from netguard.collectors import site as site_mod  # noqa: E402
from netguard.models import Finding  # noqa: E402
from netguard.report.daily import DailyReport  # noqa: E402
from netguard.rules.engine import RuleEngine  # noqa: E402
from netguard.scheduler import Engine  # noqa: E402
from netguard.store.db import (LEVEL_HIGH, LEVEL_INFO, LEVEL_NOTICE,  # noqa: E402
                               NOTIFY_SKIPPED_NIGHT, Store)

RESULTS = []


def check(name):
    def decorator(fn):
        RESULTS.append((name, fn))
        return fn
    return decorator


def make_cfg(tmp):
    data = json.loads(json.dumps(config_mod.DEFAULTS))
    data["paths"]["data_dir"] = os.path.join(tmp, "data")
    data["paths"]["log_dir"] = os.path.join(tmp, "logs")
    data["paths"]["db_file"] = os.path.join(tmp, "data", "test.db")
    data["dingtalk"]["enabled"] = False
    data["ai"]["enabled"] = False
    cfg = config_mod.Config(data, root=tmp)
    cfg.ensure_dirs()
    return cfg


# ---------------------------------------------------------------- 基础
@check("工具函数：MAC 归一化与随机 MAC 识别")
def _():
    assert util.normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert util.normalize_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    assert util.normalize_mac("zz:zz") == ""
    assert util.is_random_mac("02:11:22:33:44:55") is True
    assert util.is_random_mac("00:11:22:33:44:55") is False
    assert util.mac_oui("aa:bb:cc:dd:ee:ff") == "AA:BB:CC"


@check("工具函数：公网 IP 打码与内网保留")
def _():
    assert util.mask_public_ip("8.8.8.8") == "8.8.8.x"
    assert util.mask_public_ip("192.168.1.20") == "192.168.1.20"
    assert util.is_public_ip("8.8.8.8") is True
    assert util.is_private_ip("192.168.1.20") is True


@check("工具函数：夜间窗口判定")
def _():
    import time
    base = time.mktime((2026, 12, 12, 23, 30, 0, 0, 0, -1))
    assert util.in_night(base) is True
    base = time.mktime((2026, 12, 12, 6, 59, 0, 0, 0, -1))
    assert util.in_night(base) is True
    base = time.mktime((2026, 12, 12, 8, 0, 0, 0, 0, -1))
    assert util.in_night(base) is False


@check("配置：默认值完整且敏感项可打码")
def _():
    for key in ("network", "thresholds", "host", "site", "alerts",
                "dingtalk", "ai", "web", "report"):
        assert key in config_mod.DEFAULTS, "缺少配置段 %s" % key
    cfg = config_mod.Config(json.loads(json.dumps(config_mod.DEFAULTS)), root=ROOT)
    cfg.set("dingtalk.webhook", "https://example.com/hook")
    cfg.set("dingtalk.secret", "SECabcdef")
    redacted = json.dumps(cfg.redacted(), ensure_ascii=False)
    assert "https://example.com/hook" not in redacted
    assert "SECabcdef" not in redacted


@check("配置：口令哈希与校验")
def _():
    cfg = config_mod.Config(json.loads(json.dumps(config_mod.DEFAULTS)), root=ROOT)
    cfg.set("web.password_sha256", config_mod.hash_password("abc123"))
    assert config_mod.verify_password(cfg, "abc123") is True
    assert config_mod.verify_password(cfg, "abc124") is False


# ---------------------------------------------------------------- 存储
@check("存储：建表、写入与查询")
def _():
    tmp = tempfile.mkdtemp()
    try:
        store = Store(os.path.join(tmp, "t.db"))
        is_new, first, last = store.upsert_device(
            "aa:bb:cc:dd:ee:ff", "192.168.1.10", "tv", "Apple", False, 100)
        assert is_new is True and first == 100 and last == 100
        is_new, first, last = store.upsert_device(
            "aa:bb:cc:dd:ee:ff", "192.168.1.10", "tv", "Apple", False, 200)
        assert is_new is False and first == 100 and last == 200
        assert len(store.list_devices()) == 1
        store.set_device_trust("aa:bb:cc:dd:ee:ff", True, alias="客厅电视")
        row = store.get_device("aa:bb:cc:dd:ee:ff")
        assert row["trusted"] == 1 and row["alias"] == "客厅电视"
        store.set_state("k", "v")
        assert store.get_state("k") == "v"
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("告警：标记误报后从活动列表清除（exclude_status）")
def _():
    tmp = tempfile.mkdtemp()
    try:
        store = Store(os.path.join(tmp, "t.db"))
        base = {"level": 3, "rule_id": "FR-15", "category": "site", "title": "x",
                "detail": "", "target_key": "k", "device_mac": "", "src_ip": "",
                "first_ts": 100, "last_ts": 100, "count": 1, "status": "new",
                "notify_status": "sent", "ai_json": "", "created_ts": 100}
        store.insert_alert(base)
        other = dict(base, rule_id="FR-09", target_key="k2")
        store.insert_alert(other)
        assert len(store.list_alerts()) == 2
        # 把 FR-15 那条标为误报
        fp_row = [r for r in store.list_alerts() if r["rule_id"] == "FR-15"][0]
        first_id = fp_row["id"]
        store.set_alert_status(first_id, "false_positive")
        # 默认排除误报：只剩 FR-09
        active = store.list_alerts(exclude_status="false_positive")
        assert len(active) == 1 and active[0]["rule_id"] == "FR-09"
        # 显式查误报可见
        fps = store.list_alerts(status="false_positive")
        assert len(fps) == 1 and fps[0]["id"] == first_id
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("存储：流量与在线设备按小时聚合")
def _():
    tmp = tempfile.mkdtemp()
    try:
        store = Store(os.path.join(tmp, "t.db"))
        store.add_traffic("2026-12-12 10:00", 100)
        store.add_traffic("2026-12-12 10:00", 50)
        rows = store.traffic_series(10)
        assert rows[0]["bytes_total"] == 150 and rows[0]["samples"] == 2
        store.add_device_sample("2026-12-12 10:00", 5)
        store.add_device_sample("2026-12-12 10:00", 9)
        assert store.device_peak() == 9
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 规则
@check("站点：访问日志解析与查询参数剥离")
def _():
    line = ('203.0.113.9 - - [12/Dec/2026:10:00:01 +0800] '
            '"GET /upload/shell.php?cmd=whoami HTTP/1.1" 200 1234 '
            '"http://x/" "Mozilla/5.0"')
    entry = site_mod.parse_line(line)
    assert entry is not None
    assert entry["ip"] == "203.0.113.9"
    assert entry["path"] == "/upload/shell.php"
    assert entry["status"] == 200
    assert site_mod.parse_line("这不是日志") is None


@check("站点：命中规则判定（FR-15 / FR-16）")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        collector = site_mod.SiteCollector(cfg, store)
        cases = [
            ({"path": "/.env", "target": "/.env"}, "FR-15"),
            ({"path": "/.git/config", "target": "/.git/config"}, "FR-15"),
            ({"path": "/phpmyadmin/index.php", "target": "/phpmyadmin/index.php"}, "FR-15"),
            ({"path": "/backup/site.zip", "target": "/backup/site.zip"}, "FR-15"),
            ({"path": "/uploads/1.php", "target": "/uploads/1.php"}, "FR-16"),
            ({"path": "/attachment/x.jsp", "target": "/attachment/x.jsp"}, "FR-16"),
            ({"path": "/index.php", "target": "/index.php?cmd=whoami"}, "FR-16"),
            ({"path": "/static/app.js", "target": "/static/app.js"}, ""),
            ({"path": "/news/1.html", "target": "/news/1.html"}, ""),
        ]
        for entry, expect in cases:
            got = collector._match_entry(entry)
            assert got == expect, "%s 期望 %s 实际 %s" % (entry["path"], expect, got)
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("站点：增量读取按 inode 与偏移，日志轮转后重新定位")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        cfg.set("site.first_run_skip_history", False)   # 关掉跳历史，验证逐行读取
        store = Store(cfg.db_path)
        collector = site_mod.SiteCollector(cfg, store)
        log_path = os.path.join(tmp, "site.log")
        line = ('203.0.113.9 - - [12/Dec/2026:10:00:01 +0800] '
                '"GET /.env HTTP/1.1" 200 10 "-" "ua"\n')
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(line)
        first = collector._read_incremental(log_path)
        assert first["lines"] == 1 and first["offset"] > 0
        second = collector._read_incremental(log_path)
        assert second["lines"] == 0, "没有新内容时不应重复读取"
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
        third = collector._read_incremental(log_path)
        assert third["lines"] == 1
        # 模拟轮转：文件被重写
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(line)
        fourth = collector._read_incremental(log_path)
        assert fourth["rotated"] is True and fourth["lines"] == 1
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("站点：首次运行只建偏移基线，历史记录不算新告警")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        assert cfg.get("site.first_run_skip_history") is True
        store = Store(cfg.db_path)
        collector = site_mod.SiteCollector(cfg, store)
        log_path = os.path.join(tmp, "site.log")
        line = ('203.0.113.9 - - [12/Dec/2026:10:00:01 +0800] '
                '"GET /.env HTTP/1.1" 200 10 "-" "ua"\n')
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(line * 5)
        first = collector._read_incremental(log_path)
        assert first["baseline"] is True, "首次应只建基线"
        assert first["lines"] == 0 and first["entries"] == [], "历史行不应被解析"
        assert first["offset"] == os.path.getsize(log_path), "偏移应记到文件末尾"

        # 基线之后的新增内容照常分析
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
        second = collector._read_incremental(log_path)
        assert second["baseline"] is False
        assert second["lines"] == 1 and len(second["entries"]) == 1
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("主机：首次运行只建认证日志基线，历史爆破不算新告警")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        log_path = os.path.join(tmp, "auth.log")
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write("Dec 12 10:00:01 h sshd[1]: Failed password for invalid user "
                     "admin from 1.2.3.4 port 22 ssh2\n" * 20)
        first = host_mod.read_auth_log(store, [log_path], skip_history=True)
        assert first.baseline is True
        assert first.lines_read == 0 and not first.failures, "历史行不应被解析"
        assert store.get_offset(log_path)["offset"] == os.path.getsize(log_path)

        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write("Dec 12 10:00:02 h sshd[1]: Failed password for root "
                     "from 5.6.7.8 port 22 ssh2\n")
        second = host_mod.read_auth_log(store, [log_path], skip_history=True)
        assert second.baseline is False
        assert second.lines_read == 1
        assert second.failures.get("5.6.7.8") == 1
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("站点：扫描与爆破聚合判定（FR-17 / FR-18）")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        cfg.set("thresholds.site_404_count", 5)
        cfg.set("thresholds.site_cc_requests", 20)
        store = Store(cfg.db_path)
        collector = site_mod.SiteCollector(cfg, store)
        per_ip = {"1.2.3.4": {"total": 30, "404": 12, "login_fail": 0, "5xx": 0,
                              "bytes": 100, "site": "s", "paths": {}}}
        findings = collector._aggregate(per_ip)
        ids = [f.rule_id for f in findings]
        assert "FR-17" in ids and "FR-18" in ids
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("主机：认证日志正则解析")
def _():
    failed = "Dec 12 10:00:01 host sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
    match = host_mod._FAILED_RE.search(failed)
    assert match and match.group("ip") == "1.2.3.4"
    ok = "Dec 12 10:00:02 host sshd[1]: Accepted publickey for root from 5.6.7.8 port 22 ssh2"
    match2 = host_mod._ACCEPTED_RE.search(ok)
    assert match2 and match2.group("user") == "root" and match2.group("ip") == "5.6.7.8"


@check("主机：宝塔活动白名单判定（FR-13）")
def _():
    bt_paths = ["/www/server/panel"]
    assert host_mod._is_bt_related("/www/server/panel/task.py", bt_paths) is True
    assert host_mod._is_bt_related("bt-panel-cron", bt_paths) is True
    assert host_mod._is_bt_related("/usr/bin/curl http://evil", bt_paths) is False


@check("主机：防火墙快照归一化去掉计数器")
def _():
    text = "# comment\n*filter\n[0:0] -A INPUT -p tcp --dport 22 -j ACCEPT\n"
    lines = host_mod._normalize_firewall(text)
    assert any("dport 22" in ln for ln in lines)
    assert not any(ln.startswith("#") for ln in lines)


@check("局域网：ARP 解析与网段过滤")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        collector = lan_mod.LanCollector(cfg, store)
        assert util.same_subnet("192.168.1.5", "192.168.1.0/24") is True
        assert util.same_subnet("10.0.0.5", "192.168.1.0/24") is False
        assert util.is_broadcast_or_network("192.168.1.255", "192.168.1.0/24") is True
        assert collector.oui.lookup("00:03:93:11:22:33") == "Apple"
        assert collector.oui.lookup("ff:ff:ff:11:22:33") == ""
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("规则引擎：注册表完整、级别归一、误报抑制")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        engine = RuleEngine(store)
        rules = engine.rules()
        for rid in ("FR-01", "FR-02", "FR-03", "FR-08", "FR-09", "FR-10",
                    "FR-15", "FR-16", "FR-20", "FR-25", "FR-30", "FR-31", "FR-33"):
            assert rid in rules, "缺少规则 %s" % rid
        bad = Finding("FR-02", "lan", 9, "x")
        kept = engine.evaluate([bad])
        assert kept[0].level == 3
        store.add_suppression("FR-02", "aa:bb:cc:dd:ee:ff", "测试")
        again = engine.evaluate([Finding("FR-02", "lan", 3, "x",
                                         target_key="aa:bb:cc:dd:ee:ff")])
        assert again == []
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 告警
@check("告警：30 分钟去重、只推一次、超 5 次升级")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        manager = AlertManager(cfg, store, sender=None, ai=None)
        base = 1700000000
        finding = Finding("FR-02", "lan", LEVEL_HIGH, "陌生设备",
                          target_key="aa:bb:cc:dd:ee:ff", device_mac="aa:bb:cc:dd:ee:ff")
        first = manager.ingest([finding], base)
        assert len(first["created"]) == 1
        for i in range(1, 6):
            manager.ingest([finding], base + i * 60)
        alert = store.list_alerts(limit=10)[0]
        assert alert["count"] == 6, "累计次数应为 6，实际 %s" % alert["count"]
        # 第 6 次出现时级别已上调（原本就是最高级，保持 3）
        assert alert["level"] == 3
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("告警：注意级别累计超 5 次升一级")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        manager = AlertManager(cfg, store, sender=None, ai=None)
        base = 1700000000
        finding = Finding("FR-08", "host", LEVEL_NOTICE, "新增端口", target_key="tcp/8080")
        manager.ingest([finding], base)
        for i in range(1, 6):
            manager.ingest([finding], base + i * 60)
        alert = store.list_alerts(limit=10)[0]
        assert alert["count"] == 6
        assert alert["level"] == LEVEL_HIGH, "应升级为高危，实际 %s" % alert["level"]
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("告警：超过 30 分钟窗口重新记一条")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        manager = AlertManager(cfg, store, sender=None, ai=None)
        base = 1700000000
        finding = Finding("FR-02", "lan", LEVEL_HIGH, "陌生设备", target_key="mac1")
        manager.ingest([finding], base)
        manager.ingest([finding], base + 31 * 60)
        assert store.count_alerts() == 2
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("告警：夜间只推确定性攻击，其余推迟")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        manager = AlertManager(cfg, store, sender=None, ai=None)
        import time
        night = time.mktime((2026, 12, 12, 2, 0, 0, 0, 0, -1))
        findings = [
            Finding("FR-02", "lan", LEVEL_HIGH, "陌生设备", target_key="mac1"),
            Finding("FR-16", "site", LEVEL_HIGH, "Webshell", target_key="shell1"),
        ]
        result = manager.ingest(findings, night)
        statuses = {a["rule_id"]: a["notify_status"] for a in result["created"]}
        assert statuses["FR-02"] == NOTIFY_SKIPPED_NIGHT
        assert statuses["FR-16"] != NOTIFY_SKIPPED_NIGHT
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("告警：误报标记自动加白并可撤销")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        manager = AlertManager(cfg, store, sender=None, ai=None)
        store.upsert_device("aa:bb:cc:dd:ee:ff", "192.168.1.5", "", "", False, 100)
        finding = Finding("FR-02", "lan", LEVEL_HIGH, "陌生设备",
                          target_key="aa:bb:cc:dd:ee:ff", device_mac="aa:bb:cc:dd:ee:ff")
        result = manager.ingest([finding], 1000)
        alert_id = result["created"][0]["id"]
        marked = manager.mark_false_positive(alert_id)
        assert marked["device_trusted"] is True
        assert store.is_suppressed("FR-02", "aa:bb:cc:dd:ee:ff") is True
        assert store.get_device("aa:bb:cc:dd:ee:ff")["trusted"] == 1
        assert manager.undo_false_positive(marked["audit_id"]) is True
        assert store.is_suppressed("FR-02", "aa:bb:cc:dd:ee:ff") is False
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("告警：信任设备可撤销")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        manager = AlertManager(cfg, store, sender=None, ai=None)
        store.upsert_device("aa:bb:cc:dd:ee:ff", "192.168.1.5", "", "", False, 100)
        res = manager.trust_device("aa:bb:cc:dd:ee:ff", alias="电视")
        assert store.get_device("aa:bb:cc:dd:ee:ff")["trusted"] == 1
        manager.untrust_device("aa:bb:cc:dd:ee:ff", res["audit_id"])
        assert store.get_device("aa:bb:cc:dd:ee:ff")["trusted"] == 0
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 钉钉
@check("钉钉：关键词兜底与消息合并")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        cfg.set("dingtalk.enabled", True)
        cfg.set("dingtalk.webhook", "https://example.com/hook")
        cfg.set("dingtalk.keyword", "NetGuard")
        sender = DingTalkSender(cfg)
        alerts = [{"level": 3, "title": "陌生设备", "count": 1},
                  {"level": 2, "title": "新增端口", "count": 3}]
        text = sender.build_alert_text(alerts, keyword="NetGuard")
        assert "NetGuard" in text
        assert "🔴" in text and "🟡" in text
        assert "累计 3 次" in text
        # 加签 URL 里必须带 timestamp 与 sign
        url = sender._signed_url("https://example.com/hook", "SEC123")
        assert "timestamp=" in url and "sign=" in url
        store = Store(cfg.db_path)
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("钉钉：未启用时返回明确原因，不抛异常")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        sender = DingTalkSender(cfg)
        ok, channel, err = sender.send("标题", "正文")
        assert ok is False and channel == "none" and err
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- AI
@check("AI：脱敏（主机名编号化、公网 IP 打码、内网保留）")
def _():
    d = Desensitizer(enabled=True)
    d.register_hostnames(["my-laptop"])
    text = d.text("主机 my-laptop 从 8.8.8.8 访问了 192.168.1.20，厂商 Xiaomi")
    assert "my-laptop" not in text
    assert "主机1" in text
    assert "8.8.8.x" in text
    assert "192.168.1.20" in text
    assert "Xiaomi" in text


@check("AI：过滤编造的 CVE 编号")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        from netguard.ai.deepseek import DeepSeekAnalyzer
        ai = DeepSeekAnalyzer(cfg)
        data = ai._scrub({"cause": "可能是 CVE-2024-12345 漏洞", "actions": ["修复 CVE-2023-9999"]})
        assert "CVE-" not in json.dumps(data, ensure_ascii=False)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("AI：未配置时降级为纯规则结论，不抛异常")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        from netguard.ai.deepseek import DeepSeekAnalyzer
        ai = DeepSeekAnalyzer(cfg)
        assert ai.enabled is False
        assert ai.analyze_alert({"rule_id": "FR-02", "title": "x"}) == ""
        assert ai.summarize_daily({}) is None
        assert ai.status()["enabled"] is False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("设备库：AI 类型字段迁移、保存与清除")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        cols = [row["name"] for row in store.query("PRAGMA table_info(devices)")]
        for key in ("ai_type", "ai_type_reason", "ai_type_confidence",
                    "ai_fingerprint", "ai_profiled_ts"):
            assert key in cols, "老库缺少字段 %s" % key
        mac = "aa:bb:cc:dd:ee:ff"
        store.upsert_device(mac, "192.168.1.30", "tv", "Vendor", False, util.now_ts())
        assert len(store.list_devices_for_profiling(10)) == 1
        store.set_device_ai_profile(mac, "电视", "主机名像电视", "高", "fp1")
        device = store.get_device(mac)
        assert device["ai_type"] == "电视"
        assert device["ai_type_confidence"] == "高"
        assert device["ai_fingerprint"] == "fp1"
        assert store.list_devices_for_profiling(10) == []
        store.clear_device_ai_profile(mac)
        assert store.get_device(mac)["ai_type"] == ""
        assert len(store.list_devices_for_profiling(10)) == 1
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("AI：设备类型识别解析、类型白名单与主机名线索")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        from netguard.ai.deepseek import DeepSeekAnalyzer, DEVICE_TYPES
        cfg.set("ai.enabled", True)
        cfg.set("ai.api_key", "sk-test")
        ai = DeepSeekAnalyzer(cfg)
        assert "电视" in ai._hostname_hints("living-room-tv")
        assert "服务器/NAS" in ai._hostname_hints("raspberrypi")
        ai._call = lambda prompt, max_tokens=None, timeout=None: {
            "type": "路由器", "confidence": "高", "reason": "厂商是路由器厂商"}
        result = ai.profile_device({
            "mac": "aa:bb:cc:dd:ee:ff", "hostname": "router",
            "vendor": "TP-Link", "is_random": False})
        assert result["type"] == "路由器" and result["icon"] == "📡"
        assert result["fingerprint"]
        ai._call = lambda prompt, max_tokens=None, timeout=None: {
            "type": "外星设备", "confidence": "高", "reason": "x"}
        result = ai.profile_device({
            "mac": "11:22:33:44:55:66", "hostname": "", "vendor": "", "is_random": True})
        assert result["type"] == "其他设备" and "其他设备" in DEVICE_TYPES
        # 主机名不能以原文发给模型
        seen = {}

        def fake(prompt, max_tokens=None, timeout=None):
            seen["prompt"] = prompt
            return {"type": "手机", "confidence": "中", "reason": "x"}
        ai._call = fake
        ai.profile_device({"mac": "aa:bb:cc:dd:ee:ff", "hostname": "secret-home-pc",
                           "vendor": "Apple", "is_random": True})
        assert "secret-home-pc" not in seen["prompt"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("消息模板：告警/日报有层次、有表情、关键词兜底")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        sender = DingTalkSender(cfg)
        cfg.set("dingtalk.keyword", "HomeGuard")
        alerts = [{"level": 3, "title": "陌生设备", "count": 3,
                   "ai": json.dumps({"cause": "可能是新设备"}, ensure_ascii=False)}]
        text = sender.build_alert_text(alerts, keyword="HomeGuard")
        assert "## 🛡️" in text and "🚨" in text
        assert "累计 3 次" in text and "🤖 AI 研判" in text
        assert "HomeGuard" in text
        assert "🎉" in sender.build_test_text()
        report = DailyReport(cfg, Store(cfg.db_path), ai=None, sender=None)
        payload = {"day": "2026-12-11", "data": {
            "peak_online": 3, "new_device_count": 0, "offline_count": 1,
            "alerts": {"high": 0, "notice": 0, "info": 0, "total": 0},
            "traffic_peak": {"hour": "", "bytes": 0},
            "site_top3": [], "night_deferred": 0}, "compare": {}, "ai": None}
        daily = report.render_push_text(payload)
        assert "## 📊" in daily and "✅" in daily
        assert "AI 总结" not in daily
        assert len(daily) <= 600
        report.store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 指标与日报
@check("指标：安全评分按扣分项累减")
def _():
    lan = {"findings": [], "unknown_count": 2, "traffic_surge": True}
    host = {"new_ports": [{"port": 8080}]}
    site = {"high_hits": 1}
    result = metrics.security_score(lan, host, site)
    # 2 台陌生设备 30 + 端口 10 + 站点 10 + 流量 5 = 55
    assert result["score"] == 45, "实际 %s" % result["score"]
    assert len(result["deductions"]) == 4
    # 网关不符扣 40
    gw = Finding("FR-03", "lan", 3, "网关 MAC 与基线不符")
    result2 = metrics.security_score({"findings": [gw], "unknown_count": 0},
                                     {"new_ports": []}, {"high_hits": 0})
    assert result2["score"] == 60
    assert metrics.security_score({"findings": []}, {}, {})["score"] == 100


@check("指标：每个指标都有定义、算法、来源、频率、用途")
def _():
    for key, meta in metrics.METRICS.items():
        for field in ("name", "definition", "algorithm", "source", "frequency", "usage"):
            assert meta.get(field), "%s 缺少 %s" % (key, field)


@check("日报：数据齐全、推送正文不超过 600 字、AI 缺失时照发")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        report = DailyReport(cfg, store, ai=None, sender=None)
        payload = report.build("2026-12-11")
        data = payload["data"]
        for key in ("peak_online", "new_device_count", "offline_count",
                    "alerts", "traffic_peak", "site_top3"):
            assert key in data, "日报缺少 %s" % key
        text = report.render_push_text(payload)
        assert len(text) <= 600
        assert "AI 总结" not in text, "AI 不可用时不应出现 AI 段落"
        assert report.get("2026-12-11") is not None
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("日报：与上周同日对比，明显变化时标出")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        report = DailyReport(cfg, store, ai=None, sender=None)
        store.save_report("2026-12-04", {"day": "2026-12-04",
                                         "data": {"peak_online": 5, "alerts": {"total": 1}}})
        store.add_device_sample("2026-12-11 10:00", 12)
        payload = report.build("2026-12-11")
        compare = payload["compare"]
        assert compare["available"] is True
        assert compare["device_delta"] == 7
        assert compare["flagged"] is True
        assert any("设备数" in note for note in compare["notes"])
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 引擎与看板
@check("引擎：单轮检测不抛异常，三域互相独立")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        engine = Engine(cfg, logger=None)
        snapshot = engine.run_once()
        assert "lan" in snapshot and "host" in snapshot and "site" in snapshot
        assert snapshot["elapsed_ms"] >= 0
        engine.store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("引擎：断线补偿超过 5 分钟时看板标黄")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        engine = Engine(cfg, logger=None)
        now = util.now_ts()
        engine.store.set_state("last_run_ts", now - 900)
        result = engine.compensate_outage()
        assert result["outage_seconds"] >= 900
        assert "中断" in result["banner"]
        engine.store.set_state("last_run_ts", now - 60)
        result2 = engine.compensate_outage()
        assert result2["banner"] == ""
        engine.store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("看板：启动、口令登录、接口鉴权")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        cfg.set("web.port", 18765)
        cfg.set("web.host", "127.0.0.1")
        engine = Engine(cfg, logger=None)
        engine.run_once()
        from netguard.web import WebServer
        server = WebServer(engine, logger=None)
        server.start()
        try:
            import urllib.request
            import urllib.error

            base = "http://127.0.0.1:18765"

            def get(path):
                req = urllib.request.Request(base + path)
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            status, data = get("/api/health")
            assert status == 200 and data["ok"] is True

            status, data = get("/api/auth/status")
            assert data["password_configured"] is False

            status, data = get("/api/overview")
            assert status == 401, "未登录必须拒绝"

            body = json.dumps({"password": "abc123"}).encode("utf-8")
            req = urllib.request.Request(base + "/api/login", data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                cookie = resp.headers.get("Set-Cookie", "")
                assert "ng_session=" in cookie
            token = cookie.split("ng_session=")[1].split(";")[0]

            req = urllib.request.Request(base + "/api/overview",
                                         headers={"Cookie": "ng_session=" + token})
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                assert payload["ok"] is True
                assert "security_score" in payload["data"]
        finally:
            server.stop()
            engine.store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("看板：在线配置钉钉与 DeepSeek（保存、校验、不回显密钥）")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        cfg.path = os.path.join(tmp, "config.json")
        cfg.set("web.port", 18766)
        cfg.set("web.host", "127.0.0.1")
        engine = Engine(cfg, logger=None)
        from netguard.web import WebServer
        server = WebServer(engine, logger=None)
        server.start()
        try:
            import urllib.request
            import urllib.error

            base = "http://127.0.0.1:18766"

            def call(path, body):
                req = urllib.request.Request(
                    base + path, data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json"}, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            body = json.dumps({"password": "abc123"}).encode("utf-8")
            req = urllib.request.Request(base + "/api/login", data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                cookie = resp.headers.get("Set-Cookie", "")
            token = cookie.split("ng_session=")[1].split(";")[0]

            def authed(path, payload):
                req = urllib.request.Request(
                    base + path, data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json",
                             "Cookie": "ng_session=" + token}, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            def authed_get(path):
                req = urllib.request.Request(base + path,
                                             headers={"Cookie": "ng_session=" + token})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            # 1) 启用但没填 webhook：必须拒绝，不能"看起来配好了"
            status, data = authed("/api/settings", {"dingtalk.enabled": True})
            assert status == 400 and data["ok"] is False, data

            # 2) webhook 格式不对：必须拒绝并说清原因
            status, data = authed("/api/settings",
                                  {"dingtalk.webhook": "oapi.dingtalk.com/robot"})
            assert status == 400 and "http" in data["error"], data

            # 3) 正常保存
            hook = "https://oapi.dingtalk.com/robot/send?access_token=deadbeef"
            status, data = authed("/api/settings", {
                "dingtalk.enabled": True,
                "dingtalk.webhook": hook,
                "dingtalk.keyword": "NetGuard",
                "ai.enabled": True,
                "ai.api_key": "sk-testkey",
                "ai.model": "deepseek-chat",
            })
            assert status == 200 and data["ok"] is True, data
            assert cfg.get("dingtalk.webhook") == hook
            assert cfg.get("ai.api_key") == "sk-testkey"
            # 落盘了
            saved = json.load(open(cfg.path, encoding="utf-8"))
            assert saved["dingtalk"]["webhook"] == hook

            # 4) 回读接口绝不回显密钥明文
            got = authed_get("/api/settings")
            blob = json.dumps(got, ensure_ascii=False)
            assert hook not in blob and "sk-testkey" not in blob
            assert got["data"]["dingtalk"]["configured"] is True
            assert got["data"]["ai"]["has_key"] is True

            # 5) 留空表示保持原值
            status, data = authed("/api/settings", {"dingtalk.webhook": ""})
            assert status == 200
            assert cfg.get("dingtalk.webhook") == hook, "留空不应清掉已配置的密钥"

            # 6) null 表示清除；清掉主密钥时对应通道自动关闭，不留半配状态
            status, data = authed("/api/settings", {"ai.api_key": None})
            assert status == 200, data
            assert cfg.get("ai.api_key") == ""
            assert cfg.get("ai.enabled") is False, "清掉 key 后应自动关闭 AI"
            assert "AI 研判" in data.get("auto_disabled", [])

            # 7) AI 启用但没 key：拒绝
            status, data = authed("/api/settings", {"ai.enabled": True})
            assert status == 400 and data["ok"] is False, data

            # 8) 测试接口在未配置时给出明确原因，不抛 500
            status, data = authed("/api/settings/test-ai", {})
            assert status == 400 and data["ok"] is False, data
            status, data = authed("/api/settings/test-dingtalk", {})
            assert status in (400, 502) and data["ok"] is False, data
        finally:
            server.stop()
            engine.store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@check("配置：钉钉与 AI 密钥字段校验规则")
def _():
    from netguard.web import server as server_mod
    assert server_mod._validate_secret(
        "dingtalk.webhook",
        "https://oapi.dingtalk.com/robot/send?access_token=abc") == ""
    assert server_mod._validate_secret("dingtalk.webhook", "ftp://x") != ""
    assert server_mod._validate_secret("dingtalk.webhook",
                                       "https://oapi.dingtalk.com/robot/send") != ""
    assert server_mod._validate_secret("dingtalk.secret", "SEC12345678") == ""
    assert server_mod._validate_secret("dingtalk.secret", "abc") != ""
    assert server_mod._validate_secret("ai.api_key", "sk-abc") == ""
    assert server_mod._validate_secret("ai.api_key", "sk abc") != ""
    assert server_mod._as_bool("true") is True
    assert server_mod._as_bool("false") is False
    assert server_mod._as_bool(True) is True


# ---------------------------------------------------------------- 留存
@check("留存：180 天清理与公网 IP 打码")
def _():
    tmp = tempfile.mkdtemp()
    try:
        cfg = make_cfg(tmp)
        store = Store(cfg.db_path)
        old = util.now_ts() - 200 * 86400
        store.insert_site_hits([(old, "203.0.113.9", "GET", "/.env", 200, 10,
                                 "FR-15", "s", "ua")])
        store.insert_alert({"level": 3, "rule_id": "FR-15", "category": "site",
                            "title": "x", "detail": "", "target_key": "k",
                            "device_mac": "", "src_ip": "203.0.113.9",
                            "first_ts": old, "last_ts": old, "count": 1,
                            "status": "new", "notify_status": "sent",
                            "ai_json": "", "created_ts": old})
        store.purge(180, 30, 180)
        assert store.count_site_hits() == 0
        assert store.count_alerts() == 0
        store.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 运行
def main():
    passed = 0
    failed = []
    for name, fn in RESULTS:
        try:
            fn()
            passed += 1
            print("[通过] %s" % name)
        except Exception as exc:  # noqa: BLE001
            failed.append((name, exc, traceback.format_exc()))
            print("[失败] %s -> %s" % (name, exc))
    print("")
    print("自检结果：%d 通过 / %d 失败 / 共 %d 项" % (passed, len(failed), len(RESULTS)))
    if failed:
        print("")
        for name, exc, tb in failed:
            print("=" * 60)
            print("失败项：%s" % name)
            print(tb)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
