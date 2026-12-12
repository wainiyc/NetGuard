# -*- coding: utf-8 -*-
"""SQLite 事件库。

零第三方依赖，用标准库 sqlite3。所有"数字"都带口径，查询接口返回的字段
与 docs/DEV_GUIDE.md 的数据字典保持一致。

线程安全：单连接 + 可重入锁，够用且避免多连接写锁冲突。
"""
import json
import os
import sqlite3
import threading

from .. import util

# 告警级别：3 高危 / 2 注意 / 1 提示
LEVEL_HIGH = 3
LEVEL_NOTICE = 2
LEVEL_INFO = 1
LEVEL_NAMES = {3: "高危", 2: "注意", 1: "提示"}

# 通知状态
NOTIFY_PENDING = "pending"
NOTIFY_SENT = "sent"
NOTIFY_BACKUP = "backup"
NOTIFY_FAILED = "failed"
NOTIFY_SKIPPED_NIGHT = "skipped_night"
NOTIFY_SKIPPED_DEDUP = "skipped_dedup"

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac         TEXT PRIMARY KEY,
    ip          TEXT,
    hostname    TEXT,
    vendor      TEXT,
    is_random   INTEGER DEFAULT 0,
    first_seen  INTEGER,
    last_seen   INTEGER,
    trusted     INTEGER DEFAULT 0,
    alias       TEXT DEFAULT '',
    note        TEXT DEFAULT '',
    ai_type     TEXT DEFAULT '',
    ai_type_reason TEXT DEFAULT '',
    ai_type_confidence TEXT DEFAULT '',
    ai_fingerprint TEXT DEFAULT '',
    ai_profiled_ts INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_devices_last ON devices(last_seen);

CREATE TABLE IF NOT EXISTS gateway_state (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    gateway_ip   TEXT,
    current_mac  TEXT,
    baseline_mac TEXT,
    reachable    INTEGER DEFAULT 1,
    changed_at   INTEGER DEFAULT 0,
    updated_at   INTEGER
);

CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    level         INTEGER NOT NULL,
    rule_id       TEXT NOT NULL,
    category      TEXT NOT NULL,
    title         TEXT NOT NULL,
    detail        TEXT DEFAULT '',
    target_key    TEXT DEFAULT '',
    device_mac    TEXT DEFAULT '',
    src_ip        TEXT DEFAULT '',
    first_ts      INTEGER,
    last_ts       INTEGER,
    count         INTEGER DEFAULT 1,
    status        TEXT DEFAULT 'new',
    notify_status TEXT DEFAULT 'pending',
    ai_json       TEXT DEFAULT '',
    created_ts    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(last_ts);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(rule_id, target_key, last_ts);
CREATE INDEX IF NOT EXISTS idx_alerts_cat ON alerts(category, last_ts);

CREATE TABLE IF NOT EXISTS site_hits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER,
    src_ip      TEXT,
    method      TEXT,
    path        TEXT,
    status_code INTEGER,
    bytes       INTEGER DEFAULT 0,
    rule_id     TEXT,
    site        TEXT DEFAULT '',
    user_agent  TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_site_ts ON site_hits(ts);
CREATE INDEX IF NOT EXISTS idx_site_ip ON site_hits(src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_site_rule ON site_hits(rule_id, ts);

CREATE TABLE IF NOT EXISTS log_offsets (
    path       TEXT PRIMARY KEY,
    inode      INTEGER,
    offset     INTEGER,
    updated_ts INTEGER
);

CREATE TABLE IF NOT EXISTS traffic_hourly (
    hour        TEXT PRIMARY KEY,
    bytes_total INTEGER DEFAULT 0,
    samples     INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS device_hourly (
    hour        TEXT PRIMARY KEY,
    peak_online INTEGER DEFAULT 0,
    samples     INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS baselines (
    key        TEXT PRIMARY KEY,
    value_json TEXT,
    updated_ts INTEGER
);

CREATE TABLE IF NOT EXISTS suppressions (
    rule_id    TEXT,
    target_key TEXT,
    reason     TEXT DEFAULT '',
    created_ts INTEGER,
    PRIMARY KEY (rule_id, target_key)
);

CREATE TABLE IF NOT EXISTS reports (
    day         TEXT PRIMARY KEY,
    payload     TEXT,
    pushed      INTEGER DEFAULT 0,
    created_ts  INTEGER
);

CREATE TABLE IF NOT EXISTS system_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER,
    action     TEXT,
    target     TEXT,
    before     TEXT DEFAULT '',
    after      TEXT DEFAULT '',
    undone     INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
"""


class Store(object):
    """事件库门面。"""

    def __init__(self, path):
        self.path = path
        util.ensure_dir(os.path.dirname(path))
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()
            self._migrate()

    def _migrate(self):
        """老库补列。CREATE TABLE IF NOT EXISTS 不会给已有表加字段。"""
        with self._lock:
            cols = set()
            try:
                for row in self._conn.execute("PRAGMA table_info(devices)"):
                    cols.add(row[1])
            except sqlite3.Error:
                return
            additions = (
                ("ai_type", "TEXT DEFAULT ''"),
                ("ai_type_reason", "TEXT DEFAULT ''"),
                ("ai_type_confidence", "TEXT DEFAULT ''"),
                ("ai_fingerprint", "TEXT DEFAULT ''"),
                ("ai_profiled_ts", "INTEGER DEFAULT 0"),
            )
            for name, ddl in additions:
                if name not in cols:
                    try:
                        self._conn.execute("ALTER TABLE devices ADD COLUMN %s %s" % (name, ddl))
                    except sqlite3.Error:
                        pass
            self._conn.commit()

    def close(self):
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    # -- 底层 -------------------------------------------------------------
    def query(self, sql, params=()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def query_one(self, sql, params=()):
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql, params=()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur.lastrowid

    def executemany(self, sql, seq):
        with self._lock:
            self._conn.executemany(sql, seq)
            self._conn.commit()

    # -- 系统状态 ---------------------------------------------------------
    def get_state(self, key, default=""):
        row = self.query_one("SELECT value FROM system_state WHERE key=?", (key,))
        return row["value"] if row else default

    def set_state(self, key, value):
        self.execute(
            "INSERT INTO system_state(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def get_state_int(self, key, default=0):
        return util.safe_int(self.get_state(key, ""), default)

    # -- 基线 -------------------------------------------------------------
    def get_baseline(self, key, default=None):
        row = self.query_one("SELECT value_json FROM baselines WHERE key=?", (key,))
        if not row:
            return default
        try:
            return json.loads(row["value_json"])
        except ValueError:
            return default

    def set_baseline(self, key, value):
        self.execute(
            "INSERT INTO baselines(key, value_json, updated_ts) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, "
            "updated_ts=excluded.updated_ts",
            (key, json.dumps(value, ensure_ascii=False), util.now_ts()),
        )

    # -- 设备 -------------------------------------------------------------
    def upsert_device(self, mac, ip, hostname, vendor, is_random, ts):
        """写入或刷新设备。返回 (is_new, first_seen, last_seen)。"""
        row = self.query_one("SELECT first_seen, last_seen FROM devices WHERE mac=?", (mac,))
        if row:
            self.execute(
                "UPDATE devices SET ip=?, hostname=?, vendor=?, is_random=?, last_seen=? "
                "WHERE mac=?",
                (ip, hostname, vendor, 1 if is_random else 0, ts, mac),
            )
            return False, row["first_seen"], ts
        self.execute(
            "INSERT INTO devices(mac, ip, hostname, vendor, is_random, first_seen, last_seen) "
            "VALUES(?,?,?,?,?,?,?)",
            (mac, ip, hostname, vendor, 1 if is_random else 0, ts, ts),
        )
        return True, ts, ts

    def list_devices(self, online_since=None):
        sql = "SELECT * FROM devices"
        params = []
        if online_since:
            sql += " WHERE last_seen >= ?"
            params.append(online_since)
        sql += " ORDER BY trusted ASC, last_seen DESC"
        return self.query(sql, params)

    def get_device(self, mac):
        return self.query_one("SELECT * FROM devices WHERE mac=?", (mac,))

    def list_devices_for_profiling(self, limit=4):
        """取还没做过 AI 类型识别的设备（含特征变化后需重算的）。"""
        return self.query(
            "SELECT * FROM devices WHERE ai_profiled_ts=0 OR ai_fingerprint='' "
            "ORDER BY last_seen DESC LIMIT ?", (limit,))

    def set_device_ai_profile(self, mac, type_name, reason, confidence, fingerprint):
        self.execute(
            "UPDATE devices SET ai_type=?, ai_type_reason=?, ai_type_confidence=?, "
            "ai_fingerprint=?, ai_profiled_ts=? WHERE mac=?",
            (type_name, reason or "", confidence or "", fingerprint, util.now_ts(), mac))

    def clear_device_ai_profile(self, mac):
        self.execute(
            "UPDATE devices SET ai_type='', ai_type_reason='', ai_type_confidence='', "
            "ai_fingerprint='', ai_profiled_ts=0 WHERE mac=?", (mac,))

    def set_device_trust(self, mac, trusted, alias=None, note=None):
        sets = ["trusted=?"]
        params = [1 if trusted else 0]
        if alias is not None:
            sets.append("alias=?")
            params.append(alias)
        if note is not None:
            sets.append("note=?")
            params.append(note)
        params.append(mac)
        self.execute("UPDATE devices SET %s WHERE mac=?" % ",".join(sets), params)

    # -- 网关 -------------------------------------------------------------
    def get_gateway(self):
        return self.query_one("SELECT * FROM gateway_state WHERE id=1")

    def save_gateway(self, gateway_ip, current_mac, baseline_mac, reachable, changed_at, ts):
        self.execute(
            "INSERT INTO gateway_state(id, gateway_ip, current_mac, baseline_mac, reachable, "
            "changed_at, updated_at) VALUES(1,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET gateway_ip=excluded.gateway_ip, "
            "current_mac=excluded.current_mac, baseline_mac=excluded.baseline_mac, "
            "reachable=excluded.reachable, changed_at=excluded.changed_at, "
            "updated_at=excluded.updated_at",
            (gateway_ip, current_mac, baseline_mac, 1 if reachable else 0, changed_at, ts),
        )

    # -- 告警 -------------------------------------------------------------
    def find_recent_alert(self, rule_id, target_key, since_ts):
        return self.query_one(
            "SELECT * FROM alerts WHERE rule_id=? AND target_key=? AND last_ts>=? "
            "ORDER BY last_ts DESC LIMIT 1",
            (rule_id, target_key, since_ts),
        )

    def insert_alert(self, record):
        cols = ("level", "rule_id", "category", "title", "detail", "target_key",
                "device_mac", "src_ip", "first_ts", "last_ts", "count",
                "status", "notify_status", "ai_json", "created_ts")
        values = [record.get(col, "") for col in cols]
        placeholders = ",".join("?" for _ in cols)
        return self.execute(
            "INSERT INTO alerts(%s) VALUES(%s)" % (",".join(cols), placeholders), values
        )

    def bump_alert(self, alert_id, level, last_ts, title=None, detail=None):
        sets = ["level=?", "last_ts=?", "count=count+1"]
        params = [level, last_ts]
        if title:
            sets.append("title=?")
            params.append(title)
        if detail is not None:
            sets.append("detail=?")
            params.append(detail)
        params.append(alert_id)
        self.execute("UPDATE alerts SET %s WHERE id=?" % ",".join(sets), params)

    def set_notify(self, alert_id, status):
        self.execute("UPDATE alerts SET notify_status=? WHERE id=?", (status, alert_id))

    def set_alert_ai(self, alert_id, ai_json):
        self.execute("UPDATE alerts SET ai_json=? WHERE id=?", (ai_json, alert_id))

    def set_alert_status(self, alert_id, status):
        self.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    def get_alert(self, alert_id):
        return self.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))

    def list_alerts(self, since_ts=None, until_ts=None, level=None, category=None,
                    status=None, limit=200, offset=0, exclude_status=None):
        sql = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if since_ts:
            sql += " AND last_ts >= ?"
            params.append(since_ts)
        if until_ts:
            sql += " AND last_ts < ?"
            params.append(until_ts)
        if level:
            sql += " AND level = ?"
            params.append(level)
        if category:
            sql += " AND category = ?"
            params.append(category)
        if status:
            sql += " AND status = ?"
            params.append(status)
        if exclude_status:
            sql += " AND status != ?"
            params.append(exclude_status)
        sql += " ORDER BY last_ts DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        return self.query(sql, params)

    def count_alerts(self, since_ts=None, until_ts=None, level=None, category=None):
        sql = "SELECT COUNT(*) AS n FROM alerts WHERE 1=1"
        params = []
        if since_ts:
            sql += " AND last_ts >= ?"
            params.append(since_ts)
        if until_ts:
            sql += " AND last_ts < ?"
            params.append(until_ts)
        if level:
            sql += " AND level = ?"
            params.append(level)
        if category:
            sql += " AND category = ?"
            params.append(category)
        row = self.query_one(sql, params)
        return row["n"] if row else 0

    # -- 抑制（误报 / 白名单） -------------------------------------------
    def add_suppression(self, rule_id, target_key, reason=""):
        self.execute(
            "INSERT INTO suppressions(rule_id, target_key, reason, created_ts) VALUES(?,?,?,?) "
            "ON CONFLICT(rule_id, target_key) DO UPDATE SET reason=excluded.reason",
            (rule_id, target_key, reason, util.now_ts()),
        )

    def remove_suppression(self, rule_id, target_key):
        self.execute(
            "DELETE FROM suppressions WHERE rule_id=? AND target_key=?", (rule_id, target_key)
        )

    def is_suppressed(self, rule_id, target_key):
        return bool(self.query_one(
            "SELECT 1 AS x FROM suppressions WHERE rule_id=? AND target_key=?",
            (rule_id, target_key),
        ))

    def list_suppressions(self):
        return self.query("SELECT * FROM suppressions ORDER BY created_ts DESC")

    # -- 站点命中 ---------------------------------------------------------
    def insert_site_hits(self, rows):
        if not rows:
            return
        self.executemany(
            "INSERT INTO site_hits(ts, src_ip, method, path, status_code, bytes, rule_id, "
            "site, user_agent) VALUES(?,?,?,?,?,?,?,?,?)",
            rows,
        )

    def search_site_hits(self, since_ts=None, until_ts=None, rule_id=None, src_ip=None,
                         keyword=None, limit=200, offset=0):
        sql = "SELECT * FROM site_hits WHERE 1=1"
        params = []
        if since_ts:
            sql += " AND ts >= ?"
            params.append(since_ts)
        if until_ts:
            sql += " AND ts < ?"
            params.append(until_ts)
        if rule_id:
            sql += " AND rule_id = ?"
            params.append(rule_id)
        if src_ip:
            sql += " AND src_ip = ?"
            params.append(src_ip)
        if keyword:
            sql += " AND path LIKE ?"
            params.append("%" + keyword + "%")
        sql += " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        return self.query(sql, params)

    def count_site_hits(self, since_ts=None, until_ts=None, rule_id=None):
        sql = "SELECT COUNT(*) AS n FROM site_hits WHERE 1=1"
        params = []
        if since_ts:
            sql += " AND ts >= ?"
            params.append(since_ts)
        if until_ts:
            sql += " AND ts < ?"
            params.append(until_ts)
        if rule_id:
            sql += " AND rule_id = ?"
            params.append(rule_id)
        row = self.query_one(sql, params)
        return row["n"] if row else 0

    # -- 日志偏移 ---------------------------------------------------------
    def get_offset(self, path):
        return self.query_one("SELECT * FROM log_offsets WHERE path=?", (path,))

    def set_offset(self, path, inode, offset, ts):
        self.execute(
            "INSERT INTO log_offsets(path, inode, offset, updated_ts) VALUES(?,?,?,?) "
            "ON CONFLICT(path) DO UPDATE SET inode=excluded.inode, offset=excluded.offset, "
            "updated_ts=excluded.updated_ts",
            (path, inode, offset, ts),
        )

    # -- 流量 -------------------------------------------------------------
    def add_traffic(self, hour, bytes_delta):
        self.execute(
            "INSERT INTO traffic_hourly(hour, bytes_total, samples) VALUES(?,?,1) "
            "ON CONFLICT(hour) DO UPDATE SET bytes_total=bytes_total+excluded.bytes_total, "
            "samples=samples+1",
            (hour, max(0, int(bytes_delta))),
        )

    def traffic_series(self, limit=24):
        return self.query(
            "SELECT hour, bytes_total, samples FROM traffic_hourly ORDER BY hour DESC LIMIT ?",
            (limit,),
        )

    def traffic_peak(self, since_ts=None, until_ts=None):
        sql = "SELECT hour, bytes_total FROM traffic_hourly WHERE 1=1"
        params = []
        if since_ts:
            sql += " AND hour >= ?"
            params.append(util.fmt_ts(since_ts, "%Y-%m-%d %H:00"))
        if until_ts:
            sql += " AND hour < ?"
            params.append(util.fmt_ts(until_ts, "%Y-%m-%d %H:00"))
        sql += " ORDER BY bytes_total DESC LIMIT 1"
        return self.query_one(sql, params)

    # -- 在线设备峰值 -----------------------------------------------------
    def add_device_sample(self, hour, online_count):
        self.execute(
            "INSERT INTO device_hourly(hour, peak_online, samples) VALUES(?,?,1) "
            "ON CONFLICT(hour) DO UPDATE SET "
            "peak_online=MAX(peak_online, excluded.peak_online), samples=samples+1",
            (hour, max(0, int(online_count))),
        )

    def device_peak(self, since_ts=None, until_ts=None):
        sql = "SELECT MAX(peak_online) AS peak FROM device_hourly WHERE 1=1"
        params = []
        if since_ts:
            sql += " AND hour >= ?"
            params.append(util.fmt_ts(since_ts, "%Y-%m-%d %H:00"))
        if until_ts:
            sql += " AND hour < ?"
            params.append(util.fmt_ts(until_ts, "%Y-%m-%d %H:00"))
        row = self.query_one(sql, params)
        return util.safe_int(row["peak"], 0) if row else 0

    def device_series(self, limit=24):
        return self.query(
            "SELECT hour, peak_online, samples FROM device_hourly ORDER BY hour DESC LIMIT ?",
            (limit,),
        )

    # -- 日报 -------------------------------------------------------------
    def save_report(self, day, payload, pushed=0):
        self.execute(
            "INSERT INTO reports(day, payload, pushed, created_ts) VALUES(?,?,?,?) "
            "ON CONFLICT(day) DO UPDATE SET payload=excluded.payload, pushed=excluded.pushed",
            (day, json.dumps(payload, ensure_ascii=False), pushed, util.now_ts()),
        )

    def get_report(self, day):
        row = self.query_one("SELECT * FROM reports WHERE day=?", (day,))
        if not row:
            return None
        try:
            row["payload"] = json.loads(row["payload"])
        except ValueError:
            row["payload"] = {}
        return row

    def list_reports(self, limit=60):
        rows = self.query("SELECT day, pushed, created_ts FROM reports ORDER BY day DESC LIMIT ?",
                          (limit,))
        return rows

    # -- 审计（写操作可撤销） --------------------------------------------
    def add_audit(self, action, target, before="", after=""):
        return self.execute(
            "INSERT INTO audit(ts, action, target, before, after) VALUES(?,?,?,?,?)",
            (util.now_ts(), action, target, before, after),
        )

    def get_audit(self, audit_id):
        return self.query_one("SELECT * FROM audit WHERE id=?", (audit_id,))

    def mark_audit_undone(self, audit_id):
        self.execute("UPDATE audit SET undone=1 WHERE id=?", (audit_id,))

    # -- 留存清理 ---------------------------------------------------------
    def purge(self, event_days, public_ip_mask_days, report_days):
        """按 7.3 留存与隐私规则清理：事件 180 天、公网 IP 30 天后打码、日报 180 天。"""
        now = util.now_ts()
        event_cut = now - event_days * 86400
        mask_cut = now - public_ip_mask_days * 86400
        report_cut = now - report_days * 86400
        with self._lock:
            self._conn.execute("DELETE FROM alerts WHERE last_ts < ?", (event_cut,))
            self._conn.execute("DELETE FROM site_hits WHERE ts < ?", (event_cut,))
            self._conn.execute(
                "DELETE FROM reports WHERE day < ?",
                (util.fmt_ts(report_cut, "%Y-%m-%d"),),
            )
            # 公网 IP 打码：前三段 + x
            rows = self._conn.execute(
                "SELECT id, src_ip FROM site_hits WHERE ts < ? AND src_ip != ''", (mask_cut,)
            ).fetchall()
            for row in rows:
                masked = util.mask_public_ip(row["src_ip"])
                if masked != row["src_ip"]:
                    self._conn.execute(
                        "UPDATE site_hits SET src_ip=? WHERE id=?", (masked, row["id"])
                    )
            rows = self._conn.execute(
                "SELECT id, src_ip FROM alerts WHERE last_ts < ? AND src_ip != ''", (mask_cut,)
            ).fetchall()
            for row in rows:
                masked = util.mask_public_ip(row["src_ip"])
                if masked != row["src_ip"]:
                    self._conn.execute(
                        "UPDATE alerts SET src_ip=? WHERE id=?", (masked, row["id"])
                    )
            # 设备表：长期不在线的设备保留但不再计入在线数，无需删除
            self._conn.commit()

    def vacuum(self):
        with self._lock:
            self._conn.execute("VACUUM")

    def db_size(self):
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0
