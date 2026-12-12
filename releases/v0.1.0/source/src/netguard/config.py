# -*- coding: utf-8 -*-
"""外置配置加载。

规则、阈值、路径全部外置到 config/config.json（不入 git），仓库里只放
config/config.example.json 模板。缺失项一律回落到内置默认值，保证
"零配置也能跑起来，只是告警通道没配"。
"""
import copy
import hashlib
import json
import os

from . import util

# --------------------------------------------------------------------------
# 默认配置
# --------------------------------------------------------------------------
DEFAULTS = {
    "meta": {
        "project": "NetGuard",
        "config_version": 2,
    },
    "paths": {
        # 相对路径都相对于项目根目录（即 netguard.py 所在目录）
        "data_dir": "data",
        "log_dir": "logs",
        "db_file": "data/netguard.db",
    },
    "network": {
        # auto = 从路由表自动推断；也可写死如 "192.168.1.0/24"
        "cidr": "auto",
        # auto = 从路由表推断默认网关
        "gateway_ip": "auto",
        # 单轮扫描并发与超时，/24 网段单轮不超过 5 秒
        "scan_workers": 64,
        "ping_timeout_ms": 600,
        "resolve_hostname": True,
        # 轮询间隔（秒）
        "interval_seconds": 60,
    },
    "whitelist": [
        # {"mac": "aa:bb:cc:dd:ee:ff", "alias": "客厅电视"}
    ],
    "gateway": {
        # 留空表示首次运行时自动把当时网关 MAC 记为基线
        "baseline_mac": "",
    },
    "thresholds": {
        # 流量突增：单轮增量超过该字节数告警（默认 500MB）
        "traffic_surge_bytes": 524288000,
        # SSH 认证失败次数阈值
        "ssh_fail_count": 8,
        # 站点扫描：单 IP 单轮 404 次数
        "site_404_count": 20,
        # 站点后台登录失败：单 IP 单轮次数
        "site_login_fail_count": 10,
        # CC：单 IP 单轮请求数
        "site_cc_requests": 120,
        # 5xx 比例（0~1），且样本数需达到 site_5xx_min_samples
        "site_5xx_ratio": 0.3,
        "site_5xx_min_samples": 20,
    },
    "host": {
        "enabled": True,
        # 监听端口基线；留空表示首次运行自动快照当前端口为基线
        "baseline_ports": [],
        # 认证日志候选路径，按顺序取第一个存在的
        "auth_log_paths": [
            "/var/log/auth.log",
            "/var/log/secure",
        ],
        # 首次运行只把认证日志偏移记到末尾，不把历史爆破记录算成新告警
        "auth_first_run_skip_history": True,
        # 防火墙快照命令（留空则自动探测）
        "firewall_cmd": "",
        # 宝塔活动白名单：这些目录下的常规变更默认视为正常（FR-13）
        "bt_panel_paths": [
            "/www/server/panel",
            "/www/server/panel/logs",
            "/www/server/panel/data",
        ],
        # 需要盯的计划任务位置
        "cron_paths": [
            "/etc/crontab",
            "/etc/cron.d",
            "/var/spool/cron/crontabs",
        ],
        "systemd_timer_dirs": [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
        ],
    },
    "site": {
        "enabled": True,
        # 站点日志根目录（宝塔默认 /www/wwwlogs），auto 会额外探测 /var/log/nginx
        "log_dirs": ["/www/wwwlogs", "/var/log/nginx"],
        # 显式指定的日志文件，优先级最高
        "log_files": [],
        # 上传目录关键字，命中其中脚本执行请求判为 webshell 特征
        "upload_dir_keywords": [
            "upload", "uploads", "attachment", "attachments",
            "file", "files", "image", "images", "media", "tmp",
        ],
        # 可疑路径关键字
        "suspicious_paths": [
            ".env", ".git", ".svn", ".htaccess", "phpmyadmin", "pma",
            "adminer", "backup", "bak", ".sql", ".zip", ".tar.gz", ".rar",
            ".7z", "web.config", "config.php.bak", "wp-config.php.bak",
            "shell", "cmd.php", "eval.php", "assert.php", ".aws",
            "id_rsa", "phpinfo.php", "info.php", "/actuator", "/.well-known/security.txt",
        ],
        # 后台登录路径关键字（用于爆破判定）
        "login_path_keywords": [
            "login", "signin", "sign-in", "admin", "wp-login", "user/login",
            "auth", "session",
        ],
        # 单站点开关：{"站点名": false} 可关闭
        "disabled_sites": {},
        # 首次见到某个日志文件时只建偏移基线，不把历史访问记录算成新告警
        "first_run_skip_history": True,
    },
    "alerts": {
        "dedup_window_minutes": 30,
        "escalate_after_count": 5,
        "night_start_hour": 23,
        "night_end_hour": 7,
        # 夜间也照常推送的确定性攻击规则
        "night_always_push": [
            "FR-03", "FR-09-LOGIN", "FR-10", "FR-15", "FR-16",
        ],
        "retention_days": 180,
        "public_ip_mask_days": 30,
    },
    "dingtalk": {
        "enabled": False,
        "webhook": "",
        # 安全设置二选一：自定义关键词（无需密钥）或加签（需要 secret）
        "keyword": "NetGuard",
        "secret": "",
        # 备用通道：发送失败时降级到这里
        "backup_webhook": "",
        "timeout_seconds": 8,
    },
    "ai": {
        "enabled": False,
        "base_url": "https://api.deepseek.com",
        "api_key": "",
        "model": "deepseek-chat",
        "timeout_seconds": 20,
        "max_tokens": 700,
        # 脱敏：主机名编号化、公网 IP 打码、内网 IP 与厂商照发
        "desensitize": True,
        # 设备类型识别：只对新增/特征变化的设备调用，失败不影响主流程
        "device_profile_enabled": True,
        "device_profile_per_round": 4,
        "device_profile_timeout_seconds": 10,
    },
    "web": {
        "host": "0.0.0.0",
        "port": 8765,
        # 口令的 sha256 十六进制；留空表示首次访问时设置
        "password_sha256": "",
        "session_days": 30,
        "refresh_seconds": 30,
    },
    "report": {
        "time": "07:30",
        "push_max_chars": 600,
        "ai_summary_max_chars": 150,
        "retention_days": 180,
    },
    "logging": {
        "level": "INFO",
        "keep_days": 30,
    },
}

# 哪些键属于敏感项，汇报时需要打码
SECRET_KEYS = ("webhook", "secret", "api_key", "password_sha256", "backup_webhook")


def _deep_merge(base, override):
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def project_root():
    """项目根目录：src/netguard/config.py 的上上级。"""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(os.path.dirname(here))


class Config(object):
    """配置对象。root 为项目根目录，所有相对路径基于它解析。"""

    def __init__(self, data, root=None, path=None):
        self.data = data
        self.root = root or project_root()
        self.path = path

    # -- 读取 -------------------------------------------------------------
    def get(self, dotted, default=None):
        node = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def section(self, name):
        value = self.data.get(name)
        return value if isinstance(value, dict) else {}

    def abspath(self, relative):
        if os.path.isabs(relative):
            return relative
        return os.path.normpath(os.path.join(self.root, relative))

    @property
    def data_dir(self):
        return self.abspath(self.get("paths.data_dir", "data"))

    @property
    def log_dir(self):
        return self.abspath(self.get("paths.log_dir", "logs"))

    @property
    def db_path(self):
        return self.abspath(self.get("paths.db_file", "data/netguard.db"))

    # -- 写入 -------------------------------------------------------------
    def set(self, dotted, value):
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            if not isinstance(node.get(part), dict):
                node[part] = {}
            node = node[part]
        node[parts[-1]] = value

    def save(self):
        if not self.path:
            return False
        util.save_json(self.path, self.data)
        return True

    def redacted(self):
        """返回打码后的配置副本，用于自检输出与日志。"""
        def walk(node):
            if isinstance(node, dict):
                out = {}
                for key, value in node.items():
                    if key in SECRET_KEYS and value:
                        out[key] = "***（已配置，长度 %d）" % len(str(value))
                    else:
                        out[key] = walk(value)
                return out
            if isinstance(node, list):
                return [walk(item) for item in node]
            return node
        return walk(self.data)

    def ensure_dirs(self):
        util.ensure_dir(self.data_dir)
        util.ensure_dir(self.log_dir)
        util.ensure_dir(os.path.dirname(self.db_path))
        util.ensure_dir(os.path.join(self.root, "config"))


def default_config_path(root=None):
    root = root or project_root()
    return os.path.join(root, "config", "config.json")


def example_config_path(root=None):
    root = root or project_root()
    return os.path.join(root, "config", "config.example.json")


def load(path=None, root=None):
    """加载配置。文件不存在时返回纯默认配置（不落盘）。"""
    root = root or project_root()
    path = path or default_config_path(root)
    raw = util.load_json(path, default=None)
    data = _deep_merge(DEFAULTS, raw if isinstance(raw, dict) else {})
    cfg = Config(data, root=root, path=path)
    cfg.ensure_dirs()
    return cfg


def write_example(path=None, root=None):
    path = path or example_config_path(root)
    if os.path.exists(path):
        return path
    util.save_json(path, DEFAULTS)
    return path


def hash_password(plain):
    return hashlib.sha256(("netguard:" + plain).encode("utf-8")).hexdigest()


def verify_password(cfg, plain):
    stored = cfg.get("web.password_sha256", "")
    if not stored:
        return False
    return hash_password(plain) == stored
