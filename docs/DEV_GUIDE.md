# NetGuard 开发文档（DEV_GUIDE）

> 截止版本：v0.1.0　更新日期：2026-12-12
> 需求依据：`docs/需求文档/NetGuard 家庭网络入侵监测系统 设计需求说明书（V2.0）.docx`

---

## 1. 技术栈

| 层 | 选型 | 说明 |
|---|---|---|
| 语言 | Python 3.8+ | 只用标准库，零第三方依赖 |
| Web | `http.server.ThreadingHTTPServer` | 自写路由与 JSON 接口 |
| 存储 | SQLite（`sqlite3`，WAL） | 单文件事件库 `data/netguard.db` |
| 前端 | 原生 HTML / CSS / JS | 无框架、无构建、无 CDN |
| 推送 | 钉钉机器人 Webhook | 自定义关键词或加签 |
| AI | DeepSeek Chat Completions | `urllib.request` 直连 |
| 日志 | `logging` + `TimedRotatingFileHandler` | 按天切分，保留 30 天 |

**明确不引入**：Flask/FastAPI、requests、psutil、scapy、pandas、任何前端框架。

---

## 2. 需求映射

| 编号 | 功能 | 优先级 | 实现位置 | 状态 |
|---|---|---|---|---|
| FR-01 | 设备发现 | P0 | `collectors/lan.py` | ✅ |
| FR-02 | 陌生设备即时告警 | P0 | `collectors/lan.py` | ✅ |
| FR-03 | 网关 MAC 比对 | P0 | `collectors/lan.py::_check_gateway` | ✅ |
| FR-04 | 一 MAC 多 IP | P1 | `collectors/lan.py` | ✅ |
| FR-05 | 流量突增 | P1 | `collectors/lan.py::_check_traffic` | ✅ |
| FR-06 | 设备信任与备注 | P0 | `alerts/manager.py` + 看板设备页 | ✅ |
| FR-07 | 随机 MAC 识别 | P1 | `collectors/lan.py` + `util.is_random_mac` | ✅ |
| FR-08 | 监听端口监测 | P0 | `collectors/host.py::_check_ports` | ✅ |
| FR-09 | SSH 爆破与异地登录 | P0 | `collectors/host.py::_check_auth` | ✅ |
| FR-10 | 账号与提权变更 | P0 | `collectors/host.py::_check_accounts` | ✅ |
| FR-11 | 计划任务新增 | P1 | `collectors/host.py::_check_cron` | ✅ |
| FR-12 | 防火墙规则变更 | P1 | `collectors/host.py::_check_firewall` | ✅ |
| FR-13 | 宝塔活动白名单 | P0 | `collectors/host.py::_is_bt_related` | ✅ |
| FR-14 | 日志增量采集 | P0 | `collectors/site.py::_read_incremental` | ✅ |
| FR-15 | 可疑路径探测 | P0 | `collectors/site.py::_match_entry` | ✅ |
| FR-16 | Webshell 特征 | P0 | `collectors/site.py::_match_entry` | ✅ |
| FR-17 | 扫描与爆破 | P1 | `collectors/site.py::_aggregate` | ✅ |
| FR-18 | CC 与 5xx 突增 | P1 | `collectors/site.py::_aggregate` | ✅ |
| FR-19 | 日志检索页 | P1 | `web/server.py::_logs` + 看板日志页 | ✅ |
| FR-20 | 三级分级 | P0 | `store/db.py` 常量 + `alerts/dingtalk.py` | ✅ |
| FR-21 | 去重与升级 | P0 | `alerts/manager.py::ingest` | ✅ |
| FR-22 | 钉钉推送 | P0 | `alerts/dingtalk.py` | ✅ |
| FR-23 | 夜间策略 | P1 | `alerts/manager.py` + `util.in_night` | ✅ |
| FR-24 | 误报标记 | P1 | `alerts/manager.py::mark_false_positive` | ✅ |
| FR-25 | 六页看板 | P0 | `web/static/*` | ✅ |
| FR-26 | 访问口令 | P0 | `web/server.py::SessionStore` | ✅ |
| FR-27 | 数据可解释 | P0 | `metrics.py::METRICS` + 指标卡「说明」 | ✅ |
| FR-28 | 手机适配 | P1 | `web/static/style.css` 媒体查询 | ✅ |
| FR-29 | 断线标注 | P1 | `scheduler.py::compensate_outage` | ✅ |
| FR-30 | 告警研判 | P1 | `ai/deepseek.py::analyze_alert` | ✅ |
| FR-31 | 每日日报 | P0 | `report/daily.py` | ✅ |
| FR-32 | 日志画像 | P2 | `ai/deepseek.py::profile_logs` | 接口已实现，未接入主流程 |
| FR-33 | 脱敏与降级 | P0 | `ai/desensitize.py` + `ai/deepseek.py` | ✅ |
| FR-34 | 来源标注 | P1 | 告警页「规则判定 / AI 研判」 | ✅ |

---

## 3. 模块划分

### 3.1 `collectors/`（采集层）
只负责「取事实 + 判定异常」，产出 `Finding[]` 与本轮快照，**不写库、不推送**。

- `lan.py`：拓扑推断（路由表 / ipconfig）、并发 ping 唤醒、ARP 读取（`ip neigh` →
  `/proc/net/arp` → `arp -a`）、网关比对、一 MAC 多 IP、流量增量（**只算主网卡**）、随机 MAC。
- `oui.py`：内置厂商前缀表 + `config/oui.json` 外部补充（用 `scripts/update_oui.py` 生成全量表）。
- `host.py`：监听端口、认证日志增量解析（**首次运行只建基线**）、账号快照、计划任务、
  防火墙快照、宝塔白名单过滤。
- `site.py`：日志发现、inode+偏移增量读取（**首次运行只建基线**）、组合日志解析、
  路径规则匹配、按 IP 聚合。

### 3.2 `rules/`（规则收口）
`RuleEngine` 提供规则注册表查询、入库前过滤（已抑制的不上抛）、级别归一（1~3）。
判定逻辑本身留在采集器里，避免层层传参。

### 3.3 `alerts/`（告警层）
- `manager.py`：去重、升级、夜间策略、误报抑制、信任/撤销、汇总统计。
- `dingtalk.py`：关键词兜底、加签、同轮合并、备用通道降级。

### 3.4 `ai/`（研判层）
- `desensitize.py`：主机名编号化、公网 IP 打码、内网 IP 与厂商保留。
- `deepseek.py`：调用、JSON 容错解析、CVE 编号过滤、失败降级、状态查询。

### 3.5 `report/`（日报）
数据聚合 → 上周同日对比 → AI 段落（失败即降级）→ 渲染 600 字以内推送正文 → 存档。

### 3.6 `web/`（看板）
`server.py` 提供静态资源与 JSON 接口；前端 `app.js` 负责骨架屏、空态、错误态、
二次确认与 10 秒撤销。设置页除阈值外，还负责钉钉与 DeepSeek 的在线配置：
密钥字段只写不回显，带格式校验与「测试」按钮。

### 3.7 `scheduler.py`（调度）
`Engine` 串起全部模块：单轮检测、断线补偿、每日任务（日报 + 留存清理）、主循环。

---

## 4. 核心数据结构

### 4.1 `Finding`（一条异常事实）
```python
Finding(rule_id, category, level, title, detail="",
        target_key="", device_mac="", src_ip="", extra=None)
```
- `rule_id`：规则编号，如 `FR-02`、`FR-09-LOGIN`
- `category`：`lan` / `host` / `site` / `system`
- `level`：`3` 高危 / `2` 注意 / `1` 提示
- `target_key`：去重键，同规则 + 同目标视为同一告警

### 4.2 数据表（`store/db.py`）

| 表 | 主键 | 说明 |
|---|---|---|
| `devices` | `mac` | IP、主机名、厂商、随机 MAC、首次/最后出现、trusted、alias、note；AI 类型字段：`ai_type`、`ai_type_reason`、`ai_type_confidence`、`ai_fingerprint`、`ai_profiled_ts`（老库启动时自动补列） |
| `gateway_state` | `id=1` | 网关 IP、当前 MAC、基线 MAC、可达性、变化时间 |
| `alerts` | `id` | 级别、规则、类别、标题、明细、去重键、设备、来源 IP、累计次数、处置状态、通知状态、AI 结果 |
| `site_hits` | `id` | 时间、来源 IP、方法、路径（已去查询参数）、状态码、字节、命中规则、站点、UA |
| `log_offsets` | `path` | inode、偏移、更新时间（增量读取依据） |
| `traffic_hourly` | `hour` | 字节总量、采样次数 |
| `device_hourly` | `hour` | 在线设备峰值、采样次数（日报用） |
| `baselines` | `key` | 端口、账号、计划任务、防火墙基线快照 |
| `suppressions` | `rule_id+target_key` | 误报抑制 |
| `reports` | `day` | 日报 payload、是否已推送 |
| `system_state` | `key` | 上次运行时间、耗时、中断横幅、启动时间 |
| `audit` | `id` | 写操作记录，支撑 10 秒撤销 |

### 4.3 配置结构（`config/config.json`）
`paths` / `network` / `whitelist` / `gateway` / `thresholds` / `host` / `site` /
`alerts` / `dingtalk` / `ai` / `web` / `report` / `logging`。
规则、阈值、路径**全部外置**；缺失项回落内置默认值。
敏感键（`webhook`、`secret`、`api_key`、`password_sha256`、`backup_webhook`）
在 `Config.redacted()` 里打码，用于自检输出。

v0.1.0 新增两个开关（默认都开）：

| 键 | 默认 | 作用 |
|---|---|---|
| `site.first_run_skip_history` | `true` | 首次见到某个站点日志只把偏移记到末尾，不分析历史行 |
| `host.auth_first_run_skip_history` | `true` | 首次读到认证日志只建偏移基线，不把历史爆破算成新告警 |

关掉它们可以让首次部署就把历史记录全部分析一遍，但会产生大量「陈旧告警」，
只在明确要回溯时临时关闭。

---

## 5. 核心流程

### 5.1 一轮检测
```
Engine.run_once()
 ├─ LanCollector.collect()   → findings_lan, snapshot_lan
 ├─ HostCollector.collect()  → findings_host, snapshot_host
 ├─ SiteCollector.collect()  → findings_site, snapshot_site
 │    （任一域异常 → 记 SYS-ERROR，跳过该域，其余照常）
 ├─ 站点高危命中数 / 流量突增标记（安全评分输入）
 ├─ device_hourly 记录在线峰值
 ├─ AlertManager.ingest(全部 findings)
 │    ├─ 已抑制 → 跳过
 │    ├─ 30 分钟内同规则同目标 → 计数 +1，超 5 次升一级，不重复推送
 │    ├─ 新告警 → 入库 →（高危/注意）调 DeepSeek 研判 → 失败降级
 │    └─ 夜间且非确定性攻击 → 标记 skipped_night，不推送
 │    └─ 待推送列表 → 合并成一条钉钉消息 → 主通道失败降级备用
 └─ 写 data/snapshot.json（看板读）+ 记录 last_run_ts / last_run_ms
```

### 5.2 断线补偿
进程启动 → 读 `last_run_ts` → 中断时长 = now - last_run_ts
→ 超过 300 秒：写 `outage_banner`（看板顶部标黄）+ 产生一条 `SYS-OUTAGE` 告警
→ **立即补跑一轮完整检测**。

### 5.3 每日任务
- 日报：到 `report.time`（默认 07:30）且当天未发过 → 生成 + 推送 + 存档。
- 留存清理：每天 03:10 → 事件 180 天、报告 180 天、公网 IP 30 天后打码。

### 5.4 看板鉴权
首次访问未配置口令 → 登录接口直接设置口令（≥6 位）→ 签发会话。
会话令牌 = `过期时间.随机串.HMAC-SHA256`，Cookie `HttpOnly + SameSite=Lax`，默认 30 天。
除 `/api/health`、`/api/auth/status`、`/api/login` 外，全部接口要求已登录。

### 5.5 密钥类配置的写入约定
`POST /api/settings` 对 `SECRET_FIELDS`（`dingtalk.webhook`、`dingtalk.secret`、
`dingtalk.backup_webhook`、`ai.api_key`）有三种语义：

| 传参 | 行为 |
|---|---|
| 字段缺失 | 保持原值 |
| 空串 / 纯空白 | 保持原值（前端密码框留空即不改动） |
| `null` | 清除该密钥 |

写入前过 `_validate_secret()`：Webhook 必须 http(s) 开头且含 `access_token=`；
加签密钥不得短于 8 位；API Key 不得含空格。
`GET /api/settings` **只回传 `configured` / `has_secret` / `has_key` 这类布尔位**，
永远不回传明文。

「启用但没配密钥」会返回 400 并说明原因；**清除主密钥时**会自动把对应通道的
`enabled` 关掉，用户想清空密钥时不会卡在死胡同里。

### 5.6 AI 设备类型识别
- 触发：`Engine.run_once()` 末尾后台线程补识别；每轮最多
  `ai.device_profile_per_round`（默认 4）台，只处理没有 `ai_profiled_ts` 或指纹变化的设备。
  设置页可关 `ai.device_profile_enabled`，也可对单台点「AI 识别」强制重算。
- 隐私：主机名只发本地提取的类别线索（如「电视」「服务器/NAS」），不发原始主机名；
  公网 IP 沿用脱敏层打码。
- 约束：类型必须在 `DEVICE_TYPES` 白名单内，置信度只取高/中/低，理由截断 60 字；
  超时（默认 10 秒）、欠费、非法 JSON 一律降级，不影响主流程。
- 存储：`devices.ai_type / ai_type_reason / ai_type_confidence / ai_fingerprint / ai_profiled_ts`；
  老库启动时 `Store._migrate()` 自动补列。

---

## 6. 接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 版本与存活 |
| GET | `/api/auth/status` | 是否已登录、是否已设口令 |
| POST | `/api/login` | 设置或校验口令，签发会话 |
| POST | `/api/logout` | 清除会话 |
| GET | `/api/overview` | 总览数据 + 最近快照 |
| GET | `/api/devices` | 设备清单 |
| POST | `/api/devices/trust` | 信任设备（返回 `audit_id`，10 秒可撤销） |
| POST | `/api/devices/untrust` | 取消信任 |
| POST | `/api/devices/profile` | 单台 AI 设备类型识别（写库，需启用 AI） |
| GET | `/api/alerts` | 告警列表（level / category / status / limit / offset） |
| POST | `/api/alerts/false-positive` | 标为误报 |
| POST | `/api/undo` | 10 秒内撤销写操作 |
| GET | `/api/logs` | 站点命中检索（since / until / rule / ip / q） |
| GET | `/api/reports` | 日报日期列表 |
| GET | `/api/reports/<day>` | 某天日报详情 |
| GET | `/api/settings` | 阈值与通道状态（**不回传密钥**，只回是否已配置） |
| POST | `/api/settings` | 保存阈值、日报时间、扫描间隔、钉钉与 AI 配置（含密钥） |
| POST | `/api/settings/test-dingtalk` | 用当前（或刚填的）配置发一条测试消息 |
| POST | `/api/settings/test-ai` | 用当前（或刚填的）配置调一次 DeepSeek 验证链路 |
| GET | `/api/whitelist` | 白名单与误报抑制规则 |
| GET | `/api/metrics` | 指标口径表 |
| POST | `/api/scan` | 立即跑一轮 |
| POST | `/api/report/generate` | 手动生成并推送日报 |

错误响应统一为 `{"ok": false, "error": "...", "hint": "..."}`，
**hint 写清可能原因与处理方式**，不只抛错误码。

---

## 7. 测试方式

```bash
python3 netguard.py selftest      # 工作区 42 项，全部用标准库，不依赖 pytest
```

覆盖范围：工具函数、配置与脱敏、存储 CRUD 与聚合、站点日志解析与规则命中、
增量读取与轮转、**首次运行只建基线**、主机正则与宝塔白名单、规则注册表、
告警去重/升级/夜间/误报/撤销、钉钉关键词与加签、AI 脱敏与 CVE 过滤与降级、
安全评分、指标口径完整性、日报数据与对比、引擎单轮与断线补偿、看板启动与鉴权、
**看板在线配置钉钉与 DeepSeek**、留存清理。

**已在 Ubuntu 真机验证**（v0.1.0）：单轮 4.2 秒、18 台设备、18 个监听端口带进程名、
7 个 Nginx 日志文件、FR-15 与 FR-09 端到端命中、断线补偿生效。

**仍未覆盖**：钉钉真实推送、DeepSeek 真实调用、7 天长期运行（AC-12）。

---

## 8. 部署方式

1. 解压到 `/opt/netguard`：
   `sudo tar -xzf NetGuard-v0.1.0.tar.gz -C /opt/netguard --strip-components=1`
2. `python3 netguard.py init-config` 生成 `config/config.json`。
   **钉钉与 AI 不用在这里填**，进看板设置页填即可。
3. 宝塔面板 → 网站 → Python 项目 → 添加项目：
   - 路径 `/opt/netguard`
   - 启动命令 `python3 netguard.py watch web`
   - **解释器必须选面板托管的 Python**（如 3.12.16）。
     面板会往解释器里装 uwsgi / gunicorn / daphne，Ubuntu 系统 Python 禁用了
     ensurepip，装依赖会直接失败（v0.1.0 踩过这个坑）。
   - 运行用户 root（主机域要读 auth.log、iptables-save、ss 的进程名）
   - 勾选开机自启
4. 防火墙**只对局域网放行** 8765：
   `ufw allow from <网段> to any port 8765 proto tcp`。
   该机若有公网 IP，不要对全网开放看板。
5. 手机连家里 Wi-Fi 访问 `http://<内网IP>:8765`，首次访问设置口令。
6. 面板重载或升级造成的中断由断线补偿兜底，看板顶部会标黄。
7. **进程被杀后宝塔守护进程不会自动拉起**（实测 kill 后 200 秒未重启），
   需要手动执行 `/www/server/python_project/vhost/scripts/netguard_cmd.sh`。
   长期挂机建议改用 systemd 单元（`Restart=always`）。

---

## 9. 扩展指引

- **加一条新规则**：在对应采集器里产出 `Finding`，并在 `models.RULE_META` 注册
  （编号、名称、默认级别、类别、口径说明）；需要夜间必推就加进
  `alerts.night_always_push`。
- **加一个阈值**：在 `config.DEFAULTS` 的 `thresholds` 里加默认值，
  在 `web/server.py::_handle_settings` 的 `allowed` 里加可改项，
  在看板设置页 `app.js::renderSettings` 的 `fields` 里加输入框。
- **加一个看板页面**：在 `index.html` 加导航按钮与 `section`，
  在 `app.js` 的 `PAGE_TITLES` 与 `LOADERS` 里注册。
- **加一个密钥类配置**：在 `web/server.py` 的 `SECRET_FIELDS` 里登记，
  在 `_validate_secret()` 里加格式校验，在 `_settings()` 里只回传布尔位，
  前端用密码框并遵守「省略/空串=保持、null=清除」的约定。
- **换完整 OUI 库**：跑 `python3 scripts/update_oui.py`，会从 IEEE 拉全量注册表
  生成 `config/oui.json`（约 4 万条、1.5 MB），`OuiTable` 启动时自动合并。
