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
  `/proc/net/arp` → `arp -a`）、网关比对、一 MAC 多 IP、流量增量、随机 MAC。
- `oui.py`：内置厂商前缀表 + `config/oui.json` 外部补充。
- `host.py`：监听端口、认证日志增量解析、账号快照、计划任务、防火墙快照、宝塔白名单过滤。
- `site.py`：日志发现、inode+偏移增量读取、组合日志解析、路径规则匹配、按 IP 聚合。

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
二次确认与 10 秒撤销。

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
| `devices` | `mac` | IP、主机名、厂商、随机 MAC、首次/最后出现、trusted、alias、note |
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
| GET | `/api/alerts` | 告警列表（level / category / status / limit / offset） |
| POST | `/api/alerts/false-positive` | 标为误报 |
| POST | `/api/undo` | 10 秒内撤销写操作 |
| GET | `/api/logs` | 站点命中检索（since / until / rule / ip / q） |
| GET | `/api/reports` | 日报日期列表 |
| GET | `/api/reports/<day>` | 某天日报详情 |
| GET | `/api/settings` | 阈值与通道状态（**不回传密钥**） |
| POST | `/api/settings` | 保存阈值、日报时间、扫描间隔 |
| GET | `/api/whitelist` | 白名单与误报抑制规则 |
| GET | `/api/metrics` | 指标口径表 |
| POST | `/api/scan` | 立即跑一轮 |
| POST | `/api/report/generate` | 手动生成并推送日报 |

错误响应统一为 `{"ok": false, "error": "...", "hint": "..."}`，
**hint 写清可能原因与处理方式**，不只抛错误码。

---

## 7. 测试方式

```bash
python3 netguard.py selftest      # 35 项，全部用标准库，不依赖 pytest
```

覆盖范围：工具函数、配置与脱敏、存储 CRUD 与聚合、站点日志解析与规则命中、
增量读取与轮转、主机正则与宝塔白名单、规则注册表、告警去重/升级/夜间/误报/撤销、
钉钉关键词与加签、AI 脱敏与 CVE 过滤与降级、安全评分、指标口径完整性、
日报数据与对比、引擎单轮与断线补偿、看板启动与鉴权、留存清理。

**未覆盖**（需真机）：主机域与站点域的真实系统调用、钉钉真实推送、DeepSeek 真实调用、
7 天长期运行。

---

## 8. 部署方式

1. 解压到 `/opt/netguard`：
   `sudo tar -xzf NetGuard-v0.1.0.tar.gz -C /opt/netguard --strip-components=1`
2. `python3 netguard.py init-config` 生成 `config/config.json`，填钉钉、口令、AI key。
3. 宝塔面板 → 软件商店 → Python 项目 → 添加项目：
   - 路径 `/opt/netguard`
   - 启动命令 `python3 netguard.py watch web`
   - 使用系统 Python 解释器，不建虚拟环境
4. 宝塔安全页放行 8765 端口；**只保留一套防火墙**（宝塔用 firewalld，ufw 会冲突）。
5. 手机连家里 Wi-Fi 访问 `http://<笔记本内网IP>:8765`，首次访问设置口令。
6. 面板重载或升级造成的中断由断线补偿兜底，看板顶部会标黄。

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
- **换完整 OUI 库**：把 `{"AABBCC": "厂商"}` 格式的 JSON 放到 `config/oui.json`，
  `OuiTable` 会自动合并。
