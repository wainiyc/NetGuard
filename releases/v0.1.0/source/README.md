# NetGuard 家庭网络入侵监测系统

跑在家里 Ubuntu 笔记本上的自托管监测系统，同时看守三处：**局域网设备**、**本机主机**、**宝塔面板上的站点**。发现异常推送到钉钉，手机连家里 Wi-Fi 就能打开深色网页看板，每天 07:30 推一份日报。

只发现和告知，不自动封禁，不改防火墙，不抓包，不上传云端。

- 需求依据：`docs/需求文档/NetGuard 家庭网络入侵监测系统 设计需求说明书（V2.0）.docx`
- 交接文档：`docs/HANDOVER.md`（让另一个 AI 读完后能直接接着做）
- 开发文档：`docs/DEV_GUIDE.md`
- 变更记录：`CHANGELOG.md`

## 快速开始

```bash
# 1. 部署到宝塔托管目录
sudo mkdir -p /opt/netguard && sudo tar -xzf NetGuard-v0.1.0.tar.gz -C /opt/netguard --strip-components=1

# 2. 生成配置文件（首次必须）
cd /opt/netguard && python3 netguard.py init-config
# 编辑 config/config.json，填入钉钉 webhook、看板口令、DeepSeek key

# 3. 自检
python3 netguard.py selftest

# 4. 启动（宝塔 Python 项目启动命令填这一条）
python3 netguard.py watch web
```

看板地址：`http://<笔记本内网IP>:8765`，首次访问输入口令，登录状态保持 30 天。

## 版本与产物位置

| 版本 | 源码快照 | 程序产物 | 说明 |
|---|---|---|---|
| v0.1.0 | `releases/v0.1.0/source/` | `releases/v0.1.0/bin/NetGuard-v0.1.0.tar.gz` | 首个可交付版本，覆盖全部 P0 + P1 |

每个版本的源码快照与部署包都在 `releases/<版本号>/` 下，版本说明见 `CHANGELOG.md`。

## 运行环境

- Ubuntu 20.04 及以上，系统自带 Python 3.8 以上
- 零第三方依赖，不需要虚拟环境，不使用宝塔自带 Python
- 看板端口 8765（需在宝塔面板安全页放行）
- 以 root 身份运行但全程只读，不修改任何系统配置
- Windows 下可降级运行（仅局域网功能），用于开发与自检
