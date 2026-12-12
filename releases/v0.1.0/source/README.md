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

# 3. 自检
python3 netguard.py selftest

# 4. 启动（宝塔 Python 项目启动命令填这一条）
python3 netguard.py watch web
```

看板地址：`http://<笔记本内网IP>:8765`，首次访问设置口令，登录状态保持 30 天。

**钉钉与 DeepSeek 不用改配置文件**：登录后进「设置」页直接填 Webhook、加签密钥、
API Key，点「测试」验证链路即可。密钥只写不回显，填错会给出具体原因。

启用 DeepSeek 后，看板会自动推断新设备的类型（手机 / 电视 / 摄像头 / 路由器等），
以 `✨` 标注在设备清单里供参考；推断结果**不参与告警判定**，失败会自动降级。
也可以在设备页对单台点「AI 识别」。

## 版本与产物位置

| 版本 | 源码快照 | 程序产物 | 说明 |
|---|---|---|---|
| v0.1.0 | `releases/v0.1.0/source/` | `releases/v0.1.0/bin/NetGuard-v0.1.0.tar.gz` | 首个可交付版本，覆盖全部 P0 + P1；已含看板在线配置钉钉与 DeepSeek、首次运行基线、OUI 补全，并在 Ubuntu 真机验证部署 |

每个版本的源码快照与部署包都在 `releases/<版本号>/` 下，版本说明见 `CHANGELOG.md`。

## 运行环境

- Ubuntu 20.04 及以上，系统自带 Python 3.8 以上
- 零第三方依赖，不需要虚拟环境
- 看板端口 8765，**建议只对局域网放行**（`ufw allow from <网段> to any port 8765 proto tcp`）
- 以 root 身份运行但全程只读，不修改任何系统配置
- Windows 下可降级运行（仅局域网功能），用于开发与自检

## 宝塔 Python 项目注意事项

宝塔的 Python 项目会往解释器里装 uwsgi / gunicorn / daphne 等托管依赖，
**Ubuntu 系统 Python 禁用了 ensurepip，会直接安装失败**。两个办法：

1. 在面板「Python 环境」里装一个面板托管的 Python（本次用的是 3.12.16，
   路径 `/www/server/pyporject_evn/versions/3.12.16/bin/python3.12`），项目选它；
2. 或者不用宝塔托管，改用 systemd 单元跑 `python3 netguard.py watch web`。

NetGuard 本身仍然零第三方依赖，用哪个解释器都一样。
