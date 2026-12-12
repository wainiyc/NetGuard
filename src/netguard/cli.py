# -*- coding: utf-8 -*-
"""命令行入口。

宝塔 Python 项目的启动命令：python3 netguard.py watch web
"""
import argparse
import os
import sys

from . import __version__, config as config_mod, logging_setup, util
from .scheduler import Engine


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="netguard",
        description="NetGuard 家庭网络入侵监测系统",
    )
    parser.add_argument("--config", default=None, help="配置文件路径（默认 config/config.json）")
    parser.add_argument("--version", action="version", version="NetGuard %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("init-config", help="生成 config/config.json 模板（已存在则不覆盖）")

    watch = sub.add_parser("watch", help="启动监测主循环")
    watch.add_argument("mode", nargs="?", default="", help="填 web 表示同时启动看板")
    watch.add_argument("--web", action="store_true", help="同时启动看板")

    sub.add_parser("web", help="只启动看板（读取最近一次快照）")
    sub.add_parser("once", help="只跑一轮检测后退出")

    report = sub.add_parser("report", help="生成并推送日报")
    report.add_argument("--day", default=None, help="日期 YYYY-MM-DD，默认昨天")

    sub.add_parser("selftest", help="运行静态自检")
    return parser


def _load(args):
    cfg = config_mod.load(args.config)
    logger = logging_setup.setup(
        cfg.log_dir,
        cfg.get("logging.level", "INFO"),
        util.safe_int(cfg.get("logging.keep_days", 30), 30),
    )
    return cfg, logger


def cmd_init_config(args):
    cfg_path = args.config or config_mod.default_config_path()
    example = config_mod.write_example()
    if os.path.exists(cfg_path):
        print("配置文件已存在，未覆盖：%s" % cfg_path)
    else:
        util.save_json(cfg_path, config_mod.DEFAULTS)
        print("已生成配置文件：%s" % cfg_path)
        try:
            os.chmod(cfg_path, 0o600)
        except OSError:
            pass
    print("配置模板：%s" % example)
    print("接下来请编辑 config/config.json，至少填这三项：")
    print("  1) dingtalk.webhook（或先保持 enabled=false）")
    print("  2) web.password_sha256（留空则首次访问看板时设置口令）")
    print("  3) ai.api_key（可选，不填就是纯规则结论）")
    return 0


def cmd_once(args):
    cfg, logger = _load(args)
    engine = Engine(cfg, logger)
    snapshot = engine.run_once()
    ingest = snapshot.get("ingest", {})
    print("本轮完成：耗时 %d ms" % snapshot.get("elapsed_ms", 0))
    print("局域网：在线 %d 台，陌生 %d 台" % (
        snapshot["lan"].get("online_count", 0), snapshot["lan"].get("unknown_count", 0)))
    print("主机：新增端口 %d 个%s" % (
        len(snapshot["host"].get("new_ports", [])),
        "（%s）" % snapshot["host"].get("degraded_reason")
        if snapshot["host"].get("degraded_reason") else ""))
    print("站点：读 %d 行，命中 %d 条%s" % (
        snapshot["site"].get("lines_read", 0), snapshot["site"].get("hits", 0),
        "（%s）" % snapshot["site"].get("degraded_reason")
        if snapshot["site"].get("degraded_reason") else ""))
    print("告警：新增 %d 条，更新 %d 条，推送 %s" % (
        ingest.get("created", 0), ingest.get("updated", 0),
        "成功" if ingest.get("pushed") else "未推送"))
    engine.store.close()
    return 0


def cmd_report(args):
    cfg, logger = _load(args)
    engine = Engine(cfg, logger)
    result = engine.report.generate_and_push(args.day)
    print(result["text"])
    print("---")
    print("推送：%s" % ("成功" if result["pushed"] else "未推送（%s）" % result["error"]))
    engine.store.close()
    return 0


def cmd_watch(args):
    cfg, logger = _load(args)
    engine = Engine(cfg, logger)
    want_web = args.web or (args.mode or "").lower() == "web"
    server = None
    if want_web:
        from .web import WebServer
        server = WebServer(engine, logger)
    logger.info("NetGuard %s 启动（web=%s）", __version__, want_web)
    try:
        engine.serve(with_web=want_web, web_server=server)
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在退出")
        engine.stop()
    return 0


def cmd_web(args):
    cfg, logger = _load(args)
    engine = Engine(cfg, logger)
    from .web import WebServer
    server = WebServer(engine, logger)
    server.start(block=True)
    return 0


def cmd_selftest(args):
    root = config_mod.project_root()
    sys.path.insert(0, root)
    from tests import selftest
    return selftest.main()


COMMANDS = {
    "init-config": cmd_init_config,
    "once": cmd_once,
    "report": cmd_report,
    "watch": cmd_watch,
    "web": cmd_web,
    "selftest": cmd_selftest,
}


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 1
    handler = COMMANDS.get(args.command)
    if not handler:
        parser.print_help()
        return 1
    return handler(args)
