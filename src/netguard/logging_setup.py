# -*- coding: utf-8 -*-
"""日志：按天切分，保留 30 天（8 可维护性）。"""
import logging
import os
import time
from logging.handlers import TimedRotatingFileHandler

from . import util

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


def setup(log_dir, level="INFO", keep_days=30, name="netguard"):
    """初始化根日志：控制台 + 按天切分文件。"""
    util.ensure_dir(log_dir)
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    logger.propagate = False
    if logger.handlers:
        return logger

    formatter = logging.Formatter(LOG_FORMAT, datefmt="%Y-%m-%d %H:%M:%S")

    console = logging.StreamHandler()
    console.setFormatter(formatter)
    logger.addHandler(console)

    path = os.path.join(log_dir, "netguard.log")
    try:
        file_handler = TimedRotatingFileHandler(
            path, when="midnight", interval=1, backupCount=max(1, int(keep_days)),
            encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        # 落不了盘就只用控制台，不能因为日志把主流程搞挂
        logger.warning("无法写入日志文件 %s，仅输出到控制台", path)
    return logger


def cleanup_old(log_dir, keep_days=30):
    """清理超过保留期的历史日志（TimedRotatingFileHandler 已按 backupCount 轮转，
    这里再兜一层，防止手动改名留下的孤儿文件）。"""
    if not os.path.isdir(log_dir):
        return 0
    cutoff = time.time() - keep_days * 86400
    removed = 0
    for name in os.listdir(log_dir):
        if not name.startswith("netguard.log"):
            continue
        full = os.path.join(log_dir, name)
        try:
            if os.path.isfile(full) and os.path.getmtime(full) < cutoff:
                os.remove(full)
                removed += 1
        except OSError:
            continue
    return removed
