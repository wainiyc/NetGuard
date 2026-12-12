# -*- coding: utf-8 -*-
"""构建发布产物（版本规则三）。

用法：
    python3 scripts/build_release.py 0.1.0

产物：
    releases/v0.1.0/source/                 源码快照
    releases/v0.1.0/bin/NetGuard-v0.1.0.tar.gz   部署包

部署包解压方式：
    sudo tar -xzf NetGuard-v0.1.0.tar.gz -C /opt/netguard --strip-components=1
"""
import os
import shutil
import sys
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 进包的内容（相对项目根）
INCLUDE = [
    "netguard.py",
    "src",
    "config/config.example.json",
    "tests",
    "scripts",
    "docs",
    "README.md",
    "CHANGELOG.md",
    ".gitignore",
]

# 永不进包
EXCLUDE_DIRS = {"__pycache__", ".git", "data", "logs", "releases", ".workbuddy",
                "screenshots"}  # docs/screenshots 只用于文档预览，不进部署包
EXCLUDE_SUFFIX = (".pyc", ".pyo", ".db", ".log", ".sqlite")
# 介绍性文章与其配图只用于对外展示，不进运行产物（配图排除后文章里的图片引用会悬空，故一并排除）
EXCLUDE_FILES = {"NetGuard-项目介绍.md"}


def _ignore(dirpath, names):
    out = []
    for name in names:
        if name in EXCLUDE_DIRS:
            out.append(name)
        elif name in EXCLUDE_FILES:
            out.append(name)
        elif name.endswith(EXCLUDE_SUFFIX):
            out.append(name)
        elif name == "config.json" and os.path.basename(dirpath) == "config":
            out.append(name)  # 真实配置含密钥，绝不进包
    return out


def copy_source(dest):
    os.makedirs(dest, exist_ok=True)
    copied = []
    for item in INCLUDE:
        src = os.path.join(ROOT, item)
        if not os.path.exists(src):
            continue
        target = os.path.join(dest, item)
        if os.path.isdir(src):
            shutil.copytree(src, target, ignore=_ignore, dirs_exist_ok=True)
        else:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(src, target)
        copied.append(item)
    return copied


def make_tarball(source_dir, tar_path):
    """把源码快照打成部署包。

    需求文档（docx，约 2MB）只留在源码快照里，不进部署包——部署到 /opt/netguard
    用不上它，白占体积。
    """
    os.makedirs(os.path.dirname(tar_path), exist_ok=True)
    prefix = "NetGuard"

    def keep(info):
        name = info.name.replace("\\", "/")
        if "需求文档" in name:
            return None
        return info

    with tarfile.open(tar_path, "w:gz") as tar:
        for name in sorted(os.listdir(source_dir)):
            full = os.path.join(source_dir, name)
            tar.add(full, arcname=os.path.join(prefix, name), filter=keep)
    return os.path.getsize(tar_path)


def main():
    if len(sys.argv) < 2:
        print("用法：python3 scripts/build_release.py <版本号，如 0.1.0>")
        return 1
    version = sys.argv[1].lstrip("v")
    release_dir = os.path.join(ROOT, "releases", "v%s" % version)
    source_dir = os.path.join(release_dir, "source")
    bin_dir = os.path.join(release_dir, "bin")

    if os.path.isdir(release_dir):
        shutil.rmtree(release_dir)
    os.makedirs(source_dir, exist_ok=True)
    os.makedirs(bin_dir, exist_ok=True)

    copied = copy_source(source_dir)
    tar_path = os.path.join(bin_dir, "NetGuard-v%s.tar.gz" % version)
    size = make_tarball(source_dir, tar_path)

    print("版本：v%s" % version)
    print("源码快照：%s" % source_dir)
    print("  包含：%s" % "、".join(copied))
    print("部署包：%s（%.1f KB）" % (tar_path, size / 1024.0))
    print("生成时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
