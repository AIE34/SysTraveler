"""在救援机保存命名工作盘。调用方持有登记盘锁，临时启动层永不合并。"""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

from repair import private_file, sync_directory
from snapshots import fingerprint, stamp

POINT = re.compile(r"[a-f0-9]{64}\.\d{8}-\d{6}-\d{6}\.(manual|auto)\.[a-f0-9]{64}\.raw")
FILES = {"root.uuid", "installed.json", "source.sha256", "source.config", "audit.jsonl"}


def checked(folder):
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("副本目录异常")
    return folder


def destination(store, name):
    if not re.fullmatch(r"[\w-][\w .-]{0,39}", name) or name.endswith((".", " ")):
        raise ValueError("名称限 1 至 40 字，可用文字、数字、空格、短横线和下划线")
    dest = store / name
    if dest.exists() or dest.is_symlink():
        raise ValueError("名称已存在，请换一个名称")
    return dest


def library(home):
    """接管旧版遗留的完整工作盘，不把历史审计或整盘恢复备份当作可删除副本。"""
    store = home / "saved"
    store.mkdir(mode=0o700, exist_ok=True)
    checked(store)
    for parent in [home, *home.glob("previous-*")]:
        if parent != home:
            checked(parent)
        old = parent / "simulation"
        if not old.exists() or not (checked(old) / "disk.raw").exists():
            continue
        if (old / ".temporary").exists():
            # 仅在持有登记盘独占锁时清理上次异常退出的临时工作盘。
            private_file(old / ".temporary")
            discard(old)
            continue
        disk = private_file(old / "disk.raw")
        label = time.strftime("旧副本-%Y%m%d-%H%M%S", time.localtime(disk.stat().st_mtime))
        name = label
        i = 1
        while (store / name).exists() or (store / name).is_symlink():
            i += 1
            name = f"{label}-{i}"
        old.rename(store / name)
        sync_directory(store)
        sync_directory(parent)
        print("  已保留旧版工作盘 ·", name)
    return store


def choose(store, select):
    options = []
    for path in sorted(store.iterdir()):
        if path.name.startswith(".") or path.is_symlink() or not path.is_dir():
            continue
        disk = private_file(checked(path) / "disk.raw")
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(disk.stat().st_mtime))
        options.append((f"{path.name} · {when}", path))
    return select("已保存的副本", options)


def copy_system(source, dest, loading=False):
    """按白名单复制，排除客机临时文件、挂载目录及覆盖原盘前的备份。"""
    disk = private_file(checked(source) / "disk.raw")
    before = stamp(disk)
    print("  正在复制并校验工作盘…", flush=True)
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".copy-") as tmp:
        stage = Path(tmp) / "simulation"
        stage.mkdir(mode=0o700)
        for path in source.iterdir():
            if path.name in FILES or re.fullmatch(r"[0-9a-f]{64}\.before", path.name):
                shutil.copyfile(private_file(path), stage / path.name)
            elif path == disk or (loading and POINT.fullmatch(path.name)):
                # 旧版快照只随旧版副本读取。新存档只包含保存时的工作盘。
                target = stage / path.name
                subprocess.run(["cp", "--reflink=auto", "--sparse=always", "--",
                                private_file(path), target], check=True)
                if fingerprint(path) != fingerprint(target):
                    raise ValueError("副本校验失败")
        private_file(stage / "root.uuid")
        if loading:
            (stage / ".temporary").touch(mode=0o600)
        for item in stage.iterdir():
            with item.open("r+b") as stream:
                os.fsync(stream.fileno())
        if stamp(disk) != before or dest.exists() or dest.is_symlink():
            raise ValueError("工作盘或保存位置已变化")
        sync_directory(stage)
        stage.rename(dest)
        sync_directory(dest.parent)


def discard(work):
    """只移除工作镜像和本次快照。原盘恢复备份与审计文件必须保留。"""
    for path in checked(work).iterdir():
        if path.name == "disk.raw" or POINT.fullmatch(path.name):
            private_file(path).unlink()
    sync_directory(work)


def archive(work):
    folder = Path(tempfile.mkdtemp(prefix="history-", dir=work.parent))
    work.rename(folder / "simulation")
    sync_directory(work.parent)


def manage(store, select):
    path = choose(store, select)
    if not path:
        return
    action = select(path.name, [("改名", "rename"), ("删除", "delete")])
    if action == "rename":
        name = input("  新名称，回车取消 > ").strip()
        if name:
            path.rename(destination(store, name))
            sync_directory(store)
            print("  已改名 ·", name)
    elif action == "delete":
        print("  将删除副本及其旧版快照 ·", path.name)
        if input("  输入副本名称确认删除，回车取消 > ").strip() == path.name:
            history = Path(tempfile.mkdtemp(prefix="history-", dir=store.parent))
            path.rename(history / "simulation")
            sync_directory(store)
            discard(history / "simulation")
            print("  已删除副本。")
