"""根据挂载配置查找引导文件，仅核对静态引用，不执行 GRUB 命令。"""
import os
from pathlib import Path
import re
import stat

from linuxfs import (LINUX_FS, btrfs_mount_kwargs, inspect_btrfs, inspect_xfs,
                     probe_unmounted, read_regular_file, safe_mount)
from storage import EXT, debug_read
from targets import regular


def _row_parent_disks(row):
    if row.get("type") == "lvm":
        parents = sorted(set(row.get("lvm_parents") or ([row["disk"]] if row.get("disk") else [])))
        return parents if len(parents) == 1 else []
    return [row["disk"]] if row.get("disk") else []


def boot_device(row, rows, checks):
    """区分根分区内的 boot 目录与独立启动分区，无法唯一确认时停止探测。"""
    entries = [c for c in checks if c["mount"] == "/boot"]
    if not entries:
        return row, "boot/"
    if len(entries) != 1 or entries[0]["status"] != "clear":
        raise ValueError("独立 /boot 的设备引用未核实")
    hits = [r for r in rows if [r["path"]] == entries[0]["matches"]]
    if len(hits) != 1:
        raise ValueError("无法唯一定位 /boot")
    boot = hits[0]
    row_disks = _row_parent_disks(row)
    if (len(row_disks) != 1 or boot["disk"] != row_disks[0] or boot["protected"] or boot["mounts"]
            or boot.get("conflict") or (boot["fs"] or "").lower() not in LINUX_FS or not boot["uuid"]
            or boot["type"] != "part" or not boot["leaf"] or boot["path"] == row["path"]):
        raise ValueError("仅核对同盘、未占用且标识唯一的独立 Linux 启动分区")
    boot_fs = boot["fs"].lower()
    if boot_fs in EXT:
        header = debug_read(boot["path"], "show_super_stats -h")
        if not re.search(r"^Filesystem UUID:[ \t]+" + re.escape(boot["uuid"]) + r"$", header, re.M | re.I):
            raise ValueError("/boot UUID 复核失败")
    elif boot_fs == "xfs":
        info = inspect_xfs(boot["path"], expected_uuid=boot["uuid"])
        if not info.get("uuid") or info["uuid"].lower() != boot["uuid"].lower():
            raise ValueError("/boot XFS UUID 复核失败")
    elif boot_fs == "btrfs":
        info = inspect_btrfs(boot["path"], expected_uuid=boot["uuid"])
        if not info.get("uuid") or info["uuid"].lower() != boot["uuid"].lower() or info.get("num_devices") != 1:
            raise ValueError("/boot Btrfs fsid 或设备数复核失败")
    return boot, ""


def _scan_mounted_boot(base_root, prefix, reader):
    """安全枚举已只读挂载目录中的引导文件，拒绝符号链接、跨设备与条目超限。"""
    root = Path(base_root)
    base_dev = root.lstat().st_dev
    boot_dir = root / prefix.rstrip("/") if prefix else root
    boot_meta = boot_dir.lstat()
    if stat.S_ISLNK(boot_meta.st_mode) or not stat.S_ISDIR(boot_meta.st_mode) or boot_meta.st_dev != base_dev:
        raise ValueError("启动目录不在目标文件系统")
    files = {}
    for index, path in enumerate(boot_dir.iterdir()):
        if index >= 4096:
            raise ValueError("启动目录条目超限")
        meta = path.lstat()
        if (stat.S_ISREG(meta.st_mode) and not stat.S_ISLNK(meta.st_mode)
                and meta.st_dev == base_dev and not (getattr(meta, "st_file_attributes", 0) & 0x400)):
            files[path.name] = meta.st_size
    for name in ("grub/grub.cfg", "grub2/grub.cfg"):
        text = reader(prefix + name if prefix else name)
        if text:
            return files, name, text
    raise ValueError("未读取到 GRUB 主配置，需核对实际引导方式")


def artifacts(row, rows, checks, read, *, mount_root=None):
    """收集引导配置和文件信息，供后续规则核对内核与初始内存盘。"""
    files = {}
    if "device" in row:
        dev, prefix = boot_device(row, rows, checks)
        source = dev["path"]
        dev_fs = (dev.get("fs") or "").lower()
        if dev_fs in EXT:
            listing = debug_read(source, "ls -p /boot" if prefix else "ls -p /")
            if "/.//" not in listing:
                raise ValueError("无法读取启动目录")
            for line in listing.splitlines():
                parts = line.split("/")
                if len(parts) >= 8 and parts[2].startswith("10") and parts[6].isdigit():
                    files[parts[5]] = int(parts[6])
            def config(name):
                return read(source, prefix + name)
            configs = ("grub/grub.cfg", "grub2/grub.cfg")
            for name in configs:
                text = config(name)
                if text:
                    return {"source": source, "config": name, "files": files, "text": text,
                            "root": {key: row.get(key) for key in ("label", "uuid", "partuuid", "partlabel")}}
            raise ValueError("未读取到 GRUB 主配置，需核对实际引导方式")
        if dev_fs in ("xfs", "btrfs"):
            if dev["path"] == row["path"] and mount_root is not None:
                files, name, text = _scan_mounted_boot(
                    mount_root, prefix, lambda rel: read(rel)
                )
                return {"source": source, "config": name, "files": files, "text": text,
                        "root": {key: row.get(key) for key in ("label", "uuid", "partuuid", "partlabel")}}
            subvol = dev.get("subvol")
            if dev_fs == "btrfs" and subvol is None:
                _, subvol = probe_unmounted(dev)
            mount_kwargs = btrfs_mount_kwargs(subvol) if dev_fs == "btrfs" else {}
            with safe_mount(dev, write=False, **mount_kwargs) as boot_mnt:
                files, name, text = _scan_mounted_boot(
                    boot_mnt, prefix, lambda rel: read_regular_file(boot_mnt, rel)
                )
            return {"source": source, "config": name, "files": files, "text": text,
                    "root": {key: row.get(key) for key in ("label", "uuid", "partuuid", "partlabel")}}
        raise ValueError("不支持的启动分区文件系统")
    else:
        if any(c["mount"] == "/boot" for c in checks):
            raise ValueError("目录模式无法核实独立 /boot 归属")
        root = Path(row["path"])
        boot = root / "boot"
        if boot.is_symlink() or boot.stat().st_dev != root.stat().st_dev:
            raise ValueError("启动目录不在目标文件系统")
        source = str(boot)
        for index, path in enumerate(boot.iterdir()):
            if index >= 4096:
                raise ValueError("启动目录条目超限")
            if regular(root, "boot/" + path.name):
                files[path.name] = path.stat().st_size
        def config(name):
            return read(root, "boot/" + name)
    configs = ("grub/grub.cfg", "grub2/grub.cfg")
    for name in configs:
        text = config(name)
        if text:
            return {"source": source, "config": name, "files": files, "text": text,
                    "root": {key: row.get(key) for key in ("label", "uuid", "partuuid", "partlabel")}}
    raise ValueError("未读取到 GRUB 主配置，需核对实际引导方式")
