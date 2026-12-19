"""根据挂载配置查找引导文件，仅核对静态引用，不执行 GRUB 命令。"""
from pathlib import Path
import re

from storage import EXT, debug_read
from targets import regular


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
    if (boot["disk"] != row["disk"] or boot["protected"] or boot["mounts"]
            or boot.get("conflict") or boot["fs"] not in EXT or not boot["uuid"]
            or boot["type"] != "part" or not boot["leaf"] or boot["path"] == row["path"]):
        raise ValueError("仅核对同盘、未占用且标识唯一的独立 ext 启动分区")
    header = debug_read(boot["path"], "show_super_stats -h")
    if not re.search(r"^Filesystem UUID:[ \t]+" + re.escape(boot["uuid"]) + r"$", header, re.M | re.I):
        raise ValueError("/boot UUID 复核失败")
    return boot, ""


def artifacts(row, rows, checks, read):
    """收集引导配置和文件信息，供后续规则核对内核与初始内存盘。"""
    files = {}
    if "device" in row:
        dev, prefix = boot_device(row, rows, checks)
        source = dev["path"]
        listing = debug_read(source, "ls -p /boot" if prefix else "ls -p /")
        if "/.//" not in listing:
            raise ValueError("无法读取启动目录")
        for line in listing.splitlines():
            parts = line.split("/")
            if len(parts) >= 8 and parts[2].startswith("10") and parts[6].isdigit():
                files[parts[5]] = int(parts[6])
        def config(name):
            return read(source, prefix + name)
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
