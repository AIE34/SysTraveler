"""Inventory and read-only Linux root discovery. Never mount or run target code."""
import json
import os
import re
import select
import shutil
import stat
import subprocess
import time
from collections import Counter
from pathlib import Path

from host import release, system_release

EXT = {"ext2", "ext3", "ext4"}
SYSTEM = {"/", "/usr", "/var", "/home", "/boot", "/boot/efi", "/efi", "[SWAP]"}
MARKERS = ("usr/lib/os-release", "etc/os-release")
COLUMNS = "NAME,PATH,TYPE,SIZE,FSTYPE,UUID,PARTUUID,LABEL,PARTLABEL,MOUNTPOINTS,MAJ:MIN,MODEL,RO"


def inventory():
    for columns in (COLUMNS + ",PTTYPE,LOG-SEC,DISK-SEQ", COLUMNS):
        proc = subprocess.run(["/usr/bin/lsblk", "-Jb", "-o", columns],
                              capture_output=True, timeout=12)
        if not proc.returncode:
            return json.loads(proc.stdout)["blockdevices"]
    proc.check_returncode()


def debug_read(device, request, *, log_tail=False, binary_data=False):
    """Read with debugfs using fixed commands and validated journal IDs."""
    binary = next((p for p in ("/usr/sbin/debugfs", "/sbin/debugfs") if Path(p).is_file()), None)
    if not binary:
        raise OSError("缺少 debugfs")
    deadline = time.monotonic() + 3
    buf = bytearray()
    total = 0
    with subprocess.Popen([binary, "-R", request, device], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          env={"LC_ALL": "C"}) as proc:
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    raise TimeoutError("探针超时")
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                total += len(chunk)
                if total > 8 * 1024 * 1024:
                    raise OSError("超过日志读取预算")
                buf.extend(chunk)
                if log_tail:
                    del buf[:-65536]
                if not binary_data and len(buf) > 65536:
                    raise OSError("系统标识过大")
        finally:
            if proc.poll() is None:
                proc.kill()
    return bytes(buf) if binary_data else buf.decode(errors="replace")


def ext_release(path):
    if not os.access(path, os.R_OK):
        raise PermissionError("设备不可读")
    if "Type: directory" not in debug_read(path, "stat /etc"):
        return None
    for marker in MARKERS:
        if "Type: regular" in debug_read(path, "stat /" + marker):
            result = release(debug_read(path, "cat /" + marker))
            if result:
                return result
    return None


def dev_id(number):
    return f"{os.major(number)}:{os.minor(number)}"


def mounted_release(root, expected):
    """Read only a read-only mount, without following marker or directory links."""
    base = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if dev_id(os.fstat(base).st_dev) != expected:
            raise OSError("挂载点已变更")
        if not os.fstatvfs(base).f_flag & os.ST_RDONLY:
            raise OSError("挂载点可写")
        for marker in MARKERS:
            fd = os.dup(base)
            try:
                parts = marker.split("/")
                for index, component in enumerate(parts):
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                    if index < len(parts) - 1:
                        flags |= os.O_DIRECTORY
                    child = os.open(component, flags, dir_fd=fd)
                    os.close(fd)
                    fd = child
                    if dev_id(os.fstat(fd).st_dev) != expected:
                        raise OSError("跨设备路径")
                meta = os.fstat(fd)
                if stat.S_ISREG(meta.st_mode) and meta.st_size <= 65536:
                    result = release(os.read(fd, 65536).decode(errors="replace"))
                    if result:
                        return result
            except (FileNotFoundError, NotADirectoryError):
                continue
            finally:
                os.close(fd)
    finally:
        os.close(base)
    return None


def probe(row):
    path, expected = row["path"], row["device"]
    meta = os.stat(path, follow_symlinks=False)
    if not stat.S_ISBLK(meta.st_mode) or dev_id(meta.st_rdev) != expected:
        raise OSError("设备身份已变化")
    if row["fs"].lower() in ("ntfs", "ntfs3"):
        from targets import WIN, identify
        if row["mounts"]:
            mount = Path(row["mounts"][0])
            if not mount.is_absolute() or dev_id(mount.stat().st_dev) != expected:
                raise OSError("挂载点已变更")
            result = identify(mount)
            return result if result == WIN else None
        binary = shutil.which("ntfsls", path="/usr/bin:/usr/sbin:/bin:/sbin")
        if not binary:
            raise OSError("NTFS 卷未验证 · 缺少 ntfsls，可手选已挂载目录")
        for folder, marker in (("/Windows/System32", "ntoskrnl.exe"),
                               ("/Windows/System32/config", "system")):
            try:
                listing = subprocess.run([binary, "-p", folder, path], timeout=6,
                                         capture_output=True, check=True)
            except subprocess.SubprocessError:
                raise OSError("NTFS 系统标识不可读") from None
            if marker not in listing.stdout.decode(errors="replace").lower().splitlines():
                return None
        return WIN.copy()
    if row["mounts"]:
        if len(row["mounts"]) != 1 or not row["mounts"][0].startswith("/"):
            raise OSError("挂载关系不明确")
        return mounted_release(row["mounts"][0], expected)
    return ext_release(path)


def flatten(node, disk, depth=0):
    yield {
        "disk": disk, "path": node["path"], "device": node["maj:min"], "depth": depth,
        "type": node["type"], "size": node["size"], "model": node.get("model") or "",
        "fs": node.get("fstype") or "", "uuid": node.get("uuid") or "",
        "partuuid": node.get("partuuid") or "", "ro": bool(node.get("ro")),
        "label": node.get("label") or "", "partlabel": node.get("partlabel") or "",
        "mounts": [x for x in node.get("mountpoints", []) if x],
        "pttype": node.get("pttype"), "sector": node.get("log-sec"),
        "sequence": node.get("disk-seq"),
        "leaf": not node.get("children"), "os": None, "selectable": False,
    }
    for child in node.get("children", []):
        yield from flatten(child, disk, depth + 1)


def empty_candidate(row):
    """A hint for the menu, never permission to write."""
    return (row["type"] == "disk" and row["depth"] == 0 and row["leaf"]
            and row["path"] == row["disk"] and row["size"] >= 8 * 2**30
            and row["size"] % 512 == 0 and row["sector"] == 512
            and type(row["sequence"]) is int and row["sequence"] > 0
            and not any(row[k] for k in ("ro", "mounts", "fs", "uuid", "partuuid",
                                          "label", "partlabel", "pttype", "protected"))
            and bool(re.fullmatch(r"/dev/(?:(?:sd|vd|xvd)[a-z]+|nvme[0-9]+n[0-9]+)", row["path"])))


def discover(tree, reader=probe):
    rows = [r for disk in tree for r in flatten(disk, disk["path"])]
    protected = {r["disk"] for r in rows if SYSTEM.intersection(r["mounts"])}
    root_known = any("/" in r["mounts"] for r in rows)
    # A mapped device may appear below more than one physical parent.
    for key in ("uuid", "partuuid"):
        counts = Counter(r[key] for r in rows if r[key])
        for r in rows:
            if r[key] and counts[r[key]] > 1:
                r["conflict"] = True
    for r in rows:
        r["protected"] = r["disk"] in protected
        if r["protected"]:
            status = "保护 · 当前系统使用中"
        elif not root_known:
            status = "暂停 · 无法定位当前根设备"
        elif r["type"] not in ("disk", "part", "loop") or not r["leaf"]:
            status = "仅展示 · 分层设备或容器"
        elif r.get("conflict"):
            status = "暂停 · 标识重复"
        elif empty_candidate(r):
            r["install_candidate"] = True
            status = "待验空盘 · 可选安装"
        elif not r["fs"]:
            status = "未识别文件系统"
        elif r["fs"].lower() in ("bitlocker", "bitlocker2"):
            status = "BitLocker 加密卷 · 未解锁，系统未知"
        elif r["fs"] not in EXT | {"ntfs", "ntfs3"} and not (r["mounts"] and r["fs"] == "xfs"):
            status = "仅展示 · 暂不支持此文件系统"
        elif not (r["uuid"] or r["partuuid"]):
            status = "暂停 · 缺少稳定标识"
        else:
            try:
                r["os"] = reader(r)
                r["selectable"] = bool(r["os"])
                status = "未确认系统标识"
                if r["os"]:
                    status = "Windows 系统候选" if r["os"]["id"] == "windows" else "Linux 系统候选"
            except PermissionError:
                status = "权限不足 · 请运行 syst start 或检查服务组权限"
            except OSError as exc:
                status = "跳过 · " + str(exc)
        r["status"] = status
    summarize_disks(rows, system_release())
    return rows


def summarize_disks(rows, running_os):
    """Group roots under their backing disks without changing selection permissions."""
    disks = {r["path"]: r for r in rows if r["depth"] == 0}
    for disk in disks.values():
        disk["systems"] = []
        disk["disk_role"] = "protected" if disk["protected"] else "unknown"
    for row in rows:
        current = "/" in row["mounts"]
        if not current and not row["selectable"]:
            continue
        disk = disks[row["disk"]]
        if current:
            row["os"] = running_os
            row["status"] = "当前根分区 · 保护"
        disk["disk_role"] = "current" if current else "target"
        disk["systems"].append({"root": row["path"], "os": row["os"]})
    for disk in disks.values():
        if disk["disk_role"] == "current":
            disk["status"] = "当前系统盘 · 保护"
        elif disk["disk_role"] == "target":
            disk["status"] = "目标系统盘"


def recheck(selected, rows):
    keys = ("path", "device", "uuid", "partuuid", "fs", "size", "mounts", "os")
    matches = [r for r in rows if r["selectable"] and selected["selectable"]
               and all(selected[k] == r[k] for k in keys)]
    if len(matches) != 1:
        raise ValueError("设备或系统标识发生变化，请刷新后重选")
    return matches[0]
