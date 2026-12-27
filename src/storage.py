"""枚举块设备并只读识别系统。运行中的系统及其底层磁盘受保护。"""
import errno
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

from host import RELEASE_MARKERS as MARKERS, release, system_release
from linuxfs import LINUX_FS, LVM_PV_FS, parse_mountinfo_entry, probe_unmounted

EXT = {"ext2", "ext3", "ext4"}
SYSTEM = {"/", "/usr", "/var", "/home", "/boot", "/boot/efi", "/efi", "[SWAP]"}
LIVE_ROOT_FS = {"overlay", "tmpfs", "aufs"}
LIVE_MEDIA_EXACT = {"/cdrom", "/rofs", "/media/cdrom", "/run/initramfs/live"}
LIVE_MEDIA_PREFIXES = ("/run/live/", "/lib/live/mount/", "/run/archiso/")
COLUMNS = "NAME,PATH,TYPE,SIZE,FSTYPE,UUID,PARTUUID,LABEL,PARTLABEL,MOUNTPOINTS,MAJ:MIN,MODEL,RO"


def inventory():
    """获取设备树。旧版 lsblk 不支持扩展列时仍允许扫描，但不提供空盘安装。"""
    for columns in (COLUMNS + ",PTTYPE,LOG-SEC,DISK-SEQ", COLUMNS):
        proc = subprocess.run(["/usr/bin/lsblk", "-Jb", "-o", columns],
                              capture_output=True, timeout=12)
        if not proc.returncode:
            return json.loads(proc.stdout)["blockdevices"]
    proc.check_returncode()


def debug_read(device, request, *, log_tail=False, binary_data=False):
    """限制 debugfs 的执行时间与输出大小，防止异常文件拖住整个扫描。"""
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


def mounted_release(root, expected, fs=""):
    """逐层打开只读挂载内的系统标识文件，拒绝符号链接和跨设备路径。"""
    base = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        base_dev = os.fstat(base).st_dev
        if fs.lower() == "btrfs":
            mountinfo = Path("/proc/self/mountinfo")
            if not mountinfo.is_file():
                raise OSError("挂载点已变更")
            entry = parse_mountinfo_entry(root, mountinfo.read_text(errors="replace"))
            if entry is None or not entry["source"].startswith("/"):
                raise OSError("挂载点已变更")
            src_real = os.path.realpath(entry["source"])
            src_meta = os.stat(src_real, follow_symlinks=False)
            if not stat.S_ISBLK(src_meta.st_mode) or dev_id(src_meta.st_rdev) != expected:
                raise OSError("挂载点已变更")
        elif dev_id(base_dev) != expected:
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
                    if os.fstat(fd).st_dev != base_dev:
                        raise OSError("跨设备路径")
                meta = os.fstat(fd)
                if stat.S_ISREG(meta.st_mode) and meta.st_size <= 65536:
                    result = release(os.read(fd, 65536).decode(errors="replace"))
                    if result:
                        return result
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as exc:
                if exc.errno != errno.ELOOP:
                    raise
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
        return mounted_release(row["mounts"][0], expected, fs=row["fs"])
    if row["fs"].lower() in ("xfs", "btrfs"):
        os_info, subvol = probe_unmounted(row)
        if row["fs"].lower() == "btrfs" and subvol is not None:
            row["subvol"] = subvol
        return os_info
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
    """仅用于展示待验磁盘。无分区表不能证明磁盘上没有数据。"""
    return (row["type"] == "disk" and row["depth"] == 0 and row["leaf"]
            and row["path"] == row["disk"] and row["size"] >= 8 * 2**30
            and row["size"] % 512 == 0 and row["sector"] == 512
            and type(row["sequence"]) is int and row["sequence"] > 0
            and not any(row[k] for k in ("ro", "mounts", "fs", "uuid", "partuuid",
                                          "label", "partlabel", "pttype", "protected"))
            and bool(re.fullmatch(r"/dev/(?:(?:sd|vd|xvd)[a-z]+|nvme[0-9]+n[0-9]+)", row["path"])))


def _live_media_row(row):
    """判断设备是否承载已挂载的 Live ISO / squashfs 根介质。"""
    mounts = row.get("mounts") or ()
    if not mounts:
        return False
    if (row.get("fs") or "").lower() in ("iso9660", "squashfs", "udf"):
        return True
    for mp in mounts:
        norm = mp.rstrip("/") or "/"
        if norm in LIVE_MEDIA_EXACT or norm.startswith(LIVE_MEDIA_PREFIXES):
            return True
    return False


def _detect_live_root(rows, mountinfo_text=None):
    """仅当 / 确认为内存/overlay 根且存在已挂载 Live 介质时返回 (True, 介质盘集合)。"""
    if mountinfo_text is None:
        mountinfo = Path("/proc/self/mountinfo")
        if not mountinfo.is_file():
            return False, set()
        try:
            mountinfo_text = mountinfo.read_text(errors="replace")
        except OSError:
            return False, set()
    root_entry = parse_mountinfo_entry("/", mountinfo_text)
    if not root_entry:
        return False, set()
    # 块设备作为 / 却未出现在 lsblk 时仍必须暂停，防止误把当前系统盘当作离线目标。
    if root_entry["fstype"] not in LIVE_ROOT_FS or root_entry["source"].startswith("/dev/"):
        return False, set()
    live_disks = {r["disk"] for r in rows if _live_media_row(r)}
    if not live_disks:
        return False, set()
    return True, live_disks


def discover(tree, reader=probe):
    """先汇总根设备和重复标识，再探测系统，避免扫描顺序影响保护判断。"""
    rows = [r for disk in tree for r in flatten(disk, disk["path"])]
    protected = {r["disk"] for r in rows if SYSTEM.intersection(r["mounts"])}
    block_root_known = any("/" in r["mounts"] for r in rows)
    live_root_known = False
    if not block_root_known:
        live_root_known, live_disks = _detect_live_root(rows)
        protected.update(live_disks)
    root_known = block_root_known or live_root_known
    # 同一映射设备可能同时出现在多块物理盘下；若被系统挂载则保护所有关联物理盘。
    lvm_parents = {}
    for r in rows:
        if r["type"] == "lvm":
            lvm_parents.setdefault(r["device"], set()).add(r["disk"])
    for r in rows:
        if r["type"] == "lvm" and SYSTEM.intersection(r["mounts"]):
            protected.update(lvm_parents.get(r["device"], ()))
    for key in ("uuid", "partuuid"):
        counts = Counter(r[key] for r in rows if r[key])
        for r in rows:
            if r[key] and counts[r[key]] > 1:
                r["conflict"] = True
    for r in rows:
        r["protected"] = r["disk"] in protected
        if r["type"] == "lvm":
            r["lvm_parents"] = sorted(lvm_parents.get(r["device"], {r["disk"]}))
        if r["protected"]:
            status = "保护 · 当前系统使用中"
        elif not root_known:
            status = "暂停 · 无法定位当前根设备"
        elif r["fs"] == LVM_PV_FS and r["leaf"]:
            status = "LVM 物理卷 · 未激活（仅报告，不自动激活）"
        elif r["type"] not in ("disk", "part", "loop", "lvm") or not r["leaf"]:
            status = "仅展示 · 分层设备或容器"
        elif r["type"] == "lvm" and len(r.get("lvm_parents", [])) > 1:
            r["conflict"] = True
            status = "暂停 · 多盘 LVM，暂不支持直接修复"
        elif r.get("conflict"):
            status = "暂停 · 标识重复"
        elif block_root_known and empty_candidate(r):
            r["install_candidate"] = True
            status = "待验空盘 · 可选安装"
        elif not r["fs"]:
            status = "未识别文件系统"
        elif r["fs"].lower() in ("bitlocker", "bitlocker2"):
            status = "BitLocker 加密卷 · 未解锁，系统未知"
        elif r["fs"].lower() not in LINUX_FS | {"ntfs", "ntfs3"}:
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
            except (OSError, ValueError) as exc:
                status = "跳过 · " + str(exc)
        r["status"] = status
    summarize_disks(rows, system_release())
    return rows


def summarize_disks(rows, running_os):
    """将分区结果归到整盘，汇总信息不改变单个分区的操作权限。"""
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
    """按设备号、分区标识、挂载和系统信息重新匹配，只接受唯一结果。"""
    keys = ("path", "device", "uuid", "partuuid", "fs", "size", "mounts", "os")
    matches = [r for r in rows if r["selectable"] and selected["selectable"]
               and all(selected[k] == r[k] for k in keys)]
    if len(matches) != 1:
        raise ValueError("设备或系统标识发生变化，请刷新后重选")
    return matches[0]
