"""XFS、Btrfs（含默认根子卷与 @）及 LVM 的只读发现、安全挂载与单盘写入准入。

安全原则：
- 扫描阶段严禁触发写入、日志回放或 LVM 激活（禁止 vgchange/lvchange/pvscan --cache）。
- 挂载默认只读，强制附加 nodev,nosuid,noexec 与文件系统对应禁回放参数
  （ext*: noload；xfs: norecovery；btrfs: nologreplay）。
- 挂载前核对块设备号，挂载后通过 st_dev 或 /proc/self/mountinfo 校验来源与只读标志，
  退出时可靠卸载；卸载失败时不删除挂载点目录并显式抛错。
- 直接单文件修复仅允许唯一可复核的普通单盘 ext4、XFS、Btrfs 或单盘线性已激活 LV，
  多根子卷、多设备 Btrfs、脏日志、状态未知或复杂/未激活 LVM 一律拒绝写入。
"""
import errno
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from host import RELEASE_MARKERS as MARKERS, release

EXT_FS = {"ext2", "ext3", "ext4"}
LINUX_FS = EXT_FS | {"xfs", "btrfs"}
DIRECT_FS = {"ext4", "xfs", "btrfs"}
LVM_PV_FS = "LVM2_member"
COMMON_SUBVOLS = ("@", "root")
# 常见非根子卷或快照目录名，避免将子卷本身误判为多个根系统。
IGNORED_SUBVOLS = {
    "@home", "@var", "@log", "@cache", "@tmp", "@opt", "@srv", "@root",
    "@snapshots", ".snapshots", "home", "var", "log", "cache", "tmp", "snapshots",
}
_SUBVOL_RE = re.compile(r"^[A-Za-z0-9@._-]+(?:/[A-Za-z0-9@._-]+)*$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
_DEV_PATH_RE = re.compile(r"^/dev/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
# LVM 只读查询配置：禁用元数据备份、归档、写入与 dmeventd 监控，同时保留内核 DM 激活态读取。
LVM_RO_CONFIG = (
    "backup { backup = 0 archive = 0 } "
    "global { metadata_read_only = 1 } "
    "activation { monitoring = 0 }"
)


def dev_id(number):
    return f"{os.major(number)}:{os.minor(number)}"


def _tool(*names):
    for base in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        for name in names:
            path = Path(base) / name
            if path.is_file():
                return str(path)
    return None


def _run(cmd, timeout=8):
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"},
    )


def validate_device_path(path):
    """校验块设备路径，阻断选项注入、路径穿越与控制字符。"""
    if (not isinstance(path, str) or not _DEV_PATH_RE.fullmatch(path)
            or any(part in ("", ".", "..") for part in path.split("/")[2:])):
        raise ValueError("块设备路径不安全")
    return path


def validate_subvol(subvol):
    """校验 Btrfs 子卷名，阻断路径穿越、选项注入与控制字符。"""
    if subvol is None or subvol == "":
        return ""
    if (not isinstance(subvol, str)
            or not _SUBVOL_RE.fullmatch(subvol)
            or any(part in ("", ".", "..") for part in subvol.split("/"))):
        raise ValueError("Btrfs 子卷名不安全")
    return subvol


def btrfs_mount_kwargs(subvol):
    """将根子卷选择转换为明确的挂载参数：顶层树显式使用 subvolid=5，避免默认子卷歧义。"""
    if subvol is None:
        return {}
    if subvol == "":
        return {"subvolid": 5}
    return {"subvol": validate_subvol(subvol)}


def mount_options(fs, *, write=False, subvol=None, subvolid=None):
    """生成带隔离与禁回放标志的挂载选项。"""
    kind = (fs or "").lower()
    if kind == "vfat":
        if write:
            raise ValueError("vfat 分区仅允许只读核验")
        if subvol or subvolid is not None:
            raise ValueError("仅 Btrfs 支持指定子卷")
        return "nodev,nosuid,noexec,ro"
    if kind in EXT_FS:
        mode = "rw" if write else "ro,noload"
    elif kind == "xfs":
        mode = "rw" if write else "ro,norecovery"
    elif kind == "btrfs":
        mode = "rw" if write else "ro,nologreplay"
    else:
        raise ValueError(f"不支持的文件系统：{kind or '未知'}")
    opts = f"nodev,nosuid,noexec,{mode}"
    if kind == "btrfs":
        clean_subvol = validate_subvol(subvol)
        if subvolid is not None:
            if type(subvolid) is not int or subvolid < 5:
                raise ValueError("Btrfs subvolid 不合法")
            if clean_subvol:
                raise ValueError("Btrfs 不能同时指定 subvol 与 subvolid")
            opts += f",subvolid={subvolid}"
        elif clean_subvol:
            opts += f",subvol={clean_subvol}"
    elif subvol or subvolid is not None:
        raise ValueError("仅 Btrfs 支持指定子卷")
    return opts


def verify_block_device(path, expected_dev):
    """验证块设备路径未被替换为链接或不同设备号。"""
    validate_device_path(path)
    meta = os.stat(path, follow_symlinks=False)
    if not stat.S_ISBLK(meta.st_mode) or dev_id(meta.st_rdev) != expected_dev:
        raise OSError("设备身份或设备号已变化")
    return meta.st_rdev


def _unescape_mountinfo(field):
    return (field.replace(r"\040", " ").replace(r"\011", "\t")
            .replace(r"\012", "\n").replace(r"\134", "\\"))


def parse_mountinfo_entry(mountpoint, text):
    """在 /proc/self/mountinfo 中查找精确挂载点，返回完整字段字典或 None。"""
    target = os.path.normpath(str(mountpoint))
    for line in (text or "").splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        fields = left.split()
        after = right.split()
        if len(fields) < 6 or len(after) < 3:
            continue
        mnt = _unescape_mountinfo(fields[4])
        if os.path.normpath(mnt) == target:
            return {
                "dev": fields[2],
                "root": _unescape_mountinfo(fields[3]),
                "mountpoint": mnt,
                "options": fields[5],
                "fstype": after[0],
                "source": _unescape_mountinfo(after[1]),
                "super_options": after[2],
            }
    return None


def parse_mountinfo_line(mountpoint, text):
    """在 /proc/self/mountinfo 中查找精确挂载点，返回 (options, source, super_options) 或 None。"""
    entry = parse_mountinfo_entry(mountpoint, text)
    if entry is None:
        return None
    return entry["options"], entry["source"], entry["super_options"]


def _verify_btrfs_subvol_entry(entry, *, subvol=None, subvolid=None, write=False):
    """核验 mountinfo 中实际挂载的 Btrfs 子卷与预期一致，写挂载禁止子卷不明确。"""
    root_rel = (entry.get("root") or "").strip("/")
    super_opts = (entry.get("super_options") or "").split(",")
    super_map = {}
    for item in super_opts:
        if "=" in item:
            k, v = item.split("=", 1)
            super_map[k] = v
    if write and not subvol and subvolid is None:
        raise OSError("Btrfs 写挂载必须显式指定子卷或 subvolid=5")
    if subvolid is not None:
        if root_rel != "":
            raise OSError(f"Btrfs 挂载根路径与预期 subvolid={subvolid} 不符（实际 /{root_rel}）")
        if "subvolid" in super_map and super_map["subvolid"] != str(subvolid):
            raise OSError(f"Btrfs subvolid 不符（预期 {subvolid}，实际 {super_map['subvolid']}）")
        return
    if subvol:
        clean = validate_subvol(subvol)
        super_subvol = super_map.get("subvol", "").strip("/")
        if root_rel != clean or (super_subvol and super_subvol != clean):
            raise OSError(f"Btrfs 子卷不符（预期 {clean}，实际 /{root_rel}）")


def _verify_mounted(mountpoint, row, expected_rdev, *, write=False, subvol=None, subvolid=None):
    """核验挂载点确实来自目标块设备、具备预期隔离属性且子卷一致；mountinfo 缺失时拒绝。"""
    fs = (row.get("fs") or "").lower()
    base_fd = os.open(mountpoint, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(base_fd)
        # ext* / xfs / vfat 的 st_dev 与块设备 st_rdev 一致；Btrfs 为匿名虚拟设备号，需依赖 mountinfo。
        if fs != "btrfs" and meta.st_dev != expected_rdev:
            raise OSError("挂载设备号与目标不符")
        readonly = bool(os.fstatvfs(base_fd).f_flag & os.ST_RDONLY)
        if readonly != (not write):
            raise OSError("挂载点只读/读写状态与预期不符")
    finally:
        os.close(base_fd)
    mountinfo = Path("/proc/self/mountinfo")
    if not mountinfo.is_file():
        raise OSError("缺少 /proc/self/mountinfo，无法核验挂载来源与隔离选项")
    entry = parse_mountinfo_entry(mountpoint, mountinfo.read_text(errors="replace"))
    if entry is None:
        raise OSError("未在 mountinfo 中找到新建挂载点")
    if entry["fstype"].lower() != fs:
        raise OSError(f"挂载文件系统类型不符（预期 {fs}，实际 {entry['fstype']}）")
    opt_set = set(entry["options"].split(","))
    required = {"nodev", "nosuid", "noexec", "rw" if write else "ro"}
    if not required <= opt_set:
        raise OSError("挂载点缺少必要安全隔离选项")
    if fs != "btrfs" and entry["dev"] != dev_id(expected_rdev):
        raise OSError("mountinfo 设备号与目标不符")
    source = entry["source"]
    if fs == "btrfs" or source.startswith("/"):
        if not source.startswith("/"):
            raise OSError("Btrfs 挂载来源不是块设备路径")
        src_real = os.path.realpath(source)
        try:
            src_meta = os.stat(src_real, follow_symlinks=False)
        except OSError as exc:
            raise OSError("无法核验挂载来源设备节点") from exc
        if not stat.S_ISBLK(src_meta.st_mode) or src_meta.st_rdev != expected_rdev:
            raise OSError("挂载来源与目标块设备号不符")
    if fs == "btrfs":
        _verify_btrfs_subvol_entry(entry, subvol=subvol, subvolid=subvolid, write=write)


def _reliable_umount(mountpoint, *, run_cmd=_run, retries=3):
    """可靠卸载临时挂载点；失败时显式抛错，不删除残留挂载目录。"""
    umount = _tool("umount") or "umount"
    last_err = ""
    for attempt in range(retries):
        res = run_cmd([umount, "--", str(mountpoint)], timeout=10)
        if res.returncode == 0:
            return
        last_err = (res.stderr or res.stdout or "").strip()
        time.sleep(0.1 * (attempt + 1))
    raise OSError(f"可靠卸载失败，请人工检查残留挂载 {mountpoint}：{last_err}")


def _check_mount_parent(parent):
    """检查挂载父目录存在且不是符号链接；root 环境下要求管理员私有或不可被他人写入。"""
    path = Path(parent)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise OSError("挂载父目录无效或为符号链接")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise OSError("挂载父目录权限不可信")
    return path


@contextmanager
def safe_mount(row, *, write=False, subvol=None, subvolid=None, mount_parent=None, run_cmd=_run):
    """在隔离临时目录挂载块设备并核验设备号与属性，退出时可靠卸载。"""
    fs = (row.get("fs") or "").lower()
    if write and fs == "btrfs" and not subvol and subvolid is None:
        raise ValueError("Btrfs 写挂载必须显式指定子卷或 subvolid=5")
    opts = mount_options(fs, write=write, subvol=subvol, subvolid=subvolid)
    expected_rdev = verify_block_device(row["path"], row["device"])
    parent = _check_mount_parent(mount_parent) if mount_parent else None
    mountpoint = Path(tempfile.mkdtemp(prefix="syst-mnt-", dir=parent))
    mount_bin = _tool("mount") or "mount"
    mounted_ok = False
    try:
        res = run_cmd([mount_bin, "-t", fs, "-o", opts, "--", row["path"], str(mountpoint)], timeout=15)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()
            raise OSError(f"挂载 {fs} 失败：{detail or res.returncode}")
        mounted_ok = True
        verify_block_device(row["path"], row["device"])
        _verify_mounted(mountpoint, row, expected_rdev, write=write, subvol=subvol, subvolid=subvolid)
        yield mountpoint
    finally:
        if mounted_ok:
            _reliable_umount(mountpoint, run_cmd=run_cmd)
        mountpoint.rmdir()


def read_regular_file(root_path, rel_path, *, max_bytes=65536, log_tail=False, expected_dev=None):
    """在挂载目录内逐层 O_NOFOLLOW 读取普通文件，拒绝符号链接和跨设备访问。"""
    if not rel_path or rel_path.startswith("/") or ".." in rel_path.split("/"):
        raise OSError("非法相对路径")
    if not (hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")):
        # Windows 单元测试回退：逐层 lstat 检查符号链接、重解析点与跨设备。
        root = Path(root_path)
        base_dev = root.lstat().st_dev
        if expected_dev is not None and base_dev != expected_dev:
            raise OSError("挂载点设备已变化")
        cur = root
        for component in rel_path.split("/"):
            cur = cur / component
            try:
                meta = cur.lstat()
            except (FileNotFoundError, NotADirectoryError, PermissionError):
                return None
            if stat.S_ISLNK(meta.st_mode) or meta.st_dev != base_dev or getattr(
                    meta, "st_file_attributes", 0) & 0x400:
                return None
        if not stat.S_ISREG(meta.st_mode):
            return None
        if not log_tail and meta.st_size > max_bytes:
            return None
        with cur.open("rb") as stream:
            if log_tail and meta.st_size > max_bytes:
                stream.seek(meta.st_size - max_bytes)
            return stream.read(max_bytes).decode(errors="replace")
    base = os.open(root_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        base_dev = os.fstat(base).st_dev
        if expected_dev is not None and base_dev != expected_dev:
            raise OSError("挂载点设备已变化")
        fd = os.dup(base)
        try:
            parts = rel_path.split("/")
            for index, component in enumerate(parts):
                flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                if index < len(parts) - 1:
                    flags |= os.O_DIRECTORY
                child = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                if os.fstat(fd).st_dev != base_dev:
                    raise OSError("跨设备路径")
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode):
                return None
            if not log_tail and meta.st_size > max_bytes:
                return None
            if log_tail and meta.st_size > max_bytes:
                os.lseek(fd, meta.st_size - max_bytes, os.SEEK_SET)
            chunks = []
            remaining = max_bytes
            while remaining > 0:
                data = os.read(fd, min(4096, remaining))
                if not data:
                    break
                chunks.append(data)
                remaining -= len(data)
            return b"".join(chunks).decode(errors="replace")
        except (FileNotFoundError, NotADirectoryError):
            return None
        finally:
            os.close(fd)
    finally:
        os.close(base)


def _read_os_release(root_dir):
    for marker in MARKERS:
        try:
            text = read_regular_file(root_dir, marker)
        except OSError as exc:
            # 常见的 /etc/os-release 是链接。直接核对另一固定路径，不跟随它。
            if exc.errno == errno.ELOOP:
                continue
            raise
        if text:
            info = release(text)
            if info:
                return info
    return None


def parse_btrfs_subvol_list(text):
    """解析 `btrfs subvolume list` 输出，返回 [{"id": int, "top_level": int, "path": str}]。"""
    items = []
    pattern = re.compile(r"^ID\s+(\d+)\s+gen\s+\d+\s+top level\s+(\d+)\s+path\s+(.+)$")
    for line in (text or "").splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        sub_path = match.group(3).strip()
        if sub_path.startswith("<FS_TREE>/"):
            sub_path = sub_path[len("<FS_TREE>/"):]
        items.append({"id": int(match.group(1)), "top_level": int(match.group(2)), "path": sub_path})
    return items


def parse_btrfs_default(text):
    """解析 `btrfs subvolume get-default` 输出，返回默认子卷路径；顶层 ID 5 返回 ""，无法解析返回 None。"""
    raw = (text or "").strip()
    if re.match(r"^ID\s+5\s*\(FS_TREE\)\s*$", raw):
        return ""
    match = re.search(r"^ID\s+(\d+)\s+.*?path\s+(.+)$", raw, re.M)
    if not match:
        return None
    sub_id, path = int(match.group(1)), match.group(2).strip()
    if sub_id == 5 or path == "<FS_TREE>":
        return ""
    if path.startswith("<FS_TREE>/"):
        path = path[len("<FS_TREE>/"):]
    return path


def _is_ignored_subvol(path):
    first = path.split("/", 1)[0]
    return first in IGNORED_SUBVOLS or ".snapshots" in path.split("/")


def select_btrfs_root(mount_root, *, subvols=None, default_subvol=None):
    """在已只读挂载的 Btrfs 顶层目录中唯一识别根子卷；多根时显式拒绝。"""
    candidates = []
    seen = set()

    def add_candidate(raw):
        if raw is None:
            return
        name = "" if raw in ("", "<FS_TREE>") else validate_subvol(raw)
        if name in seen:
            return
        seen.add(name)
        candidates.append(name)

    add_candidate(default_subvol)
    for name in COMMON_SUBVOLS:
        add_candidate(name)
    add_candidate("")
    for item in subvols or ():
        path = item.get("path") if isinstance(item, dict) else item
        if path and not _is_ignored_subvol(path):
            try:
                add_candidate(path)
            except ValueError:
                continue

    found = []
    root = Path(mount_root)
    for sub in candidates:
        target = root if sub == "" else root / sub
        if not target.is_dir() or target.is_symlink():
            continue
        info = _read_os_release(target)
        if info:
            found.append((sub, info))

    if not found:
        return None, None
    if len(found) > 1:
        names = ", ".join(sub or "<顶层>" for sub, _ in found)
        raise ValueError(f"检测到多个 Btrfs 根子卷（{names}），存在歧义，已拒绝")
    return found[0]


def parse_xfs_db_sb(text):
    """解析 `xfs_db -r -c 'sb 0' -c 'p uuid'` 输出中的 UUID。"""
    match = re.search(r"^\s*uuid\s*=\s*([0-9a-fA-F-]{36})\s*$", text or "", re.M)
    return match.group(1).lower() if match else None


def parse_xfs_logprint(text):
    """解析 `xfs_logprint -t` 输出，返回 clean 状态：True（干净）/False（脏）/None（未知）。"""
    if not text:
        return None
    low = text.lower()
    if re.search(r"\bdirty\s*:\s*1\b|<dirty>|\blog\s+is\s+dirty\b|\bdirty\s+log\b|\bneeds\s+recovery\b", low):
        return False
    if re.search(r"<clean>|\blog\s+is\s+clean\b|\bclean\s+log\b", low):
        return True
    return None


def inspect_xfs(device, *, expected_uuid=None, run_cmd=_run):
    """只读检查 XFS 超级块 UUID 与日志干净状态，绝不执行修复或回放。"""
    validate_device_path(device)
    result = {"fs": "xfs", "uuid": None, "clean": None, "dirty_log": False, "summary": "状态未知"}
    xfs_db = _tool("xfs_db")
    if xfs_db:
        sb = run_cmd([xfs_db, "-r", "-c", "sb 0", "-c", "p uuid", "--", device], timeout=8)
        if sb.returncode == 0:
            result["uuid"] = parse_xfs_db_sb(sb.stdout)
    if expected_uuid:
        if not result["uuid"]:
            raise ValueError("XFS 超级块 UUID 缺失，无法复核")
        if result["uuid"].lower() != expected_uuid.lower():
            raise ValueError("XFS 超级块 UUID 与登记不符")
    logprint = _tool("xfs_logprint")
    if logprint:
        lp = run_cmd([logprint, "-t", "--", device], timeout=10)
        if lp.returncode == 0:
            clean = parse_xfs_logprint(lp.stdout + "\n" + lp.stderr)
            result["clean"] = clean
            if clean is False:
                result["dirty_log"] = True
                result["summary"] = "XFS 日志脏（待回放）"
            elif clean is True:
                result["summary"] = "XFS 日志 clean"
        else:
            result["summary"] = "XFS 日志检查失败"
    else:
        result["summary"] = "缺少 xfs_logprint，XFS 日志状态未知"
    return result


def parse_btrfs_dump_super(text):
    """解析 `btrfs inspect-internal dump-super` 输出。"""
    info = {"uuid": None, "num_devices": None, "log_root": None, "clean": None, "dirty_log": False}
    if not text:
        return info
    m_uuid = re.search(r"^fsid\s+([0-9a-fA-F-]{36})\s*$", text, re.M)
    if m_uuid:
        info["uuid"] = m_uuid.group(1).lower()
    m_num = re.search(r"^num_devices\s+(\d+)\s*$", text, re.M)
    if m_num:
        info["num_devices"] = int(m_num.group(1))
    m_log = re.search(r"^log_root\s+(\d+)\s*$", text, re.M)
    if m_log:
        log_root = int(m_log.group(1))
        info["log_root"] = log_root
        info["dirty_log"] = log_root != 0
        info["clean"] = log_root == 0
    return info


def inspect_btrfs(device, *, expected_uuid=None, run_cmd=_run):
    """只读检查 Btrfs 超级块（设备数与日志树），绝不触发修复或回放。"""
    validate_device_path(device)
    result = {
        "fs": "btrfs", "uuid": None, "num_devices": None, "multi_device": False,
        "log_root": None, "clean": None, "dirty_log": False, "summary": "状态未知",
    }
    btrfs_bin = _tool("btrfs")
    if not btrfs_bin:
        result["summary"] = "缺少 btrfs 工具，Btrfs 状态未知"
        if expected_uuid:
            raise ValueError("缺少 btrfs 工具，无法复核 Btrfs 超级块 fsid")
        return result
    ds = run_cmd([btrfs_bin, "inspect-internal", "dump-super", "--", device], timeout=8)
    if ds.returncode != 0:
        result["summary"] = "Btrfs 超级块读取失败"
        if expected_uuid:
            raise ValueError("Btrfs 超级块读取失败，无法复核 fsid")
        return result
    parsed = parse_btrfs_dump_super(ds.stdout)
    result.update(parsed)
    if expected_uuid:
        if not result["uuid"]:
            raise ValueError("Btrfs 超级块 fsid 缺失，无法复核")
        if result["uuid"].lower() != expected_uuid.lower():
            raise ValueError("Btrfs fsid 与登记不符")
    if result["num_devices"] is None:
        result["summary"] = "Btrfs 设备数未知，拒绝写入"
    elif result["num_devices"] != 1:
        result["multi_device"] = True
        result["summary"] = f"多设备 Btrfs（{result['num_devices']} 台），拒绝写入"
    elif result["dirty_log"]:
        result["summary"] = "Btrfs 日志树非零（脏卷），拒绝写入"
    elif result["clean"] is True:
        result["summary"] = "单设备 Btrfs，日志树 clean"
    return result


def parse_lvm_json(text, key):
    """解析 LVM `--reportformat json` 输出中的指定报告表。"""
    try:
        data = json.loads(text)
        reports = data.get("report", [])
        return reports[0].get(key, []) if reports else []
    except (ValueError, KeyError, IndexError, TypeError):
        return []


def _lv_kernel_dev(lv):
    major = str(lv.get("lv_kernel_major") if lv.get("lv_kernel_major") is not None else "")
    minor = str(lv.get("lv_kernel_minor") if lv.get("lv_kernel_minor") is not None else "")
    if major.isdigit() and minor.isdigit():
        return f"{int(major)}:{int(minor)}"
    return None


def _lv_aliases(lv, resolve_path=os.path.realpath):
    """汇总 LVM 逻辑卷可能的路径别名（lv_path、lv_dm_path 及其 realpath /dev/dm-X）。"""
    aliases = set()
    for field in ("lv_path", "lv_dm_path"):
        val = lv.get(field)
        if not val:
            continue
        aliases.add(val)
        try:
            real = resolve_path(val)
            if real:
                aliases.add(real)
        except OSError:
            pass
    return aliases


def read_dm_sysfs_state(dev_maj_min, *, sysfs_root="/sys"):
    """只读读取 /sys/dev/block/<maj:min>/dm 下的 uuid/name/suspended，缺失返回 None。"""
    if not dev_maj_min or not re.fullmatch(r"\d+:\d+", str(dev_maj_min)):
        return None
    dm_dir = Path(sysfs_root) / "dev" / "block" / str(dev_maj_min) / "dm"
    if not dm_dir.is_dir():
        return None
    state = {}
    for key in ("uuid", "name", "suspended"):
        try:
            state[key] = (dm_dir / key).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
    return state


def _dm_state_matches_lv(dm_state, vg_name, lv_name, vg_uuid, lv_uuid):
    """核验 sysfs DM 身份与普通已激活 LV 一致，拒绝挂起、别名不符或快照/分层 suffix。"""
    if not dm_state:
        return None, ""
    if dm_state.get("suspended") != "0":
        return False, f"DM 设备处于挂起状态（suspended={dm_state.get('suspended')}）"
    expected_name = f"{(vg_name or '').replace('-', '--')}-{(lv_name or '').replace('-', '--')}"
    actual_name = dm_state.get("name") or ""
    if not vg_name or not lv_name or actual_name != expected_name:
        return False, f"DM 名称与 LV 不符（expected={expected_name}, actual={actual_name}）"
    vg_clean = (vg_uuid or "").replace("-", "").lower()
    lv_clean = (lv_uuid or "").replace("-", "").lower()
    if not vg_clean or not lv_clean:
        return False, "缺少 VG/LV UUID，无法核验 DM 身份"
    expected_uuid = f"lvm-{vg_clean}{lv_clean}"
    actual_uuid = (dm_state.get("uuid") or "").lower()
    if actual_uuid != expected_uuid:
        return False, f"DM UUID 与普通 LV 不符（actual={actual_uuid[:24]}）"
    return True, ""


def evaluate_lvm_topology(row, *, lvs_rows=None, vgs_rows=None, dm_state=None, resolve_path=os.path.realpath):
    """判定 LVM 逻辑卷是否为可安全直接修复的单盘线性已激活 LV。"""
    parents = sorted(set(row.get("lvm_parents") or ([row["disk"]] if row.get("disk") else [])))
    result = {
        "active": row.get("type") == "lvm",
        "active_source": None,
        "single_disk": False,
        "vg_name": None,
        "lv_name": None,
        "segtype": None,
        "pv_count": None,
        "parents": parents,
        "reason": "",
    }
    if row.get("fs") == LVM_PV_FS:
        result["active"] = False
        result["reason"] = "未激活 LVM 物理卷（仅报告，不自动激活）"
        return result
    if row.get("type") != "lvm":
        result["reason"] = "非 LVM 逻辑卷"
        return result
    if len(parents) != 1:
        result["reason"] = f"跨多块物理盘（{len(parents)} 盘）"
        return result
    if not lvs_rows or not vgs_rows:
        result["reason"] = "缺少只读 LVM 拓扑证据（lvs/vgs）"
        return result
    row_path = row.get("path") or ""
    row_dev = row.get("device") or ""
    row_aliases = {row_path} if row_path else set()
    if row_path:
        try:
            row_aliases.add(resolve_path(row_path))
        except OSError:
            pass
    lv_uuid = (row.get("uuid") or "").lower()
    matched_lv = []
    for item in lvs_rows:
        kdev = _lv_kernel_dev(item)
        aliases = _lv_aliases(item, resolve_path=resolve_path)
        dev_hit = bool(row_dev and kdev and kdev == row_dev)
        alias_hit = bool(row_aliases & aliases)
        uuid_hit = bool(lv_uuid and (item.get("lv_uuid") or "").lower() == lv_uuid)
        # 若 lvs 报告了内核主次设备号但与当前目标设备号不一致，严禁通过别名/UUID 强行匹配。
        if kdev and row_dev and kdev != row_dev:
            continue
        if dev_hit or alias_hit or uuid_hit:
            matched_lv.append(item)
    if len(matched_lv) != 1:
        result["reason"] = "无法唯一匹配 LVM 逻辑卷记录"
        return result
    lv = matched_lv[0]
    result["vg_name"] = lv.get("vg_name")
    result["lv_name"] = lv.get("lv_name")
    result["segtype"] = lv.get("segtype")
    matched_vg = [item for item in vgs_rows if item.get("vg_name") == result["vg_name"]]
    if len(matched_vg) != 1:
        result["reason"] = "无法唯一匹配卷组记录"
        return result
    vg = matched_vg[0]
    vg_uuid = lv.get("vg_uuid") or vg.get("vg_uuid") or ""
    dm_match, dm_reason = _dm_state_matches_lv(
        dm_state, result["vg_name"], result["lv_name"], vg_uuid, lv.get("lv_uuid") or "",
    )
    lv_active_raw = str(lv.get("lv_active") or "")
    lvs_active = lv_active_raw.startswith("active")
    if dm_match is False:
        result["active"] = False
        result["reason"] = dm_reason
        return result
    if lvs_active:
        result["active"] = True
        result["active_source"] = "lvs"
    elif dm_match is True:
        result["active"] = True
        result["active_source"] = "sysfs-dm"
    else:
        result["active"] = False
        result["reason"] = "LVM 逻辑卷未激活"
        return result
    if result["segtype"] != "linear":
        result["reason"] = f"仅支持 linear 逻辑卷（当前 {result['segtype'] or '未知'}）"
        return result
    attr = str(lv.get("lv_attr") or "")
    # lv_attr 第 1 位表示类型，'-' 为普通卷；第 5 位为状态，'a' 为 active。
    # 若激活身份已由 sysfs DM 独立证实而 lvs 未回填状态位（'-'），仍拒绝挂起/缺失等异常位。
    allowed_state_bits = ("a", "-") if result["active_source"] == "sysfs-dm" else ("a",)
    if attr and (attr[0] != "-" or (len(attr) >= 5 and attr[4] not in allowed_state_bits)):
        result["reason"] = f"复杂或异常 LVM 卷属性（attr={attr}）"
        return result
    vg_attr = str(vg.get("vg_attr") or "")
    if "p" in vg_attr[3:4]:
        result["reason"] = f"卷组存在缺失 PV（vg_attr={vg_attr}）"
        return result
    pv_count_raw = str(vg.get("pv_count") or "")
    if not pv_count_raw.isdigit():
        result["reason"] = "卷组 PV 数量未知"
        return result
    result["pv_count"] = int(pv_count_raw)
    if result["pv_count"] != 1:
        result["reason"] = f"卷组包含多个 PV（{result['pv_count']}）"
        return result
    result["single_disk"] = True
    result["reason"] = "单盘线性已激活 LV"
    return result


def inspect_lvm(row, *, run_cmd=_run):
    """只读查询 LVM 拓扑并核验内核 DM 激活态，禁止任何激活或元数据写入副作用。"""
    lvs_bin = _tool("lvs")
    vgs_bin = _tool("vgs")
    if not lvs_bin or not vgs_bin:
        return evaluate_lvm_topology(row)
    # lvs 不使用 --readonly（部分版本 --readonly 会跳过内核激活态查询），改用 --config 禁写入/备份/归档/监控。
    lv_res = run_cmd([
        lvs_bin, "--config", LVM_RO_CONFIG, "--reportformat", "json",
        "-o", "vg_name,vg_uuid,lv_name,lv_path,lv_dm_path,lv_uuid,lv_active,lv_attr,segtype,lv_kernel_major,lv_kernel_minor",
    ], timeout=8)
    vg_res = run_cmd([
        vgs_bin, "--readonly", "--config", LVM_RO_CONFIG, "--reportformat", "json",
        "-o", "vg_name,vg_uuid,pv_count,vg_attr",
    ], timeout=8)
    if lv_res.returncode != 0 or vg_res.returncode != 0:
        return evaluate_lvm_topology(row)
    dm_state = read_dm_sysfs_state(row.get("device"))
    return evaluate_lvm_topology(
        row,
        lvs_rows=parse_lvm_json(lv_res.stdout, "lv"),
        vgs_rows=parse_lvm_json(vg_res.stdout, "vg"),
        dm_state=dm_state,
    )


def probe_unmounted(row, *, mount_parent=None, run_cmd=_run):
    """只读探测未挂载的 XFS / Btrfs 卷，返回 (os_info, subvol)。"""
    fs = (row.get("fs") or "").lower()
    if fs not in ("xfs", "btrfs"):
        raise ValueError("仅支持 XFS/Btrfs 只读探测")
    mount_kwargs = {"subvolid": 5} if fs == "btrfs" else {}
    with safe_mount(row, write=False, mount_parent=mount_parent, run_cmd=run_cmd, **mount_kwargs) as mnt:
        if fs == "xfs":
            return _read_os_release(mnt), None
        btrfs_bin = _tool("btrfs")
        subvols = None
        default_subvol = None
        if btrfs_bin:
            s_res = run_cmd([btrfs_bin, "subvolume", "list", "--", str(mnt)], timeout=8)
            if s_res.returncode == 0:
                subvols = parse_btrfs_subvol_list(s_res.stdout)
            d_res = run_cmd([btrfs_bin, "subvolume", "get-default", "--", str(mnt)], timeout=8)
            if d_res.returncode == 0:
                default_subvol = parse_btrfs_default(d_res.stdout)
        subvol, os_info = select_btrfs_root(mnt, subvols=subvols, default_subvol=default_subvol)
        return os_info, subvol


def verify_direct_target(row, group, *, run_cmd=_run, mount_parent=None):
    """受控直接单文件修复准入复核：仅放行唯一可复核的单盘 XFS/Btrfs 及单盘线性 LV。"""
    fs = (row.get("fs") or "").lower()
    if fs not in DIRECT_FS:
        raise ValueError("仅支持 ext4、XFS 或 Btrfs 根文件系统")
    expected_uuid = (row.get("uuid") or "").strip()
    if not expected_uuid or not _UUID_RE.fullmatch(expected_uuid):
        raise ValueError("目标文件系统缺少合法 UUID，拒绝写入")
    if row.get("type") == "lvm":
        lvm = inspect_lvm(row, run_cmd=run_cmd)
        if not lvm["single_disk"]:
            raise ValueError("LVM 目标不符合单盘线性已激活要求：" + lvm["reason"])
    elif row.get("type") != "part":
        raise ValueError("仅支持普通分区或单盘线性已激活 LV")
    if fs == "xfs":
        info = inspect_xfs(row["path"], expected_uuid=expected_uuid, run_cmd=run_cmd)
        if not info.get("uuid") or info["uuid"].lower() != expected_uuid.lower():
            raise ValueError("拒绝写入 XFS：超级块 UUID 缺失或不符")
        if info["clean"] is not True:
            raise ValueError("拒绝写入 XFS：" + info["summary"])
        return {"fs_info": info, "subvol": None}
    if fs == "btrfs":
        info = inspect_btrfs(row["path"], expected_uuid=expected_uuid, run_cmd=run_cmd)
        if not info.get("uuid") or info["uuid"].lower() != expected_uuid.lower():
            raise ValueError("拒绝写入 Btrfs：超级块 fsid 缺失或不符")
        if info["multi_device"] or info["num_devices"] != 1:
            raise ValueError("拒绝写入多设备或设备数未知的 Btrfs：" + info["summary"])
        if info["clean"] is not True:
            raise ValueError("拒绝写入 Btrfs：" + info["summary"])
        os_info, subvol = probe_unmounted(row, mount_parent=mount_parent, run_cmd=run_cmd)
        if not os_info or subvol is None:
            raise ValueError("拒绝写入 Btrfs：无法唯一复核根子卷")
        return {"fs_info": info, "subvol": subvol}
    return {"fs_info": None, "subvol": None}
