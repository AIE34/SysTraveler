#!/usr/bin/env python3
"""离线真实 Linux 虚拟机冒烟测试准备工具（纯标准库，仅生成隔离材料，不启动 VM）。

安全边界：
- 仅在传入 --prepare 时于工作区父目录下的固定 `.vm-smoke/<唯一目录>` 生成文件。
- 绝不调用 vmrun，绝不访问/校验/读取真实块设备、宿主机个人文件或真实 Ubuntu ISO。
- 生成的 VMX 不包含任何硬盘、USB、共享文件夹、声卡与网卡，仅挂载两块只读 ISO。
- guest 端 autoinstall early-commands 执行完冒烟测试后立即关机，严禁执行系统安装。
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
import stat
import struct
import sys
import zipfile

# 默认宿主机参考路径（仅写入 VMX 与操作指引，脚本本身绝不打开、探测或执行）
DEFAULT_VMRUN = r"D:\VMware\vmrun.exe"
DEFAULT_UBUNTU_ISO = r"G:\ISO\03-Linux\ubuntu_24.04.5_live_server_amd64.iso"

# 固定工作区与输出根目录
REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
SMOKE_ROOT = REPO_ROOT.parent / ".vm-smoke"

# 仅允许额外打包并在 Linux Live VM 中执行的真实符号链接测试及依赖脚本（白名单）
SYMLINK_TEST_ZIP_NAME = "symlink-tests.zip"
SYMLINK_TEST_WHITELIST: tuple[str, ...] = (
    "tests/test_package_local.py",
    "scripts/package_local.py",
)
SYMLINK_TEST_TARGETS: tuple[tuple[str, str, str], ...] = (
    (
        "symlink_package_local",
        "test_package_local.PackageLocalTest.test_rejects_symlink_in_source_tree",
        "test_rejects_symlink_in_source_tree",
    ),
)

# ISO9660 常量
SECTOR_SIZE = 2048
SYSTEM_AREA_SECTORS = 16
VOLUME_LABEL = "CIDATA"
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{3,63}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _both_endian_u16(value: int) -> bytes:
    """ISO9660 双字节无符号整数（小端 + 大端）。"""
    return struct.pack("<H", value) + struct.pack(">H", value)


def _both_endian_u32(value: int) -> bytes:
    """ISO9660 四字节无符号整数（小端 + 大端）。"""
    return struct.pack("<I", value) + struct.pack(">I", value)


def _iso_date7(now: datetime | None = None) -> bytes:
    """ISO9660 目录项 7 字节时间戳。"""
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return struct.pack(
        "BBBBBBb",
        max(0, dt.year - 1900),
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        0,
    )


def _iso_date17(now: datetime | None = None) -> bytes:
    """ISO9660 卷描述符 17 字节时间戳。"""
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    text = dt.strftime("%Y%m%d%H%M%S00")
    return text.encode("ascii") + b"\x00"


def _pad_ascii(text: str, length: int) -> bytes:
    raw = text.encode("ascii", errors="replace")[:length]
    return raw.ljust(length, b" ")


def _pad_ucs2(text: str, length: int) -> bytes:
    """将文本编码为大端 UCS-2 并严格填充至指定字节长度（奇数字节末尾补 0x00）。"""
    raw = text.encode("utf-16-be")
    if len(raw) > length:
        raw = raw[: length - (length % 2)]
    pad_bytes = length - len(raw)
    pad_pairs = pad_bytes // 2
    out = raw + (b"\x00\x20" * pad_pairs)
    if len(out) < length:
        out += b"\x00"
    return out


def _make_dir_record(
    extent_lba: int,
    data_len: int,
    file_id: bytes,
    *,
    is_dir: bool,
    stamp: bytes,
) -> bytes:
    """构造单条 ISO9660/Joliet 目录记录（偶数字节对齐）。"""
    flags = 0x02 if is_dir else 0x00
    name_len = len(file_id)
    rec_len = 33 + name_len
    if rec_len % 2:
        rec_len += 1
    body = bytearray()
    body.append(rec_len)
    body.append(0)  # 扩展属性长度
    body.extend(_both_endian_u32(extent_lba))
    body.extend(_both_endian_u32(data_len))
    body.extend(stamp)
    body.append(flags)
    body.append(0)  # 文件单元大小
    body.append(0)  # 交错间隙大小
    body.extend(_both_endian_u16(1))  # 卷序号
    body.append(name_len)
    body.extend(file_id)
    if len(body) < rec_len:
        body.append(0)
    return bytes(body)


def _pvd_fallback_name(name: str) -> str:
    """生成 ISO9660 Level 1/2 兼容的大写 8.3 文件名（含 `;1` 版本号）。"""
    if "." in name:
        stem, ext = name.rsplit(".", 1)
    else:
        stem, ext = name, ""
    clean_stem = re.sub(r"[^A-Z0-9_]", "_", stem.upper())[:8] or "FILE"
    clean_ext = re.sub(r"[^A-Z0-9_]", "_", ext.upper())[:3]
    if clean_ext:
        return f"{clean_stem}.{clean_ext};1"
    return f"{clean_stem};1"


def _build_dir_sector(entries: list[tuple[int, int, bytes, bool]], root_lba: int, stamp: bytes) -> bytes:
    """构造单扇区根目录（要求所有条目不超过 2048 字节）。"""
    buf = bytearray()
    buf.extend(_make_dir_record(root_lba, SECTOR_SIZE, b"\x00", is_dir=True, stamp=stamp))
    buf.extend(_make_dir_record(root_lba, SECTOR_SIZE, b"\x01", is_dir=True, stamp=stamp))
    for extent_lba, data_len, file_id, is_dir in sorted(entries, key=lambda item: item[2]):
        rec = _make_dir_record(extent_lba, data_len, file_id, is_dir=is_dir, stamp=stamp)
        if len(buf) + len(rec) > SECTOR_SIZE:
            raise ValueError("根目录条目过多，超出单扇区最小 ISO9660 容量")
        buf.extend(rec)
    return bytes(buf).ljust(SECTOR_SIZE, b"\x00")


def _build_path_table(root_lba: int, big_endian: bool) -> bytes:
    """构造仅包含根目录的最小 ISO9660 路径表。"""
    fmt_u32 = ">I" if big_endian else "<I"
    fmt_u16 = ">H" if big_endian else "<H"
    entry = struct.pack("BB", 1, 0) + struct.pack(fmt_u32, root_lba) + struct.pack(fmt_u16, 1) + b"\x00\x00"
    return entry.ljust(SECTOR_SIZE, b"\x00")


def _build_volume_descriptor(
    *,
    vd_type: int,
    volume_id: str,
    total_sectors: int,
    path_table_l: int,
    path_table_m: int,
    root_record: bytes,
    stamp17: bytes,
    joliet: bool,
) -> bytes:
    """构造 Primary（type=1）或 Joliet Supplementary（type=2）卷描述符。"""
    vd = bytearray(SECTOR_SIZE)
    vd[0] = vd_type
    vd[1:6] = b"CD001"
    vd[6] = 1
    if joliet:
        vd[8:40] = _pad_ucs2("", 32)
        vd[40:72] = _pad_ucs2(volume_id, 32)
        # Joliet UCS-2 Level 3 转义序列，Linux isofs 据此识别小写与连字符文件名
        vd[88:91] = b"%/E"
    else:
        vd[8:40] = _pad_ascii("", 32)
        vd[40:72] = _pad_ascii(volume_id, 32)
    vd[80:88] = _both_endian_u32(total_sectors)
    vd[120:124] = _both_endian_u16(1)  # 卷集大小
    vd[124:128] = _both_endian_u16(1)  # 卷序号
    vd[128:132] = _both_endian_u16(SECTOR_SIZE)
    vd[132:140] = _both_endian_u32(10)  # 路径表字节数
    vd[140:144] = struct.pack("<I", path_table_l)
    vd[148:152] = struct.pack(">I", path_table_m)
    vd[156:190] = root_record
    if joliet:
        vd[190:318] = _pad_ucs2("", 128)
        vd[318:446] = _pad_ucs2("SYSTRAVELER", 128)
        vd[446:574] = _pad_ucs2("SYST-VM-SMOKE", 128)
        vd[574:702] = _pad_ucs2("SYST-VM-SMOKE", 128)
        vd[702:739] = _pad_ucs2("", 37)
        vd[739:776] = _pad_ucs2("", 37)
        vd[776:813] = _pad_ucs2("", 37)
    else:
        vd[190:318] = _pad_ascii("", 128)
        vd[318:446] = _pad_ascii("SYSTRAVELER", 128)
        vd[446:574] = _pad_ascii("SYST-VM-SMOKE", 128)
        vd[574:702] = _pad_ascii("SYST-VM-SMOKE", 128)
        vd[702:739] = _pad_ascii("", 37)
        vd[739:776] = _pad_ascii("", 37)
        vd[776:813] = _pad_ascii("", 37)
    vd[813:830] = stamp17
    vd[830:847] = stamp17
    vd[847:864] = b"0000000000000000\x00"
    vd[864:881] = b"0000000000000000\x00"
    vd[881] = 1  # 文件结构版本
    if len(vd) != SECTOR_SIZE:
        raise RuntimeError(f"卷描述符长度异常：{len(vd)} != {SECTOR_SIZE}")
    return bytes(vd)


def build_iso9660_cidata(files: dict[str, bytes], volume_id: str = VOLUME_LABEL) -> bytes:
    """用纯标准库生成带 PVD + Joliet SVD 的最小 ISO9660 NoCloud seed 镜像。

    使用 Joliet UCS-2 Level 3 以确保 Linux 内核挂载后保留 `user-data`、`meta-data`、
    `syst.pyz` 等精确小写和含连字符的文件名。
    """
    if not files:
        raise ValueError("CIDATA 文件清单不能为空")
    for name, payload in files.items():
        if not _SAFE_NAME_RE.fullmatch(name):
            raise ValueError(f"CIDATA 文件名不安全：{name}")
        if not isinstance(payload, (bytes, bytearray)):
            raise ValueError(f"CIDATA 文件内容必须是 bytes：{name}")

    now = datetime.now(timezone.utc)
    stamp7 = _iso_date7(now)
    stamp17 = _iso_date17(now)

    pvd_lba = SYSTEM_AREA_SECTORS  # 16
    svd_lba = pvd_lba + 1  # 17
    term_lba = svd_lba + 1  # 18
    pvd_pt_l_lba = term_lba + 1  # 19
    pvd_pt_m_lba = pvd_pt_l_lba + 1  # 20
    jol_pt_l_lba = pvd_pt_m_lba + 1  # 21
    jol_pt_m_lba = jol_pt_l_lba + 1  # 22
    pvd_root_lba = jol_pt_m_lba + 1  # 23
    jol_root_lba = pvd_root_lba + 1  # 24
    next_lba = jol_root_lba + 1  # 25

    pvd_entries: list[tuple[int, int, bytes, bool]] = []
    jol_entries: list[tuple[int, int, bytes, bool]] = []
    seen_pvd: set[str] = set()
    extents: list[bytes] = []

    for name in sorted(files):
        data = bytes(files[name])
        fallback = _pvd_fallback_name(name)
        if fallback in seen_pvd:
            raise ValueError(f"PVD 8.3 短文件名冲突：{fallback}")
        seen_pvd.add(fallback)

        extent_lba = next_lba
        padded_len = max(SECTOR_SIZE, ((len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE) if data else 0
        if padded_len:
            extents.append(data.ljust(padded_len, b"\x00"))
            next_lba += padded_len // SECTOR_SIZE
        else:
            # 空文件仍分配 0 字节记录，指向根目录扇区占位
            extent_lba = pvd_root_lba

        pvd_entries.append((extent_lba, len(data), fallback.encode("ascii"), False))
        jol_entries.append((extent_lba, len(data), name.encode("utf-16-be"), False))

    total_sectors = next_lba
    pvd_root_record = _make_dir_record(pvd_root_lba, SECTOR_SIZE, b"\x00", is_dir=True, stamp=stamp7)
    jol_root_record = _make_dir_record(jol_root_lba, SECTOR_SIZE, b"\x00", is_dir=True, stamp=stamp7)

    pvd = _build_volume_descriptor(
        vd_type=1,
        volume_id=volume_id,
        total_sectors=total_sectors,
        path_table_l=pvd_pt_l_lba,
        path_table_m=pvd_pt_m_lba,
        root_record=pvd_root_record,
        stamp17=stamp17,
        joliet=False,
    )
    svd = _build_volume_descriptor(
        vd_type=2,
        volume_id=volume_id,
        total_sectors=total_sectors,
        path_table_l=jol_pt_l_lba,
        path_table_m=jol_pt_m_lba,
        root_record=jol_root_record,
        stamp17=stamp17,
        joliet=True,
    )
    terminator = bytearray(SECTOR_SIZE)
    terminator[0] = 255
    terminator[1:6] = b"CD001"
    terminator[6] = 1

    parts = [
        b"\x00" * (SYSTEM_AREA_SECTORS * SECTOR_SIZE),
        pvd,
        svd,
        bytes(terminator),
        _build_path_table(pvd_root_lba, big_endian=False),
        _build_path_table(pvd_root_lba, big_endian=True),
        _build_path_table(jol_root_lba, big_endian=False),
        _build_path_table(jol_root_lba, big_endian=True),
        _build_dir_sector(pvd_entries, pvd_root_lba, stamp7),
        _build_dir_sector(jol_entries, jol_root_lba, stamp7),
        *extents,
    ]
    image = b"".join(parts)
    if len(image) != total_sectors * SECTOR_SIZE:
        raise RuntimeError("生成的 ISO9660 大小与扇区计数不一致")
    return image


def build_syst_zipapp_bytes(src_dir: Path = SRC_DIR) -> bytes:
    """将仓库 `src/` 打包为内存中的可执行 zipapp 字节流（排除缓存与字节码）。"""
    if not src_dir.is_dir():
        raise FileNotFoundError(f"未找到源码目录：{src_dir}")
    buf = io.BytesIO()
    buf.write(b"#!/usr/bin/python3 -I\n")
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(src_dir.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(src_dir)
            if "__pycache__" in rel.parts or file_path.suffix in (".pyc", ".pyo"):
                continue
            if file_path.is_symlink():
                raise ValueError(f"拒绝打包符号链接：{rel}")
            arcname = rel.as_posix()
            info = zipfile.ZipInfo(arcname)
            info.date_time = (2026, 1, 1, 0, 0, 0)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, file_path.read_bytes())
    return buf.getvalue()


def build_symlink_tests_zip_bytes(repo_root: Path = REPO_ROOT) -> bytes:
    """仅将白名单中的 3 个测试文件与 scripts/package_local.py 打包为固定时间戳 zip。"""
    base = repo_root.resolve()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_posix in SYMLINK_TEST_WHITELIST:
            file_path = base / rel_posix
            st = os.lstat(file_path)
            if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400):
                raise ValueError(f"拒绝打包符号链接或重解析点：{rel_posix}")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"拒绝打包非普通文件：{rel_posix}")
            info = zipfile.ZipInfo(rel_posix)
            info.date_time = (2026, 1, 1, 0, 0, 0)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            zf.writestr(info, file_path.read_bytes())
    return buf.getvalue()


def build_guest_smoke_script(run_id: str) -> str:
    """生成在 Ubuntu Live Server 安装器 early-commands 内运行的纯隔离冒烟脚本。"""
    whitelist_repr = repr(SYMLINK_TEST_WHITELIST)
    targets_repr = repr(SYMLINK_TEST_TARGETS)
    return f'''#!/usr/bin/env python3
"""SysTraveler 离线真实 Linux 虚拟机冒烟脚本（仅操作 /tmp 独立临时 raw 与自身 loop）。"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import traceback
from unittest.mock import patch
import zipfile

RUN_ID = {run_id!r}
SYMLINK_TEST_WHITELIST = {whitelist_repr}
SYMLINK_TEST_TARGETS = {targets_repr}
SERIAL_CANDIDATES = ("/dev/ttyS0", "/dev/console")
LOG_PATH = Path("/tmp/syst-vm-smoke.log")
PASS_COUNT = 0
FAIL_COUNT = 0
SKIP_COUNT = 0


def emit(line):
    text = line.rstrip("\\n") + "\\n"
    raw = text.encode("ascii", errors="backslashreplace")
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError:
        pass
    try:
        with LOG_PATH.open("a", encoding="utf-8", errors="backslashreplace") as lf:
            lf.write(text)
            lf.flush()
    except OSError:
        pass
    for dev in SERIAL_CANDIDATES:
        try:
            st = os.lstat(dev)
            if not stat.S_ISCHR(st.st_mode):
                continue
        except OSError:
            continue
        fd = None
        try:
            flags = os.O_WRONLY | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(dev, flags)
            os.write(fd, raw)
            break
        except OSError:
            continue
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def record(step, status, rc=0, detail=""):
    global PASS_COUNT, FAIL_COUNT, SKIP_COUNT
    if status == "PASS":
        PASS_COUNT += 1
    elif status == "FAIL":
        FAIL_COUNT += 1
    else:
        SKIP_COUNT += 1
    safe_detail = str(detail).replace("\\n", " ").replace("\\r", " ")[:280]
    emit(f"SYST_STEP {{step}} status={{status}} rc={{rc}} detail={{safe_detail}}")


def find_tool(name):
    for base in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        candidate = Path(base) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def run_cmd(cmd, *, timeout=60):
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        errors="replace",
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        env={{"LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"}},
    )


def create_sparse_raw(path, size_mib):
    with open(path, "wb") as fp:
        fp.truncate(size_mib * 1024 * 1024)


def read_blkid_uuid(dev):
    blkid = find_tool("blkid")
    if not blkid:
        raise RuntimeError("blkid_not_found")
    res = run_cmd([blkid, "-s", "UUID", "-o", "value", dev])
    uid = res.stdout.strip()
    if res.returncode != 0 or not uid:
        raise RuntimeError(f"blkid_uuid_failed:{{res.stderr.strip() or res.returncode}}")
    return uid


def dev_id(path):
    meta = os.stat(path, follow_symlinks=False)
    if not stat.S_ISBLK(meta.st_mode):
        raise RuntimeError(f"非块设备: {{path}}")
    return f"{{os.major(meta.st_rdev)}}:{{os.minor(meta.st_rdev)}}"


class OwnedLoop:
    """仅绑定 /tmp 临时 raw 文件，并在挂载或格式化前核验 backing_file 归属。"""

    def __init__(self, image_path):
        self.image_path = Path(image_path).resolve(strict=True)
        self.dev = None

    def __enter__(self):
        losetup = find_tool("losetup")
        if not losetup:
            raise FileNotFoundError("losetup_not_found")
        if not str(self.image_path).startswith("/tmp/"):
            raise RuntimeError("refuse_non_tmp_image")
        res = run_cmd([losetup, "--find", "--show", "--", str(self.image_path)])
        if res.returncode != 0:
            raise RuntimeError(f"losetup_failed:{{res.stderr.strip()}}")
        candidate = res.stdout.strip()
        if not candidate.startswith("/dev/loop"):
            raise RuntimeError(f"unexpected_loop_dev:{{candidate}}")
        self.dev = candidate
        self.verify_owner()
        return self.dev

    def verify_owner(self):
        name = Path(self.dev).name
        backing_file = Path("/sys/block") / name / "loop" / "backing_file"
        if not backing_file.is_file():
            raise RuntimeError(f"missing_backing_file:{{backing_file}}")
        actual = backing_file.read_text(encoding="utf-8", errors="replace").strip()
        if actual.endswith(" (deleted)"):
            raise RuntimeError(f"loop_backing_deleted:{{actual}}")
        if Path(actual).resolve(strict=False) != self.image_path:
            raise RuntimeError(f"loop_owner_mismatch:{{actual}}!={{self.image_path}}")

    def __exit__(self, exc_type, exc, tb):
        if self.dev:
            losetup = find_tool("losetup")
            if losetup:
                run_cmd([losetup, "-d", self.dev])


def temp_mount(dev, fs_type, mount_parent, opts="nodev,nosuid,noexec,rw"):
    mnt = Path(tempfile.mkdtemp(prefix="syst-init-", dir=mount_parent))
    res = run_cmd(["mount", "-t", fs_type, "-o", opts, "--", dev, str(mnt)])
    if res.returncode != 0:
        mnt.rmdir()
        raise RuntimeError(f"mount_failed:{{res.stderr.strip()}}")
    return mnt


def safe_umount(mnt):
    try:
        run_cmd(["umount", "--", str(mnt)])
    finally:
        try:
            mnt.rmdir()
        except OSError:
            pass


DISALLOWED_DISK_PREFIXES = ("sd", "nvme", "vd", "hd", "mmcblk", "xvd", "dasd")


def check_diskless_vm(meta_path=None):
    \"\"\"确保仅在本工具匹配的 run-id 且无任何硬盘/物理磁盘设备的虚拟机内执行。\"\"\"
    sys_block = Path("/sys/block")
    if sys_block.is_dir():
        for entry in sorted(sys_block.iterdir()):
            if any(entry.name.startswith(prefix) for prefix in DISALLOWED_DISK_PREFIXES):
                raise RuntimeError(f"refuse_disk_present:{{entry.name}}")
    if meta_path is not None:
        meta = Path(meta_path)
        if not meta.is_file():
            raise RuntimeError(f"missing_meta_data:{{meta}}")
        content = meta.read_text(encoding="utf-8", errors="replace")
        expected = f"instance-id: systraveler-vm-smoke-{{RUN_ID}}"
        if expected not in content.splitlines():
            raise RuntimeError(f"run_id_mismatch:{{expected}}")


def main():
    if hasattr(os, "umask"):
        os.umask(0o077)
    emit(f"SYST_VM_SMOKE_BEGIN run={{RUN_ID}}")
    zipapp = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/syst.pyz")
    meta_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    symlink_zip = Path(sys.argv[3]) if len(sys.argv) > 3 else Path("/tmp/{SYMLINK_TEST_ZIP_NAME}")
    try:
        check_diskless_vm(meta_path)
    except Exception as exc:
        record("vm_isolation_guard", "FAIL", 3, repr(exc))
        emit(f"SYST_VM_SMOKE_SUMMARY pass={{PASS_COUNT}} fail={{FAIL_COUNT}} skip={{SKIP_COUNT}}")
        emit(f"SYST_VM_SMOKE_END run={{RUN_ID}} exit=1")
        return 1
    if not zipapp.is_file():
        record("locate_zipapp", "FAIL", 2, f"missing:{{zipapp}}")
        emit(f"SYST_VM_SMOKE_SUMMARY pass={{PASS_COUNT}} fail={{FAIL_COUNT}} skip={{SKIP_COUNT}}")
        emit(f"SYST_VM_SMOKE_END run={{RUN_ID}} exit=1")
        return 1

    # 1. 验证 CLI 版本与纯 ASCII 帮助
    try:
        ver = run_cmd([sys.executable, "-I", str(zipapp), "--version"])
        ok_ver = ver.returncode == 0 and "SysTraveler" in (ver.stdout + ver.stderr)
        record("cli_version", "PASS" if ok_ver else "FAIL", ver.returncode, (ver.stdout + ver.stderr).strip())
    except Exception as exc:
        record("cli_version", "FAIL", 1, repr(exc))

    try:
        hlp = run_cmd([sys.executable, "-I", str(zipapp), "--lang", "ascii", "--help"])
        text = hlp.stdout + hlp.stderr
        is_ascii = all(ord(ch) < 128 for ch in text)
        record("cli_ascii_help", "PASS" if (hlp.returncode == 0 and is_ascii) else "FAIL",
               hlp.returncode, f"ascii={{is_ascii}} bytes={{len(text)}}")
    except Exception as exc:
        record("cli_ascii_help", "FAIL", 1, repr(exc))

    # 载入 zipapp 中的 SysTraveler 模块
    sys.path.insert(0, str(zipapp))
    import labdisk
    import linuxfs
    import faults
    import repair
    import treatment

    def _sha256_tree(root_dir):
        items = []
        for fpath in sorted(p for p in root_dir.rglob("*") if p.is_file()):
            rel = fpath.relative_to(root_dir).as_posix()
            items.append(f"{{rel}}:{{fpath.stat().st_size}}:{{hashlib.sha256(fpath.read_bytes()).hexdigest()}}")
        return hashlib.sha256("\\n".join(items).encode("utf-8")).hexdigest()

    work = Path(tempfile.mkdtemp(prefix=f"syst-smoke-{{RUN_ID}}-", dir="/tmp"))
    try:
        # 2. 临时 vfat EFI (C707-7420) + 独立 ext4 根目录 (fstab 错写 C707-7421) + 真实审批闭环
        mkfs_vfat = find_tool("mkfs.vfat") or find_tool("mkfs.fat")
        mkfs_ext4 = find_tool("mkfs.ext4")
        blkid_bin = find_tool("blkid")
        if not mkfs_vfat:
            record("efi_c707_treatment", "SKIP", 0, "mkfs.vfat_not_found")
        elif not mkfs_ext4:
            record("efi_c707_treatment", "SKIP", 0, "mkfs.ext4_not_found")
        elif not blkid_bin:
            record("efi_c707_treatment", "SKIP", 0, "blkid_not_found")
        else:
            efi_raw = work / "efi.raw"
            c707_root_raw = work / "c707-root.ext4.raw"
            create_sparse_raw(efi_raw, 64)
            create_sparse_raw(c707_root_raw, 128)
            efi_loop = OwnedLoop(efi_raw)
            c707_root_loop = OwnedLoop(c707_root_raw)
            with efi_loop as efi_dev, c707_root_loop as c707_root_dev:
                vol_id = "C7077420"
                expected_efi_uuid = "C707-7420"
                fault_efi_uuid = "C707-7421"
                mk = run_cmd([mkfs_vfat, "-F", "32", "-n", "EFI", "-i", vol_id, efi_dev])
                if mk.returncode != 0:
                    raise RuntimeError(f"mkfs_vfat_failed:{{mk.stderr.strip()}}")
                efi_uuid = read_blkid_uuid(efi_dev).upper()
                if efi_uuid != expected_efi_uuid:
                    raise RuntimeError(f"efi_blkid_uuid_mismatch:actual={{efi_uuid}} expected={{expected_efi_uuid}}")
                efi_loop.verify_owner()
                efi_row = {{
                    "path": efi_dev,
                    "device": dev_id(efi_dev),
                    "type": "part",
                    "fs": "vfat",
                    "uuid": efi_uuid,
                    "partuuid": "00000000-0000-4000-8000-0000000000e1",
                    "label": "EFI",
                    "protected": False,
                    "ro": False,
                    "mounts": [],
                }}
                # 仅在已确认归属的新建 loop 内写入非空合成引导测试文件（不可启动，不改 labdisk vfat 只读策略）
                mnt = temp_mount(efi_dev, "vfat", work)
                try:
                    efi_boot = mnt / "EFI" / "BOOT"
                    efi_boot.mkdir(parents=True, exist_ok=True)
                    (efi_boot / "BOOTX64.EFI").write_bytes(b"SYST-SYNTHETIC-EFI-TEST-FILE-NOT-BOOTABLE\\n")
                finally:
                    safe_umount(mnt)

                # 使用真实 labdisk.partition 只读挂载与 treatment.check_boot_media 核验 EFI 文件
                with labdisk.partition(efi_row, write=False, mount_parent=work) as ro_efi:
                    has_efi = treatment.check_boot_media(efi_row, ro_efi)
                if not has_efi:
                    raise RuntimeError("labdisk_partition_efi_check_failed")
                record("efi_partition_readonly", "PASS", 0,
                       f"blkid_uuid={{efi_uuid}} file=EFI/BOOT/BOOTX64.EFI synthetic=not_bootable")

                # 建立真实独立 ext4 loop 根目录，写入真实根 UUID 与错误 EFI UUID C707-7421
                mk_root = run_cmd([mkfs_ext4, "-q", "-F", "-L", "SYST_C707_ROOT", c707_root_dev])
                if mk_root.returncode != 0:
                    raise RuntimeError(f"mkfs_c707_root_failed:{{mk_root.stderr.strip()}}")
                c707_root_uuid = read_blkid_uuid(c707_root_dev)
                c707_root_loop.verify_owner()
                c707_root_row = {{
                    "path": c707_root_dev,
                    "device": dev_id(c707_root_dev),
                    "type": "part",
                    "fs": "ext4",
                    "uuid": c707_root_uuid,
                    "partuuid": "22222222-3333-4444-5555-666666666666",
                    "label": "SYST_C707_ROOT",
                    "protected": False,
                    "ro": False,
                    "mounts": [],
                }}
                bad_fstab = (
                    f"UUID={{c707_root_uuid}} / ext4 defaults 0 1\\n"
                    f"UUID={{fault_efi_uuid}} /boot/efi vfat umask=0077 0 1\\n"
                ).encode("utf-8")
                mnt_root = temp_mount(c707_root_dev, "ext4", work)
                try:
                    (mnt_root / "etc").mkdir(parents=True, exist_ok=True)
                    (mnt_root / "etc" / "os-release").write_text(
                        'NAME="Ubuntu"\\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\\nID=ubuntu\\nVERSION_ID="24.04"\\nVERSION_CODENAME=noble\\n',
                        encoding="utf-8",
                    )
                    (mnt_root / "etc" / "fstab").write_bytes(bad_fstab)
                finally:
                    safe_umount(mnt_root)

                audit_dir = work / "c707-audit"
                audit_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

                def root_access(write=False):
                    c707_root_loop.verify_owner()
                    return labdisk.partition(c707_root_row, write=write, mount_parent=work)

                def kernel_cb(row):
                    efi_loop.verify_owner()
                    with labdisk.partition(row, write=False, mount_parent=work) as p:
                        return treatment.check_boot_media(row, p)

                rows = [c707_root_row, efi_row]
                # 1) 真实用户审批接口可控输入：先输入 0 取消，验证 ext4 loop 内 fstab 未变化
                with patch("builtins.input", return_value="0"):
                    r_cancel = treatment.run(
                        audit_dir, rows, c707_root_row, root_access, kernel_cb, lambda: None, mode="registered"
                    )
                with labdisk.partition(c707_root_row, write=False, mount_parent=work) as ro_root:
                    after_cancel_bytes = (ro_root / "etc" / "fstab").read_bytes()
                unchanged = after_cancel_bytes == bad_fstab

                # 2) 再输入 1 批准，重新只读挂载确认 C707-7420 写入且 C707-7421 消失
                with patch("builtins.input", return_value="1"):
                    r_apply = treatment.run(
                        audit_dir, rows, c707_root_row, root_access, kernel_cb, lambda: None, mode="registered"
                    )
                with labdisk.partition(c707_root_row, write=False, mount_parent=work) as ro_root:
                    after_fstab = (ro_root / "etc" / "fstab").read_text(encoding="utf-8")

                # 3) 校验原始 fstab 备份文件与审计记录
                backup_file = audit_dir / (hashlib.sha256(bad_fstab).hexdigest() + ".before")
                backup_ok = backup_file.is_file() and backup_file.read_bytes() == bad_fstab
                audit_log = audit_dir / "audit.jsonl"
                audit_actions = []
                if audit_log.is_file():
                    for line in audit_log.read_text(encoding="utf-8", errors="replace").splitlines():
                        try:
                            audit_actions.append(json.loads(line).get("action"))
                        except Exception:
                            pass
                audit_ok = ("repair-cancelled" in audit_actions) and ("repair-verified" in audit_actions)
                ok_c707 = (
                    r_cancel == "cancelled"
                    and unchanged
                    and r_apply == "boot"
                    and f"UUID={{efi_uuid}}" in after_fstab
                    and fault_efi_uuid not in after_fstab
                    and backup_ok
                    and audit_ok
                )
                record(
                    "efi_c707_treatment",
                    "PASS" if ok_c707 else "FAIL",
                    0 if ok_c707 else 1,
                    f"root_uuid={{c707_root_uuid}} before_efi={{fault_efi_uuid}} after_efi={{efi_uuid}} "
                    f"cancel={{r_cancel}} unchanged={{unchanged}} apply={{r_apply}} "
                    f"backup_ok={{backup_ok}} audit_ok={{audit_ok}}",
                )

        # 3. 临时 ext4 镜像 + labdisk.partition + linuxfs.safe_mount + 故障注入/修复/撤销
        mkfs_ext4 = find_tool("mkfs.ext4")
        if not mkfs_ext4:
            record("ext4_safe_mount_and_restore", "SKIP", 0, "mkfs.ext4_not_found")
        else:
            ext4_raw = work / "root.ext4.raw"
            create_sparse_raw(ext4_raw, 128)
            with OwnedLoop(ext4_raw) as ext4_dev:
                mk = run_cmd([mkfs_ext4, "-q", "-F", "-L", "SYST_SMOKE", ext4_dev])
                if mk.returncode != 0:
                    raise RuntimeError(f"mkfs_ext4_failed:{{mk.stderr.strip()}}")
                blkid = find_tool("blkid")
                ext4_uuid = "33333333-4444-4555-8666-777777777777"
                if blkid:
                    b_res = run_cmd([blkid, "-s", "UUID", "-o", "value", ext4_dev])
                    if b_res.returncode == 0 and b_res.stdout.strip():
                        ext4_uuid = b_res.stdout.strip()
                ext4_row = {{
                    "path": ext4_dev,
                    "device": dev_id(ext4_dev),
                    "type": "part",
                    "fs": "ext4",
                    "uuid": ext4_uuid,
                    "partuuid": "44444444-5555-4666-8777-888888888888",
                    "label": "SYST_SMOKE",
                    "protected": False,
                    "ro": False,
                    "mounts": [],
                }}
                host_case = faults.BY_KEY["hostname"]
                healthy_hostname = b"syst-smoke\\n"
                mnt = temp_mount(ext4_dev, "ext4", work)
                try:
                    (mnt / "etc").mkdir(parents=True, exist_ok=True)
                    (mnt / "etc" / "os-release").write_text(
                        'NAME="Ubuntu"\\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\\nID=ubuntu\\nVERSION_ID="24.04"\\nVERSION_CODENAME=noble\\n',
                        encoding="utf-8",
                    )
                    (mnt / "etc" / "hostname").write_bytes(healthy_hostname)
                    (mnt / "etc" / "hosts").write_text("127.0.1.1 syst-smoke\\n", encoding="utf-8")
                    (mnt / "etc" / "fstab").write_text(f"UUID={{ext4_uuid}} / ext4 defaults 0 1\\n", encoding="utf-8")
                finally:
                    safe_umount(mnt)

                with linuxfs.safe_mount(ext4_row, write=False, mount_parent=work) as ro_mnt:
                    read_os = (ro_mnt / "etc" / "os-release").read_text(encoding="utf-8")
                if "ubuntu" not in read_os:
                    raise RuntimeError("ext4_safe_mount_read_failed")
                record("ext4_safe_mount_ro", "PASS", 0, f"uuid={{ext4_uuid}}")

                # 注入 hostname 故障 -> treatment.run 审批修复 -> 撤销回到原始字节
                broken_hostname = host_case.inject(healthy_hostname)
                with labdisk.partition(ext4_row, write=True, mount_parent=work) as rw_mnt:
                    repair.atomic(rw_mnt / "etc" / "hostname", healthy_hostname, broken_hostname)
                with labdisk.partition(ext4_row, write=False, mount_parent=work) as ro_mnt:
                    injected_ok = (ro_mnt / "etc" / "hostname").read_bytes() == broken_hostname

                ext4_audit = work / "ext4-audit"
                ext4_audit.mkdir(mode=0o700, parents=True, exist_ok=True)
                with patch("builtins.input", return_value="1"):
                    fixed_key = treatment.run(
                        ext4_audit,
                        [ext4_row],
                        ext4_row,
                        lambda write: labdisk.partition(ext4_row, write=write, mount_parent=work),
                        lambda row: False,
                        lambda: None,
                        mode="registered",
                        selected="repair.hostname",
                    )
                with labdisk.partition(ext4_row, write=False, mount_parent=work) as ro_mnt:
                    repaired_bytes = (ro_mnt / "etc" / "hostname").read_bytes()

                # 撤销校验：恢复为故障前原文并核对 SHA-256
                with labdisk.partition(ext4_row, write=True, mount_parent=work) as rw_mnt:
                    repair.atomic(rw_mnt / "etc" / "hostname", repaired_bytes, healthy_hostname)
                with labdisk.partition(ext4_row, write=False, mount_parent=work) as ro_mnt:
                    restored_bytes = (ro_mnt / "etc" / "hostname").read_bytes()

                ok_ext4 = (
                    injected_ok
                    and fixed_key == "hostname"
                    and hashlib.sha256(restored_bytes).hexdigest() == hashlib.sha256(healthy_hostname).hexdigest()
                )
                record("ext4_inject_repair_restore", "PASS" if ok_ext4 else "FAIL", 0 if ok_ext4 else 1,
                       f"injected={{injected_ok}} fixed={{fixed_key}}")

        # 4. 目录样本注入与隔离校验（不修改源目录）
        try:
            src_sample = work / "dir-src"
            (src_sample / "etc").mkdir(parents=True, exist_ok=True)
            (src_sample / "etc" / "os-release").write_text(
                'NAME="Ubuntu"\\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\\nID=ubuntu\\nVERSION_ID="24.04"\\nVERSION_CODENAME=noble\\n',
                encoding="utf-8",
            )
            (src_sample / "etc" / "fstab").write_text(
                "UUID=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee / ext4 defaults 0 1\\n"
                "UUID=1234-ABCD /boot/efi vfat umask=0077 0 1\\n",
                encoding="utf-8",
            )
            (src_sample / "etc" / "hostname").write_text("sample-host\\n", encoding="utf-8")
            src_digest = _sha256_tree(src_sample)

            dir_work = work / "dir-copy"
            shutil.copytree(src_sample, dir_work / "root")
            copy_host = dir_work / "root" / "etc" / "hostname"
            orig_bytes = copy_host.read_bytes()
            bad_bytes = faults.BY_KEY["hostname"].inject(orig_bytes)
            repair.atomic(copy_host, orig_bytes, bad_bytes)
            injected_ok = faults.BY_KEY["hostname"].detects(copy_host.read_text(encoding="utf-8"))
            repair.atomic(copy_host, bad_bytes, orig_bytes)
            src_unchanged = _sha256_tree(src_sample) == src_digest
            ok_dir = injected_ok and copy_host.read_bytes() == orig_bytes and src_unchanged
            record("dir_sample_inject_restore", "PASS" if ok_dir else "FAIL", 0 if ok_dir else 1,
                   f"injected={{injected_ok}} src_unchanged={{src_unchanged}}")
        except Exception as exc:
            record("dir_sample_inject_restore", "FAIL", 1, repr(exc))

        # 5. XFS 临时镜像：verify_direct_target、写后只读重挂与恢复
        mkfs_xfs = find_tool("mkfs.xfs")
        if not mkfs_xfs:
            record("xfs_safe_mount", "SKIP", 0, "mkfs.xfs_not_found")
        else:
            try:
                xfs_raw = work / "xfs.raw"
                create_sparse_raw(xfs_raw, 300)
                xfs_loop = OwnedLoop(xfs_raw)
                with xfs_loop as xfs_dev:
                    mk = run_cmd([mkfs_xfs, "-f", "-q", xfs_dev])
                    if mk.returncode != 0:
                        raise RuntimeError(f"mkfs_xfs_failed:{{mk.stderr.strip()}}")
                    xfs_uuid = read_blkid_uuid(xfs_dev) if find_tool("blkid") else (linuxfs.inspect_xfs(xfs_dev).get("uuid") or "")
                    if not xfs_uuid:
                        raise RuntimeError("xfs_uuid_missing")
                    xfs_loop.verify_owner()
                    xfs_orig = b"syst-xfs-orig\\n"
                    xfs_updated = b"syst-xfs-updated\\n"
                    init_mnt = temp_mount(xfs_dev, "xfs", work)
                    try:
                        (init_mnt / "etc").mkdir(parents=True, exist_ok=True)
                        (init_mnt / "etc" / "os-release").write_text(
                            'NAME="Ubuntu"\\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\\nID=ubuntu\\nVERSION_ID="24.04"\\nVERSION_CODENAME=noble\\n',
                            encoding="utf-8",
                        )
                        (init_mnt / "syst-xfs-test.txt").write_bytes(xfs_orig)
                    finally:
                        safe_umount(init_mnt)

                    xfs_row = {{
                        "path": xfs_dev,
                        "device": dev_id(xfs_dev),
                        "type": "part",
                        "fs": "xfs",
                        "uuid": xfs_uuid,
                        "partuuid": "55555555-6666-4777-8888-999999999990",
                        "protected": False,
                        "ro": False,
                        "mounts": [],
                    }}
                    verified_xfs = linuxfs.verify_direct_target(xfs_row, [xfs_row], mount_parent=work)
                    with linuxfs.safe_mount(xfs_row, write=True, mount_parent=work) as rw_mnt:
                        repair.atomic(rw_mnt / "syst-xfs-test.txt", xfs_orig, xfs_updated)
                    with linuxfs.safe_mount(xfs_row, write=False, mount_parent=work) as ro_mnt:
                        read_after_write = (ro_mnt / "syst-xfs-test.txt").read_bytes()
                    with linuxfs.safe_mount(xfs_row, write=True, mount_parent=work) as rw_mnt:
                        repair.atomic(rw_mnt / "syst-xfs-test.txt", xfs_updated, xfs_orig)
                    with linuxfs.safe_mount(xfs_row, write=False, mount_parent=work) as ro_mnt:
                        read_restored = (ro_mnt / "syst-xfs-test.txt").read_bytes()
                    xfs_clean = verified_xfs.get("fs_info", {{}}).get("clean")
                    ok_xfs = (
                        xfs_clean is True
                        and read_after_write == xfs_updated
                        and hashlib.sha256(read_restored).hexdigest() == hashlib.sha256(xfs_orig).hexdigest()
                    )
                    record(
                        "xfs_safe_mount",
                        "PASS" if ok_xfs else "FAIL",
                        0 if ok_xfs else 1,
                        f"uuid={{xfs_uuid}} clean={{xfs_clean}} rw_ro={{read_after_write == xfs_updated}} "
                        f"restored={{read_restored == xfs_orig}}",
                    )
            except Exception as exc:
                record("xfs_safe_mount", "FAIL", 1, repr(exc))

        # 6. Btrfs 临时镜像：创建 @ 子卷（如可用）、verify_direct_target、写后只读重挂与恢复
        mkfs_btrfs = find_tool("mkfs.btrfs")
        if not mkfs_btrfs:
            record("btrfs_safe_mount", "SKIP", 0, "mkfs.btrfs_not_found")
        else:
            btrfs_diag = "init"
            try:
                btrfs_raw = work / "btrfs.raw"
                create_sparse_raw(btrfs_raw, 128)
                btrfs_loop = OwnedLoop(btrfs_raw)
                with btrfs_loop as btrfs_dev:
                    mk = run_cmd([mkfs_btrfs, "-f", "-q", btrfs_dev])
                    if mk.returncode != 0:
                        raise RuntimeError(f"mkfs_btrfs_failed:{{mk.stderr.strip()}}")
                    btrfs_uuid = read_blkid_uuid(btrfs_dev) if find_tool("blkid") else (linuxfs.inspect_btrfs(btrfs_dev).get("uuid") or "")
                    if not btrfs_uuid:
                        raise RuntimeError("btrfs_uuid_missing")
                    btrfs_loop.verify_owner()
                    btrfs_bin = find_tool("btrfs")
                    btrfs_orig = b"syst-btrfs-orig\\n"
                    btrfs_updated = b"syst-btrfs-updated\\n"
                    created_at_subvol = False
                    init_mnt = temp_mount(btrfs_dev, "btrfs", work, opts="nodev,nosuid,noexec,rw,subvolid=5")
                    try:
                        target_root = init_mnt
                        if btrfs_bin:
                            sv = run_cmd([btrfs_bin, "subvolume", "create", str(init_mnt / "@")])
                            if sv.returncode == 0:
                                target_root = init_mnt / "@"
                                created_at_subvol = True
                        (target_root / "etc").mkdir(parents=True, exist_ok=True)
                        (target_root / "etc" / "os-release").write_text(
                            'NAME="Ubuntu"\\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\\nID=ubuntu\\nVERSION_ID="24.04"\\nVERSION_CODENAME=noble\\n',
                            encoding="utf-8",
                        )
                        (target_root / "syst-btrfs-test.txt").write_bytes(btrfs_orig)
                        btrfs_diag = f"created_at={{created_at_subvol}} os_rel={{(target_root / 'etc' / 'os-release').is_file()}}"
                    finally:
                        safe_umount(init_mnt)

                    btrfs_row = {{
                        "path": btrfs_dev,
                        "device": dev_id(btrfs_dev),
                        "type": "part",
                        "fs": "btrfs",
                        "uuid": btrfs_uuid,
                        "partuuid": "66666666-7777-4888-8999-aaaaaaaaaaa0",
                        "protected": False,
                        "ro": False,
                        "mounts": [],
                    }}
                    btrfs_super = linuxfs.inspect_btrfs(btrfs_dev, expected_uuid=btrfs_uuid, run_cmd=run_cmd)
                    btrfs_diag += f" num_dev={{btrfs_super.get('num_devices')}} clean={{btrfs_super.get('clean')}}"
                    verified_btrfs = linuxfs.verify_direct_target(btrfs_row, [btrfs_row], mount_parent=work)
                    actual_subvol = verified_btrfs.get("subvol")
                    expected_subvol = "@" if created_at_subvol else ""
                    mkw = linuxfs.btrfs_mount_kwargs(actual_subvol)
                    with linuxfs.safe_mount(btrfs_row, write=True, mount_parent=work, **mkw) as rw_mnt:
                        repair.atomic(rw_mnt / "syst-btrfs-test.txt", btrfs_orig, btrfs_updated)
                    with linuxfs.safe_mount(btrfs_row, write=False, mount_parent=work, **mkw) as ro_mnt:
                        read_after_write = (ro_mnt / "syst-btrfs-test.txt").read_bytes()
                    with linuxfs.safe_mount(btrfs_row, write=True, mount_parent=work, **mkw) as rw_mnt:
                        repair.atomic(rw_mnt / "syst-btrfs-test.txt", btrfs_updated, btrfs_orig)
                    with linuxfs.safe_mount(btrfs_row, write=False, mount_parent=work, **mkw) as ro_mnt:
                        read_restored = (ro_mnt / "syst-btrfs-test.txt").read_bytes()
                    btrfs_clean = verified_btrfs.get("fs_info", {{}}).get("clean")
                    ok_btrfs = (
                        btrfs_clean is True
                        and actual_subvol == expected_subvol
                        and read_after_write == btrfs_updated
                        and hashlib.sha256(read_restored).hexdigest() == hashlib.sha256(btrfs_orig).hexdigest()
                    )
                    record(
                        "btrfs_safe_mount",
                        "PASS" if ok_btrfs else "FAIL",
                        0 if ok_btrfs else 1,
                        f"uuid={{btrfs_uuid}} subvol={{actual_subvol or 'top'}} created_at={{created_at_subvol}} "
                        f"clean={{btrfs_clean}} rw_ro={{read_after_write == btrfs_updated}} "
                        f"restored={{read_restored == btrfs_orig}}",
                    )
            except Exception as exc:
                record("btrfs_safe_mount", "FAIL", 1, f"{{btrfs_diag}} err={{exc!r}}")

        # 7. 隔离单盘 loop LVM 验证：严格限定 --config filter 仅可见本次唯一 loop 设备
        lvm_tools = {{
            name: find_tool(name)
            for name in ("pvcreate", "vgcreate", "lvcreate", "lvs", "vgs", "lvchange", "lvremove", "vgremove", "pvremove", "mkfs.ext4", "blkid")
        }}
        missing_lvm = [k for k, v in lvm_tools.items() if not v]
        if missing_lvm:
            record("lvm_isolated_single_loop", "SKIP", 0, f"missing_tools={{','.join(missing_lvm)}}")
        else:
            import re as _re
            lvm_raw = work / "lvm.raw"
            create_sparse_raw(lvm_raw, 128)
            lvm_loop = OwnedLoop(lvm_raw)
            try:
                with lvm_loop as lvm_dev:
                    if not _re.fullmatch(r"/dev/loop[0-9]+", lvm_dev):
                        record("lvm_isolated_single_loop", "SKIP", 0, f"unexpected_loop_name={{lvm_dev}}")
                    else:
                        lvm_cfg = (
                            'devices {{ '
                            f'filter = [ "a|^{{lvm_dev}}$|", "r|.*|" ] '
                            f'global_filter = [ "a|^{{lvm_dev}}$|", "r|.*|" ] '
                            'use_devicesfile = 0 '
                            'obtain_device_list_from_udev = 0 '
                            '}}'
                        )
                        vg_tag = hashlib.sha256(RUN_ID.encode("utf-8")).hexdigest()[:8]
                        vg_name = f"systsmk_{{vg_tag}}"
                        lv_name = "root"
                        lv_path = f"/dev/{{vg_name}}/{{lv_name}}"

                        def scoped_lvm_run(cmd, timeout=30):
                            tool_name = Path(cmd[0]).name
                            if tool_name in ("lvs", "vgs", "pvcreate", "vgcreate", "lvcreate", "lvchange", "lvremove", "vgremove", "pvremove"):
                                # 合并传入的 --config，避免双 --config 覆盖本次 loop 的 filter/global_filter。
                                merged_cfg = lvm_cfg
                                cleaned = []
                                args = list(cmd[1:])
                                idx = 0
                                while idx < len(args):
                                    if args[idx] == "--config" and idx + 1 < len(args):
                                        merged_cfg = f"{{merged_cfg}} {{args[idx + 1]}}"
                                        idx += 2
                                        continue
                                    if args[idx].startswith("--config="):
                                        merged_cfg = f"{{merged_cfg}} {{args[idx].split('=', 1)[1]}}"
                                        idx += 1
                                        continue
                                    cleaned.append(args[idx])
                                    idx += 1
                                cmd = [cmd[0], "--config", merged_cfg, *cleaned]
                            return run_cmd(cmd, timeout=timeout)

                        pv_ok = vg_ok = lv_ok = False
                        lvm_diag = f"loop={{lvm_dev}} vg={{vg_name}} lv={{lv_name}}"
                        try:
                            lvm_loop.verify_owner()
                            r_pv = scoped_lvm_run([lvm_tools["pvcreate"], "-ff", "-y", lvm_dev])
                            if r_pv.returncode != 0:
                                raise RuntimeError(f"pvcreate_failed:{{r_pv.stderr.strip()}}")
                            pv_ok = True
                            r_vg = scoped_lvm_run([lvm_tools["vgcreate"], vg_name, lvm_dev])
                            if r_vg.returncode != 0:
                                raise RuntimeError(f"vgcreate_failed:{{r_vg.stderr.strip()}}")
                            vg_ok = True
                            r_lv = scoped_lvm_run([lvm_tools["lvcreate"], "-y", "-L", "64M", "-n", lv_name, vg_name])
                            if r_lv.returncode != 0:
                                raise RuntimeError(f"lvcreate_failed:{{r_lv.stderr.strip()}}")
                            lv_ok = True
                            lv_real = os.path.realpath(lv_path)
                            lv_maj_min = dev_id(lv_real)
                            dm_state = linuxfs.read_dm_sysfs_state(lv_maj_min)
                            lvm_diag += (
                                f" dev={{lv_maj_min}} dm_susp={{(dm_state or {{}}).get('suspended', 'na')}}"
                                f" dm_name={{(dm_state or {{}}).get('name', 'na')}}"
                            )
                            r_mk = run_cmd([lvm_tools["mkfs.ext4"], "-q", "-F", lv_real])
                            if r_mk.returncode != 0:
                                raise RuntimeError(f"lvm_mkfs_ext4_failed:{{r_mk.stderr.strip()}}")
                            lv_uuid = read_blkid_uuid(lv_real)
                            lv_row = {{
                                "path": lv_real,
                                "device": lv_maj_min,
                                "type": "lvm",
                                "fs": "ext4",
                                "uuid": lv_uuid,
                                "disk": lvm_dev,
                                "lvm_parents": [lvm_dev],
                                "protected": False,
                                "ro": False,
                                "mounts": [],
                            }}
                            lvm_info = linuxfs.inspect_lvm(lv_row, run_cmd=scoped_lvm_run)
                            lvm_diag += f" act_src={{lvm_info.get('active_source') or 'none'}}"
                            linuxfs.verify_direct_target(lv_row, [lv_row], run_cmd=scoped_lvm_run, mount_parent=work)
                            with linuxfs.safe_mount(lv_row, write=False, mount_parent=work) as lv_mnt:
                                ok_lvm = lv_mnt.is_dir()
                            record(
                                "lvm_isolated_single_loop",
                                "PASS" if ok_lvm else "FAIL",
                                0 if ok_lvm else 1,
                                f"{{lvm_diag}} uuid={{lv_uuid}} scoped_filter=1",
                            )
                        except Exception as exc:
                            record("lvm_isolated_single_loop", "FAIL", 1, f"{{lvm_diag}} err={{exc!r}}")
                        finally:
                            if lv_ok:
                                scoped_lvm_run([lvm_tools["lvchange"], "-an", f"{{vg_name}}/{{lv_name}}"])
                                scoped_lvm_run([lvm_tools["lvremove"], "-f", f"{{vg_name}}/{{lv_name}}"])
                            if vg_ok:
                                scoped_lvm_run([lvm_tools["vgremove"], "-f", vg_name])
                            if pv_ok:
                                scoped_lvm_run([lvm_tools["pvremove"], "-ff", "-y", lvm_dev])
            except Exception as exc:
                record("lvm_isolated_single_loop", "FAIL", 1, repr(exc))

        # 8. 在真实 Linux tmpfs 上执行 Windows 跳过的 3 项精确符号链接 unittest 方法
        # 严格校验白名单且禁止任意解压，仅写入临时目录并逐项分别记录，SKIP 绝不计为 PASS。
        sym_root = work / "symlink-tests"
        sym_tmp = sym_root / "tmp"
        whitelist_set = set(SYMLINK_TEST_WHITELIST)
        extracted_ok = False
        extract_err = ""
        try:
            sym_st = os.lstat(symlink_zip)
            if stat.S_ISLNK(sym_st.st_mode) or not stat.S_ISREG(sym_st.st_mode):
                raise RuntimeError("symlink_zip_not_regular_file")
            sym_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            sym_tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
            with zipfile.ZipFile(symlink_zip, "r") as zf:
                names = zf.namelist()
                if len(names) != len(whitelist_set) or set(names) != whitelist_set:
                    raise RuntimeError(f"symlink_zip_whitelist_mismatch:{{sorted(names)}}")
                for rel_name in SYMLINK_TEST_WHITELIST:
                    info = zf.getinfo(rel_name)
                    if rel_name.startswith("/") or ".." in Path(rel_name).parts:
                        raise RuntimeError(f"symlink_zip_unsafe_path:{{rel_name}}")
                    if stat.S_ISLNK(info.external_attr >> 16):
                        raise RuntimeError(f"symlink_zip_entry_is_symlink:{{rel_name}}")
                    dst_path = sym_root / rel_name
                    dst_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    dst_path.write_bytes(zf.read(info))
            extracted_ok = True
        except Exception as exc:
            extract_err = repr(exc)

        if not extracted_ok:
            for step_name, _target, method_name in SYMLINK_TEST_TARGETS:
                record(step_name, "FAIL", 2, f"test={{method_name}} err={{extract_err}}")
        else:
            ut_code = (
                "import json, sys, unittest\\n"
                "target = sys.argv[1]\\n"
                "suite = unittest.defaultTestLoader.loadTestsFromName(target)\\n"
                "result = unittest.TextTestRunner(verbosity=2).run(suite)\\n"
                "skip_reasons = [r for _t, r in result.skipped]\\n"
                "payload = {{\\n"
                "    'target': target,\\n"
                "    'tests_run': result.testsRun,\\n"
                "    'failures': len(result.failures),\\n"
                "    'errors': len(result.errors),\\n"
                "    'skipped': len(result.skipped),\\n"
                "    'unexpected_successes': len(result.unexpectedSuccesses),\\n"
                "    'was_successful': result.wasSuccessful(),\\n"
                "    'skip_reasons': skip_reasons[:2],\\n"
                "}}\\n"
                "print('SYST_UT_JSON=' + json.dumps(payload, ensure_ascii=True))\\n"
                "ok = (result.wasSuccessful() and result.testsRun == 1 and not result.skipped)\\n"
                "raise SystemExit(0 if ok else 1)\\n"
            )
            ut_env = {{
                "LC_ALL": "C",
                "PATH": "/usr/sbin:/sbin:/usr/bin:/bin",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": f"{{sym_root / 'tests'}}{{os.pathsep}}{{zipapp}}",
                "TMPDIR": str(sym_tmp),
            }}
            for step_name, target_spec, method_name in SYMLINK_TEST_TARGETS:
                try:
                    proc = subprocess.run(
                        [sys.executable, "-B", "-c", ut_code, target_spec],
                        cwd=str(sym_root),
                        env=ut_env,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        stdin=subprocess.DEVNULL,
                        timeout=60,
                    )
                    ut_data = None
                    for out_line in reversed(proc.stdout.splitlines()):
                        if out_line.startswith("SYST_UT_JSON="):
                            ut_data = json.loads(out_line.split("=", 1)[1])
                            break
                    if not isinstance(ut_data, dict):
                        tail = (proc.stderr.strip() or proc.stdout.strip())[-160:]
                        record(step_name, "FAIL", proc.returncode or 1, f"test={{method_name}} no_ut_json {{tail}}")
                    elif ut_data.get("skipped", 0) > 0:
                        reasons = ",".join(str(x) for x in ut_data.get("skip_reasons", []))
                        record(
                            step_name,
                            "SKIP",
                            0,
                            f"test={{method_name}} tests_run={{ut_data.get('tests_run')}} skipped={{ut_data.get('skipped')}} reason={{reasons}}",
                        )
                    elif (
                        proc.returncode == 0
                        and ut_data.get("was_successful") is True
                        and ut_data.get("tests_run") == 1
                        and ut_data.get("failures", 0) == 0
                        and ut_data.get("errors", 0) == 0
                        and ut_data.get("unexpected_successes", 0) == 0
                    ):
                        record(
                            step_name,
                            "PASS",
                            0,
                            f"test={{method_name}} tests_run=1 skipped=0 real_linux_symlink=1",
                        )
                    else:
                        tail = (proc.stderr.strip() or proc.stdout.strip())[-160:]
                        record(
                            step_name,
                            "FAIL",
                            proc.returncode or 1,
                            f"test={{method_name}} tests_run={{ut_data.get('tests_run')}} "
                            f"fail={{ut_data.get('failures')}} err={{ut_data.get('errors')}} {{tail}}",
                        )
                except Exception as exc:
                    record(step_name, "FAIL", 1, f"test={{method_name}} exc={{exc!r}}")
    except Exception as exc:
        record("guest_unexpected", "FAIL", 1, repr(exc))
        emit(traceback.format_exc()[-1000:])
    finally:
        shutil.rmtree(work, ignore_errors=True)

    exit_code = 1 if FAIL_COUNT else 0
    emit(f"SYST_VM_SMOKE_SUMMARY pass={{PASS_COUNT}} fail={{FAIL_COUNT}} skip={{SKIP_COUNT}}")
    emit(f"SYST_VM_SMOKE_END run={{RUN_ID}} exit={{exit_code}}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_meta_data(run_id: str) -> str:
    """生成 NoCloud meta-data。"""
    return f"instance-id: systraveler-vm-smoke-{run_id}\nlocal-hostname: syst-smoke\n"


def build_runner_shell_script(run_id: str) -> str:
    """生成带一次锁、等待 CIDATA、校验 run-id 与无硬盘、无论成败均立即关机的 POSIX shell 脚本。"""
    if not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"run_id 格式不合法：{run_id}")
    lines = [
        "set -u",
        "LOCK_DIR=/run/syst-vm-smoke.lock",
        'if ! mkdir "$LOCK_DIR" 2>/dev/null; then',
        "  exit 0",
        "fi",
        "SERIAL=/dev/ttyS0",
        'if [ ! -c "$SERIAL" ]; then',
        "  SERIAL=/dev/console",
        "fi",
        "LOG_FILE=/tmp/syst-vm-smoke.log",
        "emit_line() {",
        '  printf \'%s\\n\' "$1" >> "$LOG_FILE" 2>/dev/null || true',
        '  if [ -c "$SERIAL" ]; then',
        '    printf \'%s\\n\' "$1" >> "$SERIAL" 2>/dev/null || true',
        "  fi",
        "}",
        "finish_poweroff() {",
        "  RC=$1",
        '  emit_line "SYST_EARLY_DONE rc=$RC"',
        "  if mountpoint -q /tmp/syst-cidata 2>/dev/null; then",
        "    umount /tmp/syst-cidata || true",
        "  fi",
        "  sync",
        "  poweroff -f || systemctl poweroff --no-block || true",
        '  exit "$RC"',
        "}",
        "trap 'finish_poweroff 1' HUP INT TERM",
        f'emit_line "SYST_EARLY_BEGIN run={run_id}"',
        "CIDATA_MNT=/tmp/syst-cidata",
        'mkdir -p "$CIDATA_MNT"',
        'SEED_DEV=""',
        "WAIT_I=0",
        'while [ "$WAIT_I" -lt 30 ]; do',
        "  if [ -b /dev/disk/by-label/CIDATA ]; then",
        "    SEED_DEV=/dev/disk/by-label/CIDATA",
        "    break",
        "  fi",
        "  SEED_DEV=$(blkid -L CIDATA 2>/dev/null || true)",
        '  if [ -n "$SEED_DEV" ]; then',
        "    break",
        "  fi",
        "  if command -v udevadm >/dev/null 2>&1; then",
        "    udevadm settle --timeout=1 2>/dev/null || true",
        "  fi",
        "  sleep 1",
        "  WAIT_I=$((WAIT_I + 1))",
        "done",
        'if [ -n "$SEED_DEV" ]; then',
        '  mount -t iso9660 -o ro,nodev,nosuid,noexec "$SEED_DEV" "$CIDATA_MNT" || true',
        "fi",
        'if [ ! -f "$CIDATA_MNT/syst.pyz" ]; then',
        "  for d in /media/cidata /mnt/cidata /cdrom; do",
        '    if [ -f "$d/syst.pyz" ]; then',
        '      CIDATA_MNT="$d"',
        "      break",
        "    fi",
        "  done",
        "fi",
        f'if [ ! -f "$CIDATA_MNT/meta-data" ] || ! grep -qx "instance-id: systraveler-vm-smoke-{run_id}" "$CIDATA_MNT/meta-data"; then',
        '  emit_line "SYST_EARLY_ABORT reason=run_id_mismatch"',
        "  finish_poweroff 3",
        "fi",
        "for blk in /sys/block/*; do",
        '  bname=$(basename "$blk")',
        '  case "$bname" in',
        "    sd*|nvme*|vd*|hd*|mmcblk*|xvd*|dasd*)",
        '      emit_line "SYST_EARLY_ABORT reason=disk_present dev=$bname"',
        "      finish_poweroff 4",
        "      ;;",
        "  esac",
        "done",
        f'if [ -f "$CIDATA_MNT/syst.pyz" ] && [ -f "$CIDATA_MNT/smoke.py" ] && [ -f "$CIDATA_MNT/{SYMLINK_TEST_ZIP_NAME}" ]; then',
        '  cp "$CIDATA_MNT/syst.pyz" /tmp/syst.pyz',
        '  cp "$CIDATA_MNT/smoke.py" /tmp/smoke.py',
        '  cp "$CIDATA_MNT/meta-data" /tmp/syst-meta-data',
        f'  cp "$CIDATA_MNT/{SYMLINK_TEST_ZIP_NAME}" /tmp/{SYMLINK_TEST_ZIP_NAME}',
        f'  python3 /tmp/smoke.py /tmp/syst.pyz /tmp/syst-meta-data /tmp/{SYMLINK_TEST_ZIP_NAME}',
        "  RC=$?",
        '  finish_poweroff "$RC"',
        "fi",
        'emit_line "SYST_EARLY_ABORT reason=cidata_payload_missing"',
        "finish_poweroff 2",
    ]
    return "\n".join(lines) + "\n"


def _yaml_literal_block(text: str, indent: int) -> str:
    """将多行文本按指定缩进格式化为 YAML literal block 内容。"""
    prefix = " " * indent
    return "\n".join(f"{prefix}{line}" if line else "" for line in text.rstrip("\n").splitlines())


def build_user_data(run_id: str) -> str:
    """生成禁止安装、禁止联网、通过 bootcmd 与 early-commands 早期自动执行并立即关机的 user-data。"""
    # 使用 YAML literal block (|) 保留换行符，避免分号拼接生成无效 POSIX shell（如 then;/do;/else;）。
    # bootcmd 不依赖 autoinstall 确认，且与 early-commands 共享一次锁，错误也会立即关机。
    runner_script = build_runner_shell_script(run_id)
    boot_block = _yaml_literal_block(runner_script, indent=6)
    early_block = _yaml_literal_block(runner_script, indent=8)
    return (
        "#cloud-config\n"
        "bootcmd:\n"
        "  - - /bin/sh\n"
        "    - -c\n"
        "    - |\n"
        f"{boot_block}\n"
        "autoinstall:\n"
        "  version: 1\n"
        "  locale: C.UTF-8\n"
        "  keyboard:\n"
        "    layout: us\n"
        "  network:\n"
        "    version: 2\n"
        "    ethernets: {}\n"
        "  early-commands:\n"
        "    - - /bin/sh\n"
        "      - -c\n"
        "      - |\n"
        f"{early_block}\n"
    )


def _vmx_path(value: str) -> str:
    """将路径规范化为 VMX 偏好的正斜杠形式。"""
    return value.replace("\\", "/")


def _vmx_quote(value: str) -> str:
    """转义 VMX 配置值中的反斜杠与双引号。"""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_vmx_text(
    *,
    run_id: str,
    ubuntu_iso: str,
    cidata_iso: str,
    serial_log: str,
    nvram_path: str,
    memory_mb: int = 4096,
    vcpus: int = 2,
) -> str:
    """生成无硬盘、无 USB、无共享文件夹、无网卡、仅接两块只读 ISO 的 UEFI VMX。"""
    return "\n".join([
        '.encoding = "UTF-8"',
        'config.version = "8"',
        'virtualHW.version = "20"',
        'uuid.action = "create"',
        f'displayName = "SysTraveler-VM-Smoke-{_vmx_quote(run_id)}"',
        'guestOS = "ubuntu-64"',
        'firmware = "efi"',
        'uefi.secureBoot.enabled = "FALSE"',
        f'nvram = "{_vmx_quote(_vmx_path(nvram_path))}"',
        f'memsize = "{int(memory_mb)}"',
        f'numvcpus = "{int(vcpus)}"',
        # 严格禁止网络、USB、共享文件夹、声卡、软驱与剪贴板/拖放
        'ethernet0.present = "FALSE"',
        'usb.present = "FALSE"',
        'ehci.present = "FALSE"',
        'usb_xhci.present = "FALSE"',
        'sound.present = "FALSE"',
        'floppy0.present = "FALSE"',
        'sharedFolder.maxNum = "0"',
        'isolation.tools.hgfs.disable = "TRUE"',
        'isolation.tools.copy.disable = "TRUE"',
        'isolation.tools.paste.disable = "TRUE"',
        'isolation.tools.dnd.disable = "TRUE"',
        # 仅保留 SATA 控制器上的两块只读光驱（cdrom-image 本身只读），不设 readOnly 以免触发 guestReadOnly 不支持错误
        'sata0.present = "TRUE"',
        'sata0:0.present = "TRUE"',
        'sata0:0.deviceType = "cdrom-image"',
        f'sata0:0.fileName = "{_vmx_quote(_vmx_path(ubuntu_iso))}"',
        'sata0:0.startConnected = "TRUE"',
        'sata0:1.present = "TRUE"',
        'sata0:1.deviceType = "cdrom-image"',
        f'sata0:1.fileName = "{_vmx_quote(_vmx_path(cidata_iso))}"',
        'sata0:1.startConnected = "TRUE"',
        'bios.bootOrder = "cdrom"',
        # 串口输出到新建独立日志文件
        'serial0.present = "TRUE"',
        'serial0.fileType = "file"',
        f'serial0.fileName = "{_vmx_quote(_vmx_path(serial_log))}"',
        'serial0.tryNoRxLoss = "TRUE"',
        'serial0.startConnected = "TRUE"',
        'powerType.powerOff = "hard"',
        'powerType.reset = "hard"',
        'powerType.suspend = "hard"',
        "",
    ])


def _ensure_safe_dir(path: Path) -> None:
    """确认目录不是符号链接或重解析点，避免跳出固定父目录。"""
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400):
            raise ValueError(f"拒绝符号链接或重解析点目录：{path}")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"目标路径不是普通目录：{path}")
    else:
        path.mkdir(parents=True, exist_ok=True)


def generate_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{stamp}-{secrets.token_hex(4)}"


def prepare_smoke_bundle(
    *,
    smoke_root: Path = SMOKE_ROOT,
    src_dir: Path = SRC_DIR,
    repo_root: Path | None = None,
    ubuntu_iso: str = DEFAULT_UBUNTU_ISO,
    vmrun_path: str = DEFAULT_VMRUN,
    run_id: str | None = None,
) -> dict[str, str]:
    """在 `smoke_root/<run_id>` 下生成隔离 VM 冒烟材料，不触碰真实 ISO 或启动虚拟机。"""
    rid = run_id or generate_run_id()
    if not _RUN_ID_RE.fullmatch(rid):
        raise ValueError(f"run_id 格式不合法：{rid}")

    _ensure_safe_dir(smoke_root)
    run_dir = smoke_root / rid
    if run_dir.exists() or run_dir.is_symlink():
        raise FileExistsError(f"目标目录已存在，拒绝覆盖：{run_dir}")
    run_dir.mkdir(parents=False, exist_ok=False)

    zipapp_bytes = build_syst_zipapp_bytes(src_dir)
    symlink_zip_bytes = build_symlink_tests_zip_bytes(repo_root or src_dir.resolve().parent)
    meta_data = build_meta_data(rid).encode("utf-8")
    user_data = build_user_data(rid).encode("utf-8")
    smoke_py_text = build_guest_smoke_script(rid)
    compile(smoke_py_text, "smoke.py", "exec")
    smoke_py = smoke_py_text.encode("utf-8")
    cidata_iso_bytes = build_iso9660_cidata({
        "meta-data": meta_data,
        "user-data": user_data,
        "vendor-data": b"",
        "syst.pyz": zipapp_bytes,
        "smoke.py": smoke_py,
        SYMLINK_TEST_ZIP_NAME: symlink_zip_bytes,
    })

    cidata_path = run_dir / "cidata.iso"
    vmx_path = run_dir / f"syst-smoke-{rid}.vmx"
    serial_log = run_dir / "serial.log"
    nvram_path = run_dir / f"syst-smoke-{rid}.nvram"

    cidata_path.write_bytes(cidata_iso_bytes)
    (run_dir / "user-data").write_bytes(user_data)
    (run_dir / "meta-data").write_bytes(meta_data)
    (run_dir / "smoke.py").write_bytes(smoke_py)

    vmx_text = build_vmx_text(
        run_id=rid,
        ubuntu_iso=ubuntu_iso,
        cidata_iso=str(cidata_path),
        serial_log=str(serial_log),
        nvram_path=str(nvram_path),
    )
    vmx_path.write_text(vmx_text, encoding="utf-8")

    manifest = {
        "run_id": rid,
        "run_dir": str(run_dir),
        "vmx": str(vmx_path),
        "cidata_iso": str(cidata_path),
        "serial_log": str(serial_log),
        "ubuntu_iso_reference": ubuntu_iso,
        "vmrun_reference": vmrun_path,
        "cidata_sha256": hashlib.sha256(cidata_iso_bytes).hexdigest(),
        "syst_zipapp_sha256": hashlib.sha256(zipapp_bytes).hexdigest(),
        "symlink_tests_zip_sha256": hashlib.sha256(symlink_zip_bytes).hexdigest(),
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def format_guidance(manifest: dict[str, str] | None = None) -> str:
    """输出宿主机操作指引与串口监控方式（不主动执行 vmrun）。"""
    if manifest is None:
        return (
            "SysTraveler 离线真实 Linux 虚拟机冒烟测试准备工具\n"
            f"输出根目录：{SMOKE_ROOT}\n"
            "用法：python -B scripts/vm_smoke.py --prepare\n"
            "安全说明：脚本不会调用 vmrun，也不会访问/校验真实 Ubuntu ISO 或块设备。\n"
            "详见文档：doc/evaluation.md\n"
        )
    vmx = manifest["vmx"]
    serial_log = manifest["serial_log"]
    vmrun = manifest["vmrun_reference"]
    return (
        f"已生成隔离冒烟测试目录：{manifest['run_dir']}\n"
        f"  VMX       : {vmx}\n"
        f"  CIDATA    : {manifest['cidata_iso']}\n"
        f"  串口日志  : {serial_log}\n"
        f"  参考 ISO  : {manifest['ubuntu_iso_reference']}（未访问）\n"
        "\n人工启动前请自行核对 Ubuntu ISO 路径有效，且确认 VMX 无硬盘/无网卡/无共享文件夹：\n"
        f'  "{PureWindowsPath(vmrun)}" -T ws start "{vmx}" nogui\n'
        "\n串口监控方式（另开 PowerShell 窗口实时查看标记）：\n"
        f'  Get-Content -Path "{serial_log}" -Wait -Tail 50\n'
        "\n若需手动强制停止：\n"
        f'  "{PureWindowsPath(vmrun)}" -T ws stop "{vmx}" hard\n'
        "\n查看结果关键字：SYST_VM_SMOKE_BEGIN / SYST_STEP / SYST_VM_SMOKE_SUMMARY / SYST_VM_SMOKE_END\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vm_smoke.py",
        description="生成隔离的 VMware 无盘/无网 UEFI 冒烟测试 VMX 与 CIDATA NoCloud ISO（不启动虚拟机）。",
    )
    parser.add_argument(
        "--prepare",
        action="store_true",
        help="在固定工作区父目录 .vm-smoke/ 下新建独立子目录并写入 VMX、cidata.iso 与操作清单。",
    )
    parser.add_argument(
        "--ubuntu-iso",
        default=DEFAULT_UBUNTU_ISO,
        help="写入 VMX 的只读 Ubuntu Live Server ISO 路径（脚本不读取该文件）。",
    )
    parser.add_argument(
        "--vmrun",
        default=DEFAULT_VMRUN,
        help="仅用于输出人工启动指引的 vmrun.exe 路径（脚本不执行该文件）。",
    )
    parser.add_argument(
        "--run-id",
        default=None,
        help="可选的唯一运行标识（默认自动生成 UTC 时间戳 + 随机后缀）。",
    )
    args = parser.parse_args(argv)
    if not args.prepare:
        print(format_guidance())
        return 0
    manifest = prepare_smoke_bundle(
        smoke_root=SMOKE_ROOT,
        src_dir=SRC_DIR,
        ubuntu_iso=args.ubuntu_iso,
        vmrun_path=args.vmrun,
        run_id=args.run_id,
    )
    print(format_guidance(manifest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
