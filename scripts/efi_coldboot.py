#!/usr/bin/env python3
"""完全本地 VMware UEFI 冷启动前后验收材料生成工具（纯标准库，不启动虚拟机）。

安全边界：
- 所有产物仅写入工作区父目录 `.vm-smoke/<唯一随机目录>`（`REPO_ROOT.parent / ".vm-smoke"`），绝不在仓库内生成材料，绝不覆盖已有目录或文件。
- 复用 `scripts/vm_smoke.py` 的无网 VMX、NoCloud、CIDATA 与只读 ISO 逻辑，
  但不修改既有无硬盘 `vm_smoke.py` 工具。
- 仅新建单个固定大小普通文件模拟虚拟盘（`monolithicFlat` descriptor + 同目录新建 raw），
  不包含任何物理盘映射、宿主设备映射或符号链接。
- 在虚拟盘头部（LBA 1024）与尾部（末 1024 扇区，避开 GPT 主/备表）写入独立哨兵并回读核验；
  客机侧在任何写入或分区前必须通过 VMware 环境、run-id、唯一虚拟盘、精确容量及双哨兵校验。
- 绝不调用 `vmrun`，绝不访问真实块设备、宿主机个人文件、凭据或网络。
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
import stat
import sys

# 仓库固定路径与默认输出根目录（与 scripts/vm_smoke.py 一致，位于工作区父目录 .vm-smoke 下，严禁在仓库内生成材料）
REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
DEFAULT_COLDBOOT_ROOT = REPO_ROOT.parent / ".vm-smoke"
VM_SMOKE_SCRIPT = REPO_ROOT / "scripts" / "vm_smoke.py"

# 扇区与虚拟盘布局常量
SECTOR_SIZE = 512
DEFAULT_DISK_SIZE_MIB = 512
MIN_DISK_SIZE_MIB = 2
HEAD_SENTINEL_SECTOR = 1024  # 512 KiB 偏移，位于主 GPT（LBA 0..33）与首分区（LBA 2048）之间
TAIL_SENTINEL_SECTORS_FROM_END = 1024  # 距盘尾 512 KiB，位于末分区与备份 GPT（末 33 扇区）之间
SENTINEL_BYTES = SECTOR_SIZE
HEAD_SENTINEL_MAGIC = "SYSTRAVELER-COLDBOOT-HEAD-V1"
TAIL_SENTINEL_MAGIC = "SYSTRAVELER-COLDBOOT-TAIL-V1"

# 验收用例固定 EFI 卷 UUID（好/坏对照）
EFI_GOOD_VOL_ID = "C7077420"
EFI_GOOD_UUID = "C707-7420"
EFI_BAD_UUID = "C707-7421"

# 四个独立阶段（共享同一临时虚拟盘，手动独立启动）
STAGE_ORDER = ("factory", "broken", "rescue", "repaired")
_SERIAL_RE = re.compile(r"^SYST-CB-[0-9A-F]{12}$")


def _load_vm_smoke():
    """动态加载既有 scripts/vm_smoke.py 以复用已验证的 ISO9660/VMX 工具函数。"""
    spec = importlib.util.spec_from_file_location("syst_vm_smoke_shared", VM_SMOKE_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载共享模块：{VM_SMOKE_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_VM_SMOKE = _load_vm_smoke()

DEFAULT_VMRUN = _VM_SMOKE.DEFAULT_VMRUN
DEFAULT_UBUNTU_ISO = _VM_SMOKE.DEFAULT_UBUNTU_ISO
_RUN_ID_RE = _VM_SMOKE._RUN_ID_RE
_vmx_path = _VM_SMOKE._vmx_path
_vmx_quote = _VM_SMOKE._vmx_quote
_yaml_literal_block = _VM_SMOKE._yaml_literal_block
_ensure_safe_dir = _VM_SMOKE._ensure_safe_dir
build_iso9660_cidata = _VM_SMOKE.build_iso9660_cidata
build_syst_zipapp_bytes = _VM_SMOKE.build_syst_zipapp_bytes


def generate_run_id() -> str:
    """生成带 UTC 时间戳与随机十六进制后缀的唯一 run-id。"""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"cb-{stamp}-{secrets.token_hex(4)}"


def generate_disk_serial() -> str:
    """生成可用于核对的虚拟盘唯一序列号。"""
    return f"SYST-CB-{secrets.token_hex(6).upper()}"


def validate_run_id(run_id: str) -> str:
    """校验 run-id 格式，防止路径穿越或脚本注入。"""
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"run_id 格式不合法：{run_id!r}")
    return run_id


def validate_disk_serial(serial: str) -> str:
    """校验虚拟盘序列号格式。"""
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        raise ValueError(f"虚拟盘序列号格式不合法：{serial!r}")
    return serial


def sentinel_offsets(disk_size_bytes: int) -> tuple[int, int]:
    """计算头部与尾部独立哨兵在虚拟盘内的精确字节偏移。"""
    if disk_size_bytes < MIN_DISK_SIZE_MIB * 1024 * 1024:
        raise ValueError(f"虚拟盘容量过小：{disk_size_bytes} 字节（至少 {MIN_DISK_SIZE_MIB} MiB）")
    if disk_size_bytes % SECTOR_SIZE != 0:
        raise ValueError(f"虚拟盘容量必须按 {SECTOR_SIZE} 字节扇区对齐：{disk_size_bytes}")
    head_offset = HEAD_SENTINEL_SECTOR * SECTOR_SIZE
    tail_offset = disk_size_bytes - TAIL_SENTINEL_SECTORS_FROM_END * SECTOR_SIZE
    if head_offset + SENTINEL_BYTES >= tail_offset:
        raise ValueError("虚拟盘过小，头尾哨兵区域重叠")
    return head_offset, tail_offset


def _canonical_sentinel_digest(payload: dict) -> str:
    """对不含 sha256 字段的哨兵载荷计算 SHA-256 摘要。"""
    body = {k: v for k, v in payload.items() if k != "sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def build_sentinel_block(
    *,
    role: str,
    run_id: str,
    serial: str,
    disk_size_bytes: int,
    offset: int,
    nonce: str,
) -> bytes:
    """构造固定 512 字节、带 SHA-256 自校验的头部或尾部哨兵块。"""
    if role == "head":
        magic = HEAD_SENTINEL_MAGIC
    elif role == "tail":
        magic = TAIL_SENTINEL_MAGIC
    else:
        raise ValueError(f"未知哨兵角色：{role!r}")
    validate_run_id(run_id)
    validate_disk_serial(serial)
    payload = {
        "disk_bytes": int(disk_size_bytes),
        "magic": magic,
        "nonce": str(nonce),
        "offset": int(offset),
        "role": role,
        "run_id": run_id,
        "serial": serial,
    }
    payload["sha256"] = _canonical_sentinel_digest(payload)
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(encoded) > SENTINEL_BYTES:
        raise ValueError(f"哨兵载荷超出单扇区上限：{len(encoded)} > {SENTINEL_BYTES}")
    return encoded.ljust(SENTINEL_BYTES, b"\x00")


def parse_and_verify_sentinel(
    raw_block: bytes,
    *,
    expected_role: str,
    expected_run_id: str,
    expected_serial: str,
    expected_disk_bytes: int,
    expected_offset: int,
    expected_nonce: str | None = None,
) -> dict:
    """解析并严格核验 512 字节哨兵块，任何字段或摘要不匹配立即抛错。"""
    if len(raw_block) != SENTINEL_BYTES:
        raise ValueError(f"哨兵块长度异常：{len(raw_block)} != {SENTINEL_BYTES}")
    text = raw_block.split(b"\x00", 1)[0].decode("ascii", errors="strict").strip()
    if not text:
        raise ValueError(f"{expected_role} 哨兵块为空")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError(f"{expected_role} 哨兵载荷非 JSON 对象")
    expected_magic = HEAD_SENTINEL_MAGIC if expected_role == "head" else TAIL_SENTINEL_MAGIC
    checks = (
        (payload.get("magic") == expected_magic, "magic_mismatch"),
        (payload.get("role") == expected_role, "role_mismatch"),
        (payload.get("run_id") == expected_run_id, "run_id_mismatch"),
        (payload.get("serial") == expected_serial, "serial_mismatch"),
        (payload.get("disk_bytes") == int(expected_disk_bytes), "disk_bytes_mismatch"),
        (payload.get("offset") == int(expected_offset), "offset_mismatch"),
        (payload.get("sha256") == _canonical_sentinel_digest(payload), "sha256_mismatch"),
    )
    for ok, reason in checks:
        if not ok:
            raise ValueError(f"{expected_role} 哨兵校验失败：{reason}")
    if expected_nonce is not None and payload.get("nonce") != expected_nonce:
        raise ValueError(f"{expected_role} 哨兵校验失败：nonce_mismatch")
    return payload


def _assert_regular_no_symlink(path: Path) -> os.stat_result:
    """确认路径为普通文件且不是符号链接/重解析点。"""
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400):
        raise ValueError(f"拒绝符号链接或重解析点：{path}")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"目标不是普通文件：{path}")
    return info


def build_monolithic_flat_descriptor(
    *,
    flat_filename: str,
    disk_size_bytes: int,
    cid_hex: str | None = None,
) -> str:
    """生成 VMware monolithicFlat VMDK 描述符文本（仅引用同目录新建 flat 文件）。"""
    if "/" in flat_filename or "\\" in flat_filename or ".." in flat_filename:
        raise ValueError(f"flat 文件名不得包含路径分隔符或父目录引用：{flat_filename!r}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", flat_filename):
        raise ValueError(f"flat 文件名不合法：{flat_filename!r}")
    if disk_size_bytes <= 0 or disk_size_bytes % SECTOR_SIZE != 0:
        raise ValueError(f"虚拟盘字节数必须为 {SECTOR_SIZE} 的正整数倍：{disk_size_bytes}")
    total_sectors = disk_size_bytes // SECTOR_SIZE
    heads = 255
    sectors_per_track = 63
    cylinders = max(1, total_sectors // (heads * sectors_per_track))
    cid = (cid_hex or secrets.token_hex(4)).lower()
    if not re.fullmatch(r"[0-9a-f]{8}", cid):
        raise ValueError(f"CID 必须为 8 位十六进制：{cid!r}")
    long_content_id = hashlib.sha256(f"{flat_filename}:{total_sectors}:{cid}".encode("ascii")).hexdigest()[:32]
    lines = [
        "# Disk DescriptorFile",
        "version=1",
        'encoding="UTF-8"',
        f"CID={cid}",
        "parentCID=ffffffff",
        'createType="monolithicFlat"',
        "",
        "# Extent description",
        f'RW {total_sectors} FLAT "{flat_filename}" 0',
        "",
        "# The Disk Data Base ",
        "#DDB",
        "",
        'ddb.adapterType = "lsilogic"',
        f'ddb.geometry.cylinders = "{cylinders}"',
        f'ddb.geometry.heads = "{heads}"',
        f'ddb.geometry.sectors = "{sectors_per_track}"',
        f'ddb.longContentID = "{long_content_id}"',
        'ddb.virtualHWVersion = "20"',
        "",
    ]
    return "\n".join(lines)


def create_marked_flat_disk(
    *,
    run_dir: Path,
    run_id: str,
    serial: str,
    disk_size_mib: int = DEFAULT_DISK_SIZE_MIB,
    vmdk_name: str = "efi-test-disk.vmdk",
    flat_name: str = "efi-test-disk-flat.vmdk",
    head_nonce: str | None = None,
    tail_nonce: str | None = None,
) -> dict[str, object]:
    """在 run_dir 下独占新建固定大小普通 raw 文件 + monolithicFlat 描述符，并写入且回读校验双哨兵。"""
    validate_run_id(run_id)
    validate_disk_serial(serial)
    if not isinstance(disk_size_mib, int) or disk_size_mib < MIN_DISK_SIZE_MIB:
        raise ValueError(f"disk_size_mib 必须是不小于 {MIN_DISK_SIZE_MIB} 的整数")
    disk_size_bytes = disk_size_mib * 1024 * 1024
    head_offset, tail_offset = sentinel_offsets(disk_size_bytes)

    flat_path = run_dir / flat_name
    vmdk_path = run_dir / vmdk_name
    if flat_path.exists() or flat_path.is_symlink():
        raise FileExistsError(f"目标虚拟盘 raw 文件已存在，拒绝覆盖：{flat_path}")
    if vmdk_path.exists() or vmdk_path.is_symlink():
        raise FileExistsError(f"目标 VMDK 描述符已存在，拒绝覆盖：{vmdk_path}")

    h_nonce = head_nonce or secrets.token_hex(16)
    t_nonce = tail_nonce or secrets.token_hex(16)
    head_block = build_sentinel_block(
        role="head",
        run_id=run_id,
        serial=serial,
        disk_size_bytes=disk_size_bytes,
        offset=head_offset,
        nonce=h_nonce,
    )
    tail_block = build_sentinel_block(
        role="tail",
        run_id=run_id,
        serial=serial,
        disk_size_bytes=disk_size_bytes,
        offset=tail_offset,
        nonce=t_nonce,
    )

    # 独占创建固定大小普通文件（O_CREAT | O_EXCL），杜绝覆盖或链接劫持
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(flat_path, flags, 0o600)
    try:
        os.ftruncate(fd, disk_size_bytes)
        os.lseek(fd, head_offset, os.SEEK_SET)
        os.write(fd, head_block)
        os.lseek(fd, tail_offset, os.SEEK_SET)
        os.write(fd, tail_block)
        os.fsync(fd)
    finally:
        os.close(fd)

    # 回读核验普通文件类型、精确字节数及头尾哨兵
    verify_marked_flat_disk(
        flat_path=flat_path,
        expected_run_id=run_id,
        expected_serial=serial,
        expected_disk_bytes=disk_size_bytes,
        expected_head_nonce=h_nonce,
        expected_tail_nonce=t_nonce,
    )

    descriptor_text = build_monolithic_flat_descriptor(
        flat_filename=flat_name,
        disk_size_bytes=disk_size_bytes,
    )
    with vmdk_path.open("xb") as df:
        df.write(descriptor_text.encode("utf-8"))
        df.flush()
        os.fsync(df.fileno())

    return {
        "vmdk": str(vmdk_path),
        "flat": str(flat_path),
        "flat_name": flat_name,
        "disk_size_bytes": disk_size_bytes,
        "disk_size_mib": disk_size_mib,
        "total_sectors": disk_size_bytes // SECTOR_SIZE,
        "head_offset": head_offset,
        "tail_offset": tail_offset,
        "head_nonce": h_nonce,
        "tail_nonce": t_nonce,
        "serial": serial,
        "head_sentinel_sha256": hashlib.sha256(head_block).hexdigest(),
        "tail_sentinel_sha256": hashlib.sha256(tail_block).hexdigest(),
        "vmdk_sha256": hashlib.sha256(descriptor_text.encode("utf-8")).hexdigest(),
    }


def verify_marked_flat_disk(
    *,
    flat_path: Path,
    expected_run_id: str,
    expected_serial: str,
    expected_disk_bytes: int,
    expected_head_nonce: str | None = None,
    expected_tail_nonce: str | None = None,
) -> dict[str, dict]:
    """核验新建虚拟盘普通文件大小及头尾两个独立哨兵。"""
    info = _assert_regular_no_symlink(flat_path)
    if info.st_size != int(expected_disk_bytes):
        raise ValueError(f"虚拟盘字节数不一致：{info.st_size} != {expected_disk_bytes}")
    head_offset, tail_offset = sentinel_offsets(expected_disk_bytes)
    with flat_path.open("rb") as fp:
        fp.seek(head_offset)
        raw_head = fp.read(SENTINEL_BYTES)
        fp.seek(tail_offset)
        raw_tail = fp.read(SENTINEL_BYTES)
    head_info = parse_and_verify_sentinel(
        raw_head,
        expected_role="head",
        expected_run_id=expected_run_id,
        expected_serial=expected_serial,
        expected_disk_bytes=expected_disk_bytes,
        expected_offset=head_offset,
        expected_nonce=expected_head_nonce,
    )
    tail_info = parse_and_verify_sentinel(
        raw_tail,
        expected_role="tail",
        expected_run_id=expected_run_id,
        expected_serial=expected_serial,
        expected_disk_bytes=expected_disk_bytes,
        expected_offset=tail_offset,
        expected_nonce=expected_tail_nonce,
    )
    return {"head": head_info, "tail": tail_info}


def build_stage_meta_data(stage: str, run_id: str, serial: str) -> str:
    """生成带阶段名、run-id 与序列号的 NoCloud meta-data。"""
    validate_run_id(run_id)
    validate_disk_serial(serial)
    if stage not in ("factory", "rescue"):
        raise ValueError(f"仅 ISO 启动阶段需要 meta-data：{stage!r}")
    return (
        f"instance-id: systraveler-efi-coldboot-{stage}-{run_id}\n"
        f"local-hostname: syst-cb-{stage}\n"
        f"disk-serial: {serial}\n"
    )


def build_stage_runner_shell(stage: str, run_id: str, script_name: str) -> str:
    """生成带一次锁、等待 CIDATA、校验 run-id、完成即关机的 POSIX shell 启动器。"""
    validate_run_id(run_id)
    if stage not in ("factory", "rescue"):
        raise ValueError(f"仅 ISO 启动阶段需要 runner 脚本：{stage!r}")
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.py", script_name):
        raise ValueError(f"脚本名不合法：{script_name!r}")
    lines = [
        "set -u",
        f"LOCK_DIR=/run/syst-cb-{stage}.lock",
        'if ! mkdir "$LOCK_DIR" 2>/dev/null; then',
        "  exit 0",
        "fi",
        "SERIAL=/dev/ttyS0",
        'if [ ! -c "$SERIAL" ]; then',
        "  SERIAL=/dev/console",
        "fi",
        f"LOG_FILE=/tmp/syst-cb-{stage}.log",
        "emit_line() {",
        '  printf \'%s\\n\' "$1" >> "$LOG_FILE" 2>/dev/null || true',
        '  if [ -c "$SERIAL" ]; then',
        '    printf \'%s\\n\' "$1" >> "$SERIAL" 2>/dev/null || true',
        "  fi",
        "}",
        "finish_poweroff() {",
        "  RC=$1",
        f'  emit_line "SYST_CB_EARLY_DONE stage={stage} rc=$RC"',
        "  if mountpoint -q /tmp/syst-cidata 2>/dev/null; then",
        "    umount /tmp/syst-cidata || true",
        "  fi",
        "  sync",
        "  poweroff -f || systemctl poweroff --no-block || true",
        '  exit "$RC"',
        "}",
        "trap 'finish_poweroff 1' HUP INT TERM",
        f'emit_line "SYST_CB_EARLY_BEGIN stage={stage} run={run_id}"',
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
        f'if [ ! -f "$CIDATA_MNT/{script_name}" ]; then',
        "  for d in /media/cidata /mnt/cidata /cdrom; do",
        f'    if [ -f "$d/{script_name}" ]; then',
        '      CIDATA_MNT="$d"',
        "      break",
        "    fi",
        "  done",
        "fi",
        f'if [ ! -f "$CIDATA_MNT/meta-data" ] || ! grep -qx "instance-id: systraveler-efi-coldboot-{stage}-{run_id}" "$CIDATA_MNT/meta-data"; then',
        '  emit_line "SYST_CB_EARLY_ABORT reason=run_id_mismatch"',
        "  finish_poweroff 3",
        "fi",
        f'if [ -f "$CIDATA_MNT/{script_name}" ]; then',
        f'  cp "$CIDATA_MNT/{script_name}" "/tmp/{script_name}"',
        '  cp "$CIDATA_MNT/meta-data" /tmp/syst-cb-meta-data',
        '  if [ -f "$CIDATA_MNT/syst.pyz" ]; then',
        '    cp "$CIDATA_MNT/syst.pyz" /tmp/syst.pyz',
        "  fi",
        '  if command -v timeout >/dev/null 2>&1; then',
        f'    timeout 300 python3 "/tmp/{script_name}" /tmp/syst-cb-meta-data /tmp/syst.pyz',
        "  else",
        f'    python3 "/tmp/{script_name}" /tmp/syst-cb-meta-data /tmp/syst.pyz',
        "  fi",
        "  RC=$?",
        '  finish_poweroff "$RC"',
        "fi",
        'emit_line "SYST_CB_EARLY_ABORT reason=cidata_payload_missing"',
        "finish_poweroff 2",
    ]
    return "\n".join(lines) + "\n"


def build_stage_user_data(stage: str, run_id: str, script_name: str) -> str:
    """生成禁止联网、禁止安装、通过 bootcmd 与 early-commands 共享一次锁执行的 user-data。"""
    runner_script = build_stage_runner_shell(stage, run_id, script_name)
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


def _render_template(template: str, values: dict[str, str]) -> str:
    """用固定占位符替换模板变量，避免多层 f-string 花括号与换行转义错误。"""
    out = template
    for key, val in values.items():
        out = out.replace(key, val)
    return out


_GUEST_GUARD_TEMPLATE = r'''
STAGE = __STAGE_REPR__
RUN_ID = __RUN_ID_REPR__
EXPECTED_SERIAL = __EXPECTED_SERIAL_REPR__
EXPECTED_DISK_BYTES = __EXPECTED_DISK_BYTES__
HEAD_OFFSET = __HEAD_OFFSET__
TAIL_OFFSET = __TAIL_OFFSET__
HEAD_NONCE = __HEAD_NONCE_REPR__
TAIL_NONCE = __TAIL_NONCE_REPR__
HEAD_MAGIC = __HEAD_MAGIC_REPR__
TAIL_MAGIC = __TAIL_MAGIC_REPR__
SENTINEL_BYTES = __SENTINEL_BYTES__
EFI_GOOD_VOL_ID = __EFI_GOOD_VOL_ID_REPR__
EFI_GOOD_UUID = __EFI_GOOD_UUID_REPR__
EFI_BAD_UUID = __EFI_BAD_UUID_REPR__
SERIAL_CANDIDATES = ("/dev/ttyS0", "/dev/console")
LOG_PATH = Path(f"/tmp/syst-cb-{STAGE}.log")


def emit(line):
    text = str(line).rstrip("\n") + "\n"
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
    safe_detail = str(detail).replace("\n", " ").replace("\r", " ")[:320]
    emit(f"SYST_CB_STEP stage={STAGE} step={step} status={status} rc={rc} detail={safe_detail}")


def find_tool(name):
    for base in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        candidate = Path(base) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def run_cmd(cmd, *, timeout=90, input_text=None):
    return subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        errors="replace",
        stdin=(subprocess.DEVNULL if input_text is None else None),
        timeout=timeout,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"},
    )


def verify_vmware_env():
    """仅允许在 VMware 虚拟机内执行，防止误在物理机或非 VMware 环境操作磁盘。"""
    markers = []
    for p in (
        Path("/sys/class/dmi/id/sys_vendor"),
        Path("/sys/class/dmi/id/product_name"),
        Path("/sys/class/dmi/id/bios_vendor"),
    ):
        try:
            if p.is_file():
                markers.append(p.read_text(encoding="utf-8", errors="replace").strip())
        except OSError:
            continue
    joined = " ".join(markers).lower()
    if "vmware" not in joined:
        raise RuntimeError(f"refuse_non_vmware_env:{joined!r}")
    return joined


def verify_meta_run_id(meta_path):
    """核验 CIDATA meta-data 中携带的 stage 与 run-id。"""
    meta = Path(meta_path)
    if not meta.is_file():
        raise RuntimeError(f"missing_meta_data:{meta}")
    content = meta.read_text(encoding="utf-8", errors="replace").splitlines()
    expected = f"instance-id: systraveler-efi-coldboot-{STAGE}-{RUN_ID}"
    if expected not in content:
        raise RuntimeError(f"run_id_mismatch:{expected}")
    expected_sn_line = f"disk-serial: {EXPECTED_SERIAL}"
    if expected_sn_line not in content:
        raise RuntimeError(f"meta_serial_mismatch:{expected_sn_line}")


def canonical_sentinel_digest(payload):
    body = {k: v for k, v in payload.items() if k != "sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def verify_sentinel_block(raw_block, role, offset, nonce):
    if len(raw_block) != SENTINEL_BYTES:
        raise RuntimeError(f"{role}_sentinel_bad_len:{len(raw_block)}")
    text = raw_block.split(b"\x00", 1)[0].decode("ascii", errors="strict").strip()
    if not text:
        raise RuntimeError(f"{role}_sentinel_empty")
    payload = json.loads(text)
    expected_magic = HEAD_MAGIC if role == "head" else TAIL_MAGIC
    if (
        payload.get("magic") != expected_magic
        or payload.get("role") != role
        or payload.get("run_id") != RUN_ID
        or payload.get("serial") != EXPECTED_SERIAL
        or payload.get("disk_bytes") != EXPECTED_DISK_BYTES
        or payload.get("offset") != offset
        or payload.get("nonce") != nonce
        or payload.get("sha256") != canonical_sentinel_digest(payload)
    ):
        raise RuntimeError(f"{role}_sentinel_mismatch:{payload.get('run_id')}:{payload.get('serial')}")
    return payload


def list_candidate_disks():
    """枚举非 loop/sr/ram/zram/dm 虚拟块磁盘，并读取容量与设备序列号。"""
    sys_block = Path("/sys/block")
    if not sys_block.is_dir():
        raise RuntimeError("missing_sys_block")
    disks = []
    for entry in sorted(sys_block.iterdir()):
        name = entry.name
        if name.startswith(("loop", "sr", "ram", "zram", "dm-", "fd")):
            continue
        dev_path = Path("/dev") / name
        if not dev_path.exists():
            continue
        st = os.lstat(dev_path)
        if not stat.S_ISBLK(st.st_mode):
            continue
        size_sectors = int((entry / "size").read_text(encoding="utf-8").strip())
        byte_size = size_sectors * 512
        dev_serial = ""
        for sp in (entry / "device" / "serial", entry / "serial"):
            try:
                if sp.is_file():
                    dev_serial = sp.read_text(encoding="utf-8", errors="replace").strip()
                    if dev_serial:
                        break
            except OSError:
                pass
        disks.append({
            "name": name,
            "path": str(dev_path),
            "size_bytes": byte_size,
            "dev_serial": dev_serial,
        })
    return disks


def verify_disk_sentinels(dev_path):
    """以只读方式核验目标磁盘的头尾双哨兵，未标记磁盘一律拒绝操作。"""
    with open(dev_path, "rb") as fp:
        fp.seek(HEAD_OFFSET)
        raw_head = fp.read(SENTINEL_BYTES)
        fp.seek(TAIL_OFFSET)
        raw_tail = fp.read(SENTINEL_BYTES)
    head_info = verify_sentinel_block(raw_head, "head", HEAD_OFFSET, HEAD_NONCE)
    tail_info = verify_sentinel_block(raw_tail, "tail", TAIL_OFFSET, TAIL_NONCE)
    return head_info, tail_info


def select_verified_unique_disk():
    """严格要求仅存在唯一虚拟磁盘，且容量与头尾双哨兵全部匹配。"""
    disks = list_candidate_disks()
    if len(disks) != 1:
        raise RuntimeError(f"refuse_non_unique_disks:count={len(disks)} names={[d['name'] for d in disks]}")
    disk = disks[0]
    if disk["size_bytes"] != EXPECTED_DISK_BYTES:
        raise RuntimeError(f"refuse_size_mismatch:{disk['size_bytes']}!={EXPECTED_DISK_BYTES}")
    verify_disk_sentinels(disk["path"])
    return disk


def read_blkid_value(dev_path, field):
    blkid = find_tool("blkid")
    if not blkid:
        return ""
    res = run_cmd([blkid, "-s", field, "-o", "value", dev_path])
    return res.stdout.strip() if res.returncode == 0 else ""


def partition_node(disk_path, number):
    if disk_path[-1].isdigit():
        return f"{disk_path}p{number}"
    return f"{disk_path}{number}"
'''


def _shared_guest_guard_code(
    *,
    stage: str,
    run_id: str,
    serial: str,
    disk_size_bytes: int,
    head_offset: int,
    tail_offset: int,
    head_nonce: str,
    tail_nonce: str,
) -> str:
    """生成客机端共享的安全守卫代码：VMware 环境、run-id、唯一虚拟盘、容量、序列号与双哨兵校验。"""
    return _render_template(
        _GUEST_GUARD_TEMPLATE,
        {
            "__STAGE_REPR__": repr(stage),
            "__RUN_ID_REPR__": repr(run_id),
            "__EXPECTED_SERIAL_REPR__": repr(serial),
            "__EXPECTED_DISK_BYTES__": str(int(disk_size_bytes)),
            "__HEAD_OFFSET__": str(int(head_offset)),
            "__TAIL_OFFSET__": str(int(tail_offset)),
            "__HEAD_NONCE_REPR__": repr(head_nonce),
            "__TAIL_NONCE_REPR__": repr(tail_nonce),
            "__HEAD_MAGIC_REPR__": repr(HEAD_SENTINEL_MAGIC),
            "__TAIL_MAGIC_REPR__": repr(TAIL_SENTINEL_MAGIC),
            "__SENTINEL_BYTES__": str(SENTINEL_BYTES),
            "__EFI_GOOD_VOL_ID_REPR__": repr(EFI_GOOD_VOL_ID),
            "__EFI_GOOD_UUID_REPR__": repr(EFI_GOOD_UUID),
            "__EFI_BAD_UUID_REPR__": repr(EFI_BAD_UUID),
        },
    )


_FACTORY_SCRIPT_TEMPLATE = r'''#!/usr/bin/env python3
"""SysTraveler UEFI 冷启动验收 Stage 1 (factory)：构造真实可启动最小 Linux 测试系统。"""
import ctypes
import ctypes.util
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import traceback
__GUARD_CODE__

ELF_MAGIC = b"\x7fELF"
MODULE_SIG_MARKER = b"~Module signature appended~\n"
COMPRESSED_MOD_SUFFIXES = (".ko.zst", ".ko.xz", ".ko.gz")
CRITICAL_CHECK_MODULES = ("ahci", "sd_mod", "ext4", "nls_cp437", "nls_iso8859_1", "fat", "vfat")

# 需要按依赖顺序收集的内核模块（核心存储与文件系统 + 常见 VMware 虚拟控制器兜底）
CORE_MODULES = ("ahci", "sd_mod", "ext4", "vfat")
REQUIRED_MODULES = (
    "scsi_mod",
    "sd_mod",
    "libata",
    "libahci",
    "ahci",
    "mbcache",
    "jbd2",
    "crc16",
    "crc32c_generic",
    "ext4",
    "nls_cp437",
    "nls_iso8859_1",
    "fat",
    "vfat",
)
OPTIONAL_MODULES = (
    "ata_piix",
    "mptbase",
    "mptscsih",
    "mptspi",
    "vmw_pvscsi",
    "nls_ascii",
)

MODULE_META_FILES = (
    "modules.dep",
    "modules.dep.bin",
    "modules.alias",
    "modules.alias.bin",
    "modules.symbols",
    "modules.symbols.bin",
    "modules.softdep",
    "modules.builtin",
    "modules.builtin.modinfo",
    "modules.order",
)

# 真实根文件系统 /sbin/init：broken 与 repaired 阶段执行完全相同的逻辑，绝不按阶段伪造结果或虚假登录提示。
# 注意：必须使用 r""" 保留 shell 内 printf/tr 的字面 \n 转义，避免生成 factory.py 时被提前解析为真实换行。
MINIMAL_ROOT_INIT = r"""#!/bin/sh
export PATH=/usr/sbin:/sbin:/usr/bin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /run /tmp /dev/pts /boot/efi
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t devpts devpts /dev/pts 2>/dev/null || true

SER=/dev/ttyS0
if [ ! -c "$SER" ]; then
  SER=/dev/console
fi
say() {
  printf '%s\n' "$1" > "$SER" 2>/dev/null || true
}

poweroff_safe() {
  sync
  if command -v poweroff >/dev/null 2>&1; then
    poweroff -f 2>/dev/null || true
  fi
  if [ -w /proc/sysrq-trigger ]; then
    echo o > /proc/sysrq-trigger 2>/dev/null || true
  fi
  sleep 3
  exit "${1:-0}"
}

say "SYST_COLDBOOT_INIT_BEGIN"
# 核验 proc / sysfs / devtmpfs 挂载状态
for mp_spec in proc:/proc sysfs:/sys devtmpfs:/dev; do
  fs_type=${mp_spec%%:*}
  mp_dir=${mp_spec#*:}
  if awk -v m="$mp_dir" '$2 == m {found=1} END {exit !found}' /proc/mounts 2>/dev/null; then
    say "SYST_COLDBOOT_FS_CHECK mount=$mp_dir fstype=$fs_type status=OK"
  else
    say "SYST_COLDBOOT_FS_CHECK mount=$mp_dir fstype=$fs_type status=MISSING"
  fi
done

# 查找绝对路径 insmod，逐个补载尚未载入的原始 ELF 模块并输出每个模块结果
INSMOD_BIN=""
for cand in /sbin/insmod /usr/sbin/insmod /bin/insmod; do
  if [ -x "$cand" ]; then
    INSMOD_BIN="$cand"
    break
  fi
done
if [ -z "$INSMOD_BIN" ]; then
  INSMOD_BIN=$(command -v insmod 2>/dev/null || true)
fi
ROOT_MOD_LOADED=0
ROOT_MOD_FAILED=0
ROOT_MOD_SKIPPED=0
if [ -f /etc/coldboot-modules.list ] && [ -n "$INSMOD_BIN" ]; then
  say "SYST_COLDBOOT_ROOT_INSMOD bin=$INSMOD_BIN"
  while IFS= read -r mod_rel; do
    [ -z "$mod_rel" ] && continue
    mod_abs="/$mod_rel"
    mod_base=${mod_abs##*/}
    mod_name=${mod_base%.ko}
    mod_name=$(printf '%s' "$mod_name" | tr '-' '_')
    if [ -d "/sys/module/$mod_name" ]; then
      ROOT_MOD_SKIPPED=$((ROOT_MOD_SKIPPED + 1))
      say "SYST_COLDBOOT_ROOT_MOD mod=$mod_abs rc=0 status=ALREADY"
      continue
    fi
    if [ ! -f "$mod_abs" ]; then
      ROOT_MOD_FAILED=$((ROOT_MOD_FAILED + 1))
      say "SYST_COLDBOOT_ROOT_MOD mod=$mod_abs rc=127 status=MISSING"
      continue
    fi
    MOD_ERR=$("$INSMOD_BIN" "$mod_abs" 2>&1)
    MOD_RC=$?
    MOD_ERR_FLAT=$(printf '%s' "$MOD_ERR" | tr '\n' ' ')
    if [ "$MOD_RC" -eq 0 ]; then
      ROOT_MOD_LOADED=$((ROOT_MOD_LOADED + 1))
      say "SYST_COLDBOOT_ROOT_MOD mod=$mod_abs rc=0 status=OK"
    elif [ -d "/sys/module/$mod_name" ]; then
      ROOT_MOD_SKIPPED=$((ROOT_MOD_SKIPPED + 1))
      say "SYST_COLDBOOT_ROOT_MOD mod=$mod_abs rc=$MOD_RC status=ALREADY err=$MOD_ERR_FLAT"
    else
      ROOT_MOD_FAILED=$((ROOT_MOD_FAILED + 1))
      say "SYST_COLDBOOT_ROOT_MOD mod=$mod_abs rc=$MOD_RC status=FAIL err=$MOD_ERR_FLAT"
    fi
  done < /etc/coldboot-modules.list
  say "SYST_COLDBOOT_ROOT_MODULES loaded=$ROOT_MOD_LOADED failed=$ROOT_MOD_FAILED skipped=$ROOT_MOD_SKIPPED"
fi
for req_mod in ahci sd_mod nls_cp437 nls_iso8859_1 fat vfat; do
  if [ -d "/sys/module/$req_mod" ]; then
    say "SYST_COLDBOOT_ROOT_MOD_CHECK name=$req_mod present=yes"
  else
    say "SYST_COLDBOOT_ROOT_MOD_CHECK name=$req_mod present=no"
  fi
done

if [ -f /etc/fstab ]; then
  EFI_LINE=$(grep -E '[[:space:]]/boot/efi[[:space:]]' /etc/fstab 2>/dev/null | head -n 1 || true)
  say "SYST_COLDBOOT_FSTAB_EFI=$EFI_LINE"
fi

# 等待块设备节点就绪（最多 15 秒，避免异步枚举竞争导致误判或挂死）
WAIT_I=0
while [ "$WAIT_I" -lt 15 ]; do
  if [ -n "$(blkid -o device 2>/dev/null || true)" ]; then
    break
  fi
  sleep 1
  WAIT_I=$((WAIT_I + 1))
done

say "SYST_COLDBOOT_INIT_STEP mount_a_begin"
mount -a > /tmp/mount-a.out 2>&1
MOUNT_A_RC=$?
say "SYST_COLDBOOT_MOUNT_A_RC=$MOUNT_A_RC"
if [ "$MOUNT_A_RC" -ne 0 ]; then
  say "SYST_COLDBOOT_MOUNT_A_ERR=$(tr '\n' ' ' < /tmp/mount-a.out 2>/dev/null || true)"
fi

FINDMNT_RC=1
EFI_SRC=""
EFI_FSTYPE=""
EFI_FINDMNT_UUID=""
EXPECTED_EFI_UUID="C707-7420"
if command -v findmnt >/dev/null 2>&1; then
  # 禁止在命令替换中使用 || true，否则 FINDMNT_RC 恒为 0
  FINDMNT_LINE=$(findmnt -n -o SOURCE,FSTYPE,UUID /boot/efi 2>/dev/null)
  FINDMNT_RC=$?
  say "SYST_COLDBOOT_FINDMNT_RC=$FINDMNT_RC"
  say "SYST_COLDBOOT_FINDMNT_EFI=$FINDMNT_LINE"
  if [ "$FINDMNT_RC" -eq 0 ] && [ -n "$FINDMNT_LINE" ]; then
    EFI_SRC=$(printf '%s\n' "$FINDMNT_LINE" | awk '{print $1; exit}')
    EFI_FSTYPE=$(printf '%s\n' "$FINDMNT_LINE" | awk '{print $2; exit}')
    EFI_FINDMNT_UUID=$(printf '%s\n' "$FINDMNT_LINE" | awk '{print $3; exit}')
  fi
fi

if [ -z "$EFI_SRC" ]; then
  EFI_SRC=$(awk '$2 == "/boot/efi" {print $1; exit}' /proc/mounts 2>/dev/null || true)
  EFI_FSTYPE=$(awk '$2 == "/boot/efi" {print $3; exit}' /proc/mounts 2>/dev/null || true)
fi

EFI_UUID=""
if [ -n "$EFI_SRC" ] && command -v blkid >/dev/null 2>&1; then
  EFI_UUID=$(blkid -s UUID -o value "$EFI_SRC" 2>/dev/null || true)
fi
EFI_UUID_UPPER=$(printf '%s' "$EFI_UUID" | tr 'a-f' 'A-F')
EFI_FINDMNT_UUID_UPPER=$(printf '%s' "$EFI_FINDMNT_UUID" | tr 'a-f' 'A-F')
EXPECTED_EFI_UUID_UPPER=$(printf '%s' "$EXPECTED_EFI_UUID" | tr 'a-f' 'A-F')
say "SYST_COLDBOOT_BLKID_EFI_UUID=$EFI_UUID_UPPER"
say "SYST_COLDBOOT_EXPECTED_EFI_UUID=$EXPECTED_EFI_UUID_UPPER"

if [ -n "$EFI_SRC" ]; then
  say "SYST_COLDBOOT_EFI_MOUNTED=yes src=$EFI_SRC fstype=$EFI_FSTYPE uuid=$EFI_UUID_UPPER findmnt_uuid=$EFI_FINDMNT_UUID_UPPER"
else
  say "SYST_COLDBOOT_EFI_MOUNTED=no"
fi

FINDMNT_UUID_OK=1
if [ -n "$EFI_FINDMNT_UUID_UPPER" ] && [ "$EFI_FINDMNT_UUID_UPPER" != "$EXPECTED_EFI_UUID_UPPER" ]; then
  FINDMNT_UUID_OK=0
fi

if [ "$MOUNT_A_RC" -eq 0 ] && [ "$FINDMNT_RC" -eq 0 ] && [ -n "$EFI_SRC" ] && [ "$EFI_FSTYPE" = "vfat" ] && [ -n "$EFI_UUID_UPPER" ] && [ "$EFI_UUID_UPPER" = "$EXPECTED_EFI_UUID_UPPER" ] && [ "$FINDMNT_UUID_OK" -eq 1 ]; then
  say "SYST_COLDBOOT_REAL_MOUNT_VERIFIED target=/boot/efi src=$EFI_SRC fstype=$EFI_FSTYPE uuid=$EFI_UUID_UPPER"
  say "SYST_COLDBOOT_BOOT_RESULT status=PASS mount_a_rc=0 findmnt_rc=0 efi_uuid=$EFI_UUID_UPPER"
  poweroff_safe 0
else
  say "SYST_COLDBOOT_BOOT_RESULT status=FAIL mount_a_rc=$MOUNT_A_RC findmnt_rc=$FINDMNT_RC efi_uuid=$EFI_UUID_UPPER expected_efi_uuid=$EXPECTED_EFI_UUID_UPPER findmnt_uuid=$EFI_FINDMNT_UUID_UPPER"
  poweroff_safe 1
fi
"""

# 注意：必须使用 r""" 保留 shell 内 printf 的字面 \n 转义。
INITRAMFS_INIT_TEMPLATE = r"""#!/bin/sh
export PATH=/usr/sbin:/sbin:/usr/bin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /newroot /run /tmp /dev/pts
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true

SER=/dev/ttyS0
if [ ! -c "$SER" ]; then
  SER=/dev/console
fi
say() {
  printf '%s\n' "$1" > "$SER" 2>/dev/null || true
}

poweroff_safe() {
  sync
  if command -v poweroff >/dev/null 2>&1; then
    poweroff -f 2>/dev/null || true
  fi
  if [ -w /proc/sysrq-trigger ]; then
    echo o > /proc/sysrq-trigger 2>/dev/null || true
  fi
  sleep 3
  exit "${1:-1}"
}

say "SYST_COLDBOOT_INITRAMFS_BEGIN"
# 显式核验 proc / sysfs / devtmpfs 挂载状态（防止因虚拟文件系统缺失导致找不到设备或分区）
for mp_spec in proc:/proc sysfs:/sys devtmpfs:/dev; do
  fs_type=${mp_spec%%:*}
  mp_dir=${mp_spec#*:}
  if awk -v m="$mp_dir" '$2 == m {found=1} END {exit !found}' /proc/mounts 2>/dev/null; then
    say "SYST_COLDBOOT_INITRAMFS_FS mount=$mp_dir fstype=$fs_type status=OK"
  else
    mount -t "$fs_type" "$fs_type" "$mp_dir" > /tmp/mount-fs.err 2>&1
    FS_RC=$?
    FS_ERR=$(tr '\n' ' ' < /tmp/mount-fs.err 2>/dev/null || true)
    say "SYST_COLDBOOT_INITRAMFS_FS mount=$mp_dir fstype=$fs_type rc=$FS_RC err=$FS_ERR"
  fi
done

# 仅使用绝对路径 insmod 按 modprobe 依赖顺序载入原始 ELF .ko 模块
INSMOD_BIN=""
for cand in /sbin/insmod /usr/sbin/insmod /bin/insmod; do
  if [ -x "$cand" ]; then
    INSMOD_BIN="$cand"
    break
  fi
done
if [ -z "$INSMOD_BIN" ]; then
  INSMOD_BIN=$(command -v insmod 2>/dev/null || true)
fi

LOADED=0
FAILED=0
SKIPPED=0
if [ -f /etc/coldboot-modules.list ] && [ -n "$INSMOD_BIN" ]; then
  say "SYST_COLDBOOT_INITRAMFS_INSMOD bin=$INSMOD_BIN"
  while IFS= read -r mod_rel; do
    [ -z "$mod_rel" ] && continue
    mod_abs="/$mod_rel"
    mod_base=${mod_abs##*/}
    mod_name=${mod_base%.ko}
    mod_name=$(printf '%s' "$mod_name" | tr '-' '_')
    if [ ! -f "$mod_abs" ]; then
      FAILED=$((FAILED + 1))
      say "SYST_COLDBOOT_INITRAMFS_MOD mod=$mod_abs rc=127 status=MISSING"
      continue
    fi
    if [ -d "/sys/module/$mod_name" ]; then
      SKIPPED=$((SKIPPED + 1))
      say "SYST_COLDBOOT_INITRAMFS_MOD mod=$mod_abs rc=0 status=ALREADY"
      continue
    fi
    MOD_ERR=$("$INSMOD_BIN" "$mod_abs" 2>&1)
    MOD_RC=$?
    MOD_ERR_FLAT=$(printf '%s' "$MOD_ERR" | tr '\n' ' ')
    if [ "$MOD_RC" -eq 0 ]; then
      LOADED=$((LOADED + 1))
      say "SYST_COLDBOOT_INITRAMFS_MOD mod=$mod_abs rc=0 status=OK"
    elif [ -d "/sys/module/$mod_name" ]; then
      SKIPPED=$((SKIPPED + 1))
      say "SYST_COLDBOOT_INITRAMFS_MOD mod=$mod_abs rc=$MOD_RC status=ALREADY err=$MOD_ERR_FLAT"
    else
      FAILED=$((FAILED + 1))
      say "SYST_COLDBOOT_INITRAMFS_MOD mod=$mod_abs rc=$MOD_RC status=FAIL err=$MOD_ERR_FLAT"
    fi
  done < /etc/coldboot-modules.list
  say "SYST_COLDBOOT_INITRAMFS_MODULES loaded=$LOADED failed=$FAILED skipped=$SKIPPED"
else
  say "SYST_COLDBOOT_INITRAMFS_MODULES loaded=0 failed=0 skipped=0 note=no_list_or_insmod"
fi

# 主动校验 ahci/sd_mod、ext4 与 vfat/nls 核心模块状态
for req_mod in ahci sd_mod ext4 nls_cp437 nls_iso8859_1 fat vfat; do
  if [ -d "/sys/module/$req_mod" ]; then
    say "SYST_COLDBOOT_MODULE_CHECK name=$req_mod present=yes"
  else
    say "SYST_COLDBOOT_MODULE_CHECK name=$req_mod present=no"
  fi
done

# 优先使用 util-linux 绝对路径 findfs/blkid -U 按精确 UUID 定位根分区（最多等待 25 秒超时关机）
FINDFS_BIN=""
for cand in /sbin/findfs /usr/sbin/findfs /bin/findfs; do
  if [ -x "$cand" ]; then
    FINDFS_BIN="$cand"
    break
  fi
done
BLKID_BIN=""
for cand in /sbin/blkid /usr/sbin/blkid /bin/blkid; do
  if [ -x "$cand" ]; then
    BLKID_BIN="$cand"
    break
  fi
done
ROOT_UUID="__ROOT_UUID__"
ROOT_DEV=""
I=0
while [ "$I" -lt 25 ]; do
  if [ -x /sbin/mdev ] && [ "$I" -eq 0 ]; then
    /sbin/mdev -s 2>/dev/null || true
  fi
  if [ -n "$FINDFS_BIN" ]; then
    ROOT_DEV=$("$FINDFS_BIN" "UUID=$ROOT_UUID" 2>/dev/null || true)
  fi
  if [ -z "$ROOT_DEV" ] && [ -n "$BLKID_BIN" ]; then
    ROOT_DEV=$("$BLKID_BIN" -U "$ROOT_UUID" 2>/dev/null || true)
  fi
  if [ -n "$ROOT_DEV" ] && [ -b "$ROOT_DEV" ]; then
    break
  fi
  if [ "$((I % 5))" -eq 0 ]; then
    if [ -x /sbin/mdev ]; then
      /sbin/mdev -s 2>/dev/null || true
    fi
    say "SYST_COLDBOOT_INITRAMFS_WAIT iter=$I uuid=$ROOT_UUID"
  fi
  sleep 1
  I=$((I + 1))
done

if [ -z "$ROOT_DEV" ] || [ ! -b "$ROOT_DEV" ]; then
  if [ -f /proc/partitions ]; then
    say "SYST_COLDBOOT_INITRAMFS_PARTITIONS $(tr '\n' ';' < /proc/partitions 2>/dev/null || true)"
  fi
  if [ -n "$BLKID_BIN" ]; then
    say "SYST_COLDBOOT_INITRAMFS_BLKID $("$BLKID_BIN" 2>&1 | tr '\n' ';' || true)"
  fi
  say "SYST_COLDBOOT_INITRAMFS_DEVS $(ls -1 /dev/sd* /dev/nvme* /dev/vd* 2>/dev/null | tr '\n' ' ' || true)"
  say "SYST_COLDBOOT_INITRAMFS_FAIL reason=root_uuid_timeout uuid=$ROOT_UUID"
  poweroff_safe 1
fi

say "SYST_COLDBOOT_INITRAMFS_ROOT dev=$ROOT_DEV uuid=$ROOT_UUID"
if ! mount -t ext4 -o rw "$ROOT_DEV" /newroot; then
  say "SYST_COLDBOOT_INITRAMFS_FAIL reason=root_mount_failed dev=$ROOT_DEV"
  poweroff_safe 1
fi

if [ ! -x /newroot/sbin/init ]; then
  say "SYST_COLDBOOT_INITRAMFS_FAIL reason=missing_sbin_init"
  poweroff_safe 1
fi

mkdir -p /newroot/dev /newroot/proc /newroot/sys
mount --move /dev /newroot/dev 2>/dev/null || umount /dev 2>/dev/null || true
mount --move /proc /newroot/proc 2>/dev/null || umount /proc 2>/dev/null || true
mount --move /sys /newroot/sys 2>/dev/null || umount /sys 2>/dev/null || true
say "SYST_COLDBOOT_INITRAMFS_SWITCH_ROOT"
exec switch_root /newroot /sbin/init
say "SYST_COLDBOOT_INITRAMFS_FAIL reason=switch_root_returned"
poweroff_safe 1
"""


def build_initramfs_init(root_uuid):
    """生成支持 kmod/insmod(zst)、util-linux findfs/blkid -U 与超时关机的 initramfs /init。"""
    return INITRAMFS_INIT_TEMPLATE.replace("__ROOT_UUID__", str(root_uuid))


def _parse_ldd_paths(ldd_stdout):
    """从 `ldd` 输出中提取所有真实存在的动态库绝对路径（含动态链接器）。"""
    paths = []
    seen = set()
    for raw in (ldd_stdout or "").splitlines():
        line = raw.strip()
        if not line or "not found" in line:
            continue
        candidate = ""
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip()
            if rhs.startswith("/"):
                candidate = rhs.split()[0]
        elif line.startswith("/"):
            candidate = line.split()[0]
        if candidate and candidate.startswith("/") and candidate not in seen:
            seen.add(candidate)
            paths.append(candidate)
    return paths


def _parse_ldd_missing(ldd_stdout):
    """从 `ldd` 输出中提取所有 `not found` 缺失动态库条目。"""
    missing = []
    for raw in (ldd_stdout or "").splitlines():
        line = raw.strip()
        if "not found" in line:
            missing.append(line)
    return missing


def check_busybox_applets(busybox_path, *, run_fn=None):
    """探测 busybox 可用 applet 集合，避免链接不存在或冲突的命令。"""
    runner = run_fn or run_cmd
    res = runner([str(busybox_path), "--list"])
    if res.returncode != 0:
        return set()
    return {line.strip() for line in (res.stdout or "").splitlines() if line.strip()}


def raw_module_rel_path(mpath):
    """将模块路径规范化为不含前导 `/` 且不带压缩后缀的原始 `.ko` 相对路径。"""
    rel = str(mpath).lstrip("/").replace("\\", "/")
    for suf in COMPRESSED_MOD_SUFFIXES:
        if rel.endswith(suf):
            return rel[: -len(suf)] + ".ko"
    return rel


def module_base_name(mpath):
    """提取规范化模块名（小写、`-` 转 `_`、去 `.ko*` 后缀）。"""
    name = Path(str(mpath)).name
    for suf in COMPRESSED_MOD_SUFFIXES + (".ko",):
        if name.endswith(suf):
            name = name[: -len(suf)]
            break
    return name.lower().replace("-", "_")


def verify_elf_module_bytes(data, source_name=""):
    """校验解压后的原始内核模块字节为合法 ELF，并检测模块签名标记（不修改任何字节）。"""
    if not isinstance(data, (bytes, bytearray)):
        raise RuntimeError(f"invalid_module_data_type:{source_name}")
    raw = bytes(data)
    if len(raw) < 64 or raw[:4] != ELF_MAGIC:
        raise RuntimeError(
            f"invalid_elf_header_magic:{source_name}:len={len(raw)}:magic={raw[:4]!r}"
        )
    has_sig = raw.endswith(MODULE_SIG_MARKER) or (MODULE_SIG_MARKER in raw[-2048:])
    return {"size": len(raw), "has_signature": bool(has_sig)}


def _load_libzstd():
    """加载宿主 Live 系统中的 libzstd 共享库（用于 ctypes 离线解压 `.ko.zst`）。"""
    candidates = []
    found = ctypes.util.find_library("zstd")
    if found:
        candidates.append(found)
    candidates.extend([
        "libzstd.so.1",
        "libzstd.so",
        "/lib/x86_64-linux-gnu/libzstd.so.1",
        "/usr/lib/x86_64-linux-gnu/libzstd.so.1",
        "/lib64/libzstd.so.1",
        "/usr/lib64/libzstd.so.1",
    ])
    seen = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            return ctypes.CDLL(cand)
        except OSError:
            continue
    return None


class _ZstdInBuffer(ctypes.Structure):
    _fields_ = [
        ("src", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
    ]


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = [
        ("dst", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
    ]


def _decompress_zstd_via_ctypes(raw_data):
    """通过 ctypes 调用 libzstd（支持已知帧大小与流式未知大小帧）解压 zstd 数据。"""
    lib = _load_libzstd()
    if lib is None:
        raise RuntimeError("libzstd_not_available")

    max_out = 256 * 1024 * 1024
    # 1. 优先尝试 ZSTD_getFrameContentSize + ZSTD_decompress（单帧已知长度）
    try:
        lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
        lib.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
        lib.ZSTD_decompress.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        lib.ZSTD_isError.restype = ctypes.c_uint

        content_size = int(lib.ZSTD_getFrameContentSize(raw_data, len(raw_data)))
        # ZSTD_CONTENTSIZE_UNKNOWN = -1 (0xffffffffffffffff), ERROR = -2 (0xfffffffffffffffe)
        if 0 < content_size <= max_out:
            out_buf = ctypes.create_string_buffer(content_size)
            ret = int(lib.ZSTD_decompress(out_buf, content_size, raw_data, len(raw_data)))
            if not lib.ZSTD_isError(ret):
                return out_buf.raw[:ret]
    except AttributeError:
        pass

    # 2. 流式兜底：ZSTD_createDStream / ZSTD_initDStream / ZSTD_decompressStream
    lib.ZSTD_createDStream.argtypes = []
    lib.ZSTD_createDStream.restype = ctypes.c_void_p
    lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_initDStream.restype = ctypes.c_size_t
    lib.ZSTD_decompressStream.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ZstdOutBuffer),
        ctypes.POINTER(_ZstdInBuffer),
    ]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_freeDStream.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_isError.restype = ctypes.c_uint

    dstream = lib.ZSTD_createDStream()
    if not dstream:
        raise RuntimeError("zstd_create_dstream_failed")
    try:
        init_ret = int(lib.ZSTD_initDStream(dstream))
        if lib.ZSTD_isError(init_ret):
            raise RuntimeError(f"zstd_init_dstream_failed:{init_ret}")
        src_buf = ctypes.create_string_buffer(raw_data, len(raw_data))
        in_buf = _ZstdInBuffer(ctypes.cast(src_buf, ctypes.c_void_p), len(raw_data), 0)
        chunk_size = 131072
        out_chunk = ctypes.create_string_buffer(chunk_size)
        chunks = []
        total = 0
        last_ret = 1
        stalled = 0
        while in_buf.pos < in_buf.size or last_ret > 0:
            prev_pos = in_buf.pos
            out_buf = _ZstdOutBuffer(ctypes.cast(out_chunk, ctypes.c_void_p), chunk_size, 0)
            ret = int(lib.ZSTD_decompressStream(dstream, ctypes.byref(out_buf), ctypes.byref(in_buf)))
            if lib.ZSTD_isError(ret):
                raise RuntimeError(f"zstd_decompress_stream_failed:{ret}")
            if out_buf.pos > 0:
                chunks.append(out_chunk.raw[: out_buf.pos])
                total += out_buf.pos
                if total > max_out:
                    raise RuntimeError(f"zstd_output_too_large:{total}")
            if in_buf.pos == prev_pos and out_buf.pos == 0:
                stalled += 1
                if stalled > 4:
                    raise RuntimeError(f"zstd_decompress_stalled:{ret}")
            else:
                stalled = 0
            last_ret = ret
            if ret == 0 and in_buf.pos < in_buf.size:
                # 后续可能还有拼接帧
                init_ret = int(lib.ZSTD_initDStream(dstream))
                if lib.ZSTD_isError(init_ret):
                    break
                last_ret = 1
        return b"".join(chunks)
    finally:
        lib.ZSTD_freeDStream(dstream)


def _decompress_via_tool(cmd_candidates, src_path, *, run_bytes_fn=None):
    """依次尝试外部压缩工具将模块解压到 stdout（保留原始字节与模块签名）。"""
    errors = []
    for cmd in cmd_candidates:
        tool_bin = find_tool(cmd[0])
        if not tool_bin:
            continue
        full_cmd = [tool_bin] + list(cmd[1:]) + [str(src_path)]
        try:
            if run_bytes_fn is not None:
                res = run_bytes_fn(full_cmd)
            else:
                res = subprocess.run(
                    full_cmd,
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    timeout=60,
                    env={"LC_ALL": "C", "PATH": "/usr/sbin:/sbin:/usr/bin:/bin"},
                )
            if res.returncode == 0 and res.stdout:
                return res.stdout, cmd[0]
            err_txt = (res.stderr or b"").decode("utf-8", errors="replace").strip()[:120]
            errors.append(f"{cmd[0]}:rc={res.returncode}:{err_txt}")
        except Exception as exc:
            errors.append(f"{cmd[0]}:{exc!r}")
    return None, ";".join(errors)


def decompress_kernel_module(src_path, *, zstd_ctypes_fn=None, tool_runner=None):
    """离线解压单个内核模块为原始 ELF `.ko` 字节，严禁修改内容以保持模块签名。"""
    src = Path(src_path)
    if not src.is_file():
        raise RuntimeError(f"module_file_missing:{src}")
    name_low = src.name.lower()
    raw = src.read_bytes()
    method = "raw"

    if name_low.endswith(".ko"):
        decoded = raw
    elif name_low.endswith(".ko.gz"):
        try:
            decoded = gzip.decompress(raw)
            method = "stdlib_gzip"
        except OSError:
            out, tool_info = _decompress_via_tool(
                (("gzip", "-dc"), ("zcat",)), src, run_bytes_fn=tool_runner
            )
            if out is None:
                raise RuntimeError(f"gzip_decompress_failed:{src}:{tool_info}")
            decoded = out
            method = f"tool_{tool_info}"
    elif name_low.endswith(".ko.xz"):
        try:
            decoded = lzma.decompress(raw)
            method = "stdlib_lzma"
        except lzma.LZMAError:
            out, tool_info = _decompress_via_tool(
                (("xz", "-dc"), ("unxz", "-c")), src, run_bytes_fn=tool_runner
            )
            if out is None:
                raise RuntimeError(f"xz_decompress_failed:{src}:{tool_info}")
            decoded = out
            method = f"tool_{tool_info}"
    elif name_low.endswith(".ko.zst"):
        out, tool_info = _decompress_via_tool(
            (("zstd", "-d", "-c"), ("unzstd", "-c")), src, run_bytes_fn=tool_runner
        )
        if out is not None:
            decoded = out
            method = f"tool_{tool_info}"
        else:
            ctypes_fn = zstd_ctypes_fn or _decompress_zstd_via_ctypes
            try:
                decoded = ctypes_fn(raw)
                method = "ctypes_libzstd"
            except Exception as exc:
                raise RuntimeError(
                    f"zstd_decompress_failed:{src}:tools={tool_info}:ctypes={exc!r}"
                ) from exc
    else:
        raise RuntimeError(f"unsupported_module_suffix:{src}")

    info = verify_elf_module_bytes(decoded, str(src))
    return decoded, info, method


def stage_decompressed_modules(mod_paths, out_dir, *, zstd_ctypes_fn=None, tool_runner=None):
    """批量离线解压并校验所有收集到的内核模块，只输出原始 ELF `.ko` 文件并保持依赖顺序。"""
    base = Path(out_dir)
    base.mkdir(parents=True, exist_ok=True)
    staged = []
    seen_rel = set()
    signed_count = 0
    methods = {}
    for mpath in mod_paths:
        raw_rel = raw_module_rel_path(mpath)
        if raw_rel in seen_rel:
            continue
        decoded, info, method = decompress_kernel_module(
            mpath, zstd_ctypes_fn=zstd_ctypes_fn, tool_runner=tool_runner
        )
        dst = base / raw_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(decoded)
        os.chmod(dst, 0o644)
        # 落盘后回读前 4 字节复核 ELF magic
        with dst.open("rb") as fp:
            magic = fp.read(4)
        if magic != ELF_MAGIC:
            raise RuntimeError(f"staged_module_bad_magic:{dst}:{magic!r}")
        seen_rel.add(raw_rel)
        if info["has_signature"]:
            signed_count += 1
        methods[method] = methods.get(method, 0) + 1
        staged.append({
            "src": str(mpath),
            "rel": raw_rel,
            "path": str(dst),
            "name": module_base_name(raw_rel),
            "size": info["size"],
            "has_signature": info["has_signature"],
            "method": method,
        })
    stats = {
        "count": len(staged),
        "signed": signed_count,
        "methods": methods,
    }
    return staged, stats


def copy_file_deref(src_path, target_root, dest_rel=None, mode=None):
    """将源文件（解引用符号链接）复制到 target_root 指定相对路径，保留或设置权限。"""
    src = Path(src_path)
    if not src.exists():
        return None
    rel = (dest_rel or str(src)).lstrip("/")
    dst = Path(target_root) / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    real_src = Path(os.path.realpath(src))
    if not real_src.is_file():
        return None
    shutil.copy2(real_src, dst)
    if mode is not None:
        os.chmod(dst, mode)
    return dst


def copy_elf_with_deps(binary_path, target_root, *, dest_rel=None, symlinks=(), strict_ldd=True):
    """复制 ELF 可执行文件及其 `ldd` 全部动态库依赖（含 zstd/lzma/blkid/mount 等）。"""
    src = Path(binary_path)
    if not src.exists():
        raise RuntimeError(f"elf_missing:{binary_path}")
    copied = []
    dst = copy_file_deref(src, target_root, dest_rel=dest_rel, mode=0o755)
    if dst is None:
        raise RuntimeError(f"elf_copy_failed:{binary_path}")
    copied.append(str(dst))

    ldd = find_tool("ldd")
    if ldd:
        res = run_cmd([ldd, str(src)])
        if res.returncode == 0:
            missing = _parse_ldd_missing(res.stdout)
            if missing and strict_ldd:
                raise RuntimeError(f"elf_missing_shared_libs:{binary_path}:{missing}")
            for lib_path in _parse_ldd_paths(res.stdout):
                if Path(lib_path).exists():
                    lib_dst = copy_file_deref(lib_path, target_root, dest_rel=lib_path, mode=0o755)
                    if lib_dst is not None:
                        copied.append(str(lib_dst))
    target = dest_rel or str(src)
    for link_rel in symlinks:
        link_path = Path(target_root) / link_rel.lstrip("/")
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if not link_path.exists() and not link_path.is_symlink():
            os.symlink(target, link_path)
    return copied


def collect_module_deps(mod_names, kver):
    """通过 `modprobe --show-depends` 按依赖顺序收集内核模块路径（支持 .ko/.ko.zst/.ko.xz/.ko.gz）。"""
    modprobe = find_tool("modprobe")
    if not modprobe:
        raise RuntimeError("modprobe_not_found")
    ordered_paths = []
    seen_paths = set()
    builtins = set()
    for name in mod_names:
        res = run_cmd([modprobe, "--show-depends", "-S", kver, name])
        if res.returncode != 0 and kver == os.uname().release:
            res = run_cmd([modprobe, "--show-depends", name])
        if res.returncode != 0:
            if name in CORE_MODULES:
                # 若在 modules.builtin 中，则视为已编译进内核
                builtin_file = Path("/lib/modules") / kver / "modules.builtin"
                if builtin_file.is_file() and name in builtin_file.read_text(encoding="utf-8", errors="replace"):
                    builtins.add(name)
                    continue
            continue
        for line in res.stdout.splitlines():
            parts = line.strip().split()
            if not parts:
                continue
            if parts[0] == "builtin" and len(parts) >= 2:
                builtins.add(parts[1])
            elif parts[0] == "insmod" and len(parts) >= 2:
                mpath = parts[1]
                if mpath not in seen_paths and Path(mpath).is_file():
                    seen_paths.add(mpath)
                    ordered_paths.append(mpath)
    return ordered_paths, sorted(builtins)


def populate_kernel_modules(target_root, mod_paths, kver, *, staged_modules=None):
    """把已离线解压并校验 ELF 的原始 `.ko`、元数据与 `/etc/coldboot-modules.list` 写入目标根。"""
    target = Path(target_root)
    rel_list = []
    if staged_modules is None:
        # 兼容未预解压调用：现场离线解压为原始 ELF .ko
        with tempfile.TemporaryDirectory(prefix="syst-cb-ko-", dir="/tmp") as tmp_ko:
            staged_list, _ = stage_decompressed_modules(mod_paths, tmp_ko)
            for item in staged_list:
                rel = item["rel"]
                dst = copy_file_deref(item["path"], target, dest_rel=rel, mode=0o644)
                if dst is not None:
                    with dst.open("rb") as fp:
                        if fp.read(4) != ELF_MAGIC:
                            raise RuntimeError(f"target_module_bad_magic:{dst}")
                    rel_list.append(rel)
    else:
        for item in staged_modules:
            rel = item["rel"]
            dst = copy_file_deref(item["path"], target, dest_rel=rel, mode=0o644)
            if dst is not None:
                with dst.open("rb") as fp:
                    if fp.read(4) != ELF_MAGIC:
                        raise RuntimeError(f"target_module_bad_magic:{dst}")
                rel_list.append(rel)

    host_mod_dir = Path("/lib/modules") / kver
    dst_mod_dir = target / "lib" / "modules" / kver
    dst_mod_dir.mkdir(parents=True, exist_ok=True)
    if host_mod_dir.is_dir():
        for meta_name in MODULE_META_FILES:
            src_meta = host_mod_dir / meta_name
            if src_meta.is_file():
                copy_file_deref(src_meta, target, dest_rel=f"lib/modules/{kver}/{meta_name}", mode=0o644)

    etc_dir = target / "etc"
    etc_dir.mkdir(parents=True, exist_ok=True)
    (etc_dir / "coldboot-modules.list").write_text(
        ("\n".join(rel_list) + "\n") if rel_list else "",
        encoding="utf-8",
        newline="\n",
    )
    return rel_list


def _ensure_symlink(target_root, link_rel, target_value):
    link_path = Path(target_root) / link_rel.lstrip("/")
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if not link_path.exists() and not link_path.is_symlink():
        os.symlink(target_value, link_path)


def populate_common_userland(
    target_root,
    busybox_path,
    mod_paths,
    kver,
    *,
    include_switch_root=False,
    staged_modules=None,
):
    """向 initramfs 或最小根系统复制 busybox、util-linux、kmod 及其动态库依赖和原始 ELF 内核模块。"""
    target = Path(target_root)
    for d in ("bin", "sbin", "usr/bin", "usr/sbin", "usr/lib", "lib", "lib64",
              "etc", "proc", "sys", "dev", "dev/pts", "run", "tmp", "lib/modules"):
        (target / d).mkdir(parents=True, exist_ok=True)

    # 复制 busybox 及其动态库（即使 live 环境的 busybox 是动态链接也可运行）
    copy_elf_with_deps(busybox_path, target, dest_rel="bin/busybox")
    applets = check_busybox_applets(busybox_path)

    # 优先复制 util-linux 真实工具与 kmod（含全部动态库依赖，避免被 busybox 覆盖）
    util_tools = ("blkid", "findfs", "mount", "umount", "findmnt", "mountpoint")
    if include_switch_root:
        util_tools = util_tools + ("switch_root",)
    copied_tools = []
    for tool_name in util_tools:
        tool_path = find_tool(tool_name)
        if tool_path:
            copy_elf_with_deps(tool_path, target, dest_rel=tool_path)
            copied_tools.append(tool_name)
            # 在 /bin 与 /sbin 下保留常用入口符号链接（避免 PATH 顺序差异）
            if tool_name in ("blkid", "findfs", "switch_root"):
                _ensure_symlink(target, f"sbin/{tool_name}", tool_path)
                _ensure_symlink(target, f"usr/sbin/{tool_name}", tool_path)
            else:
                _ensure_symlink(target, f"bin/{tool_name}", tool_path)
                _ensure_symlink(target, f"usr/bin/{tool_name}", tool_path)

    kmod_path = find_tool("kmod")
    if kmod_path:
        copy_elf_with_deps(
            kmod_path,
            target,
            dest_rel=kmod_path,
            symlinks=("sbin/insmod", "sbin/modprobe", "sbin/lsmod", "usr/sbin/insmod", "usr/sbin/modprobe"),
        )
        copied_tools.append("kmod")
    else:
        for km_tool in ("insmod", "modprobe"):
            p = find_tool(km_tool)
            if p:
                copy_elf_with_deps(p, target, dest_rel=p, symlinks=(f"sbin/{km_tool}", f"usr/sbin/{km_tool}"))
                copied_tools.append(km_tool)

    # 为基础 shell 命令建立 busybox 符号链接（绝不覆盖已复制的 util-linux/kmod；若探测到 applet 集合则仅链接已支持项）
    bin_applets = ("sh", "ls", "cat", "grep", "sleep", "mkdir", "echo", "awk", "tr", "sync", "head", "uname", "dmesg")
    sbin_applets = ("poweroff", "reboot", "mdev", "blkid", "findfs", "mount", "umount", "switch_root", "modprobe", "insmod")
    for tool in bin_applets:
        if not applets or tool in applets:
            _ensure_symlink(target, f"bin/{tool}", "/bin/busybox")
    for tool in sbin_applets:
        if not applets or tool in applets:
            _ensure_symlink(target, f"sbin/{tool}", "/bin/busybox")

    rel_mods = populate_kernel_modules(target, mod_paths, kver, staged_modules=staged_modules)
    return copied_tools, rel_mods


def _cpio_newc_entry(name, data, mode, ino):
    """构造单条 cpio newc（SVR4 无 CRC）归档条目。"""
    encoded_name = name.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{ino:08x}"
        f"{mode:08x}"
        f"00000000"
        f"00000000"
        f"00000001"
        f"00000000"
        f"{len(data):08x}"
        f"00000000"
        f"00000000"
        f"00000000"
        f"00000000"
        f"{len(encoded_name):08x}"
        f"00000000"
    ).encode("ascii")
    entry = header + encoded_name
    pad_name = (4 - (len(entry) % 4)) % 4
    entry += b"\x00" * pad_name
    entry += data
    pad_data = (4 - (len(data) % 4)) % 4
    entry += b"\x00" * pad_data
    return entry


def build_cpio_newc_from_dir(staging_dir, out_path):
    """从临时 staging 目录按确定性顺序打包 cpio newc + gzip initramfs 镜像。"""
    base = Path(staging_dir)
    buf = io.BytesIO()
    ino = 1
    entries = []
    for root, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        filenames.sort()
        root_p = Path(root)
        for name in dirnames:
            entries.append(root_p / name)
        for name in filenames:
            entries.append(root_p / name)
    entries.sort(key=lambda p: str(p.relative_to(base)).replace("\\", "/"))

    for item in entries:
        rel = str(item.relative_to(base)).replace("\\", "/")
        st = item.lstat()
        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(item).encode("utf-8")
            buf.write(_cpio_newc_entry(rel, target, 0o120777, ino))
        elif stat.S_ISDIR(st.st_mode):
            buf.write(_cpio_newc_entry(rel, b"", 0o040755, ino))
        elif stat.S_ISREG(st.st_mode):
            is_exec = (
                bool(st.st_mode & 0o111)
                or rel in ("init", "sbin/init")
                or rel.startswith(("bin/", "sbin/", "usr/bin/", "usr/sbin/"))
            )
            mode = 0o100755 if is_exec else 0o100644
            buf.write(_cpio_newc_entry(rel, item.read_bytes(), mode, ino))
        else:
            continue
        ino += 1

    buf.write(_cpio_newc_entry("TRAILER!!!", b"", 0o100000, 0))
    pad_end = (512 - (buf.tell() % 512)) % 512
    buf.write(b"\x00" * pad_end)
    compressed = gzip.compress(buf.getvalue(), mtime=0)
    Path(out_path).write_bytes(compressed)
    return len(entries), len(compressed)


def find_missing_core_modules(mod_paths, builtins, core_modules=CORE_MODULES):
    """核对核心内核模块是否已收集到模块文件或已编译进内核（modules.builtin）。"""
    def _norm(name):
        return name.lower().replace("-", "_")

    found = set()
    for p in mod_paths:
        base = Path(p).name
        for suf in (".ko.zst", ".ko.xz", ".ko.gz", ".ko"):
            if base.endswith(suf):
                base = base[: -len(suf)]
                break
        found.add(_norm(base))
    for b in builtins:
        bname = Path(b).name
        for suf in (".ko",):
            if bname.endswith(suf):
                bname = bname[: -len(suf)]
        found.add(_norm(bname))
    return [m for m in core_modules if _norm(m) not in found]


def verify_cpio_newc_image(img_path, required_entries=("init", "bin/busybox", "etc/coldboot-modules.list")):
    """回读校验 gzip + cpio newc initramfs 归档格式、TRAILER!!!、关键条目与全部内核模块 ELF magic。"""
    p = Path(img_path)
    if not p.is_file():
        raise RuntimeError(f"initramfs_missing:{p}")
    try:
        raw = gzip.decompress(p.read_bytes())
    except OSError as exc:
        raise RuntimeError(f"initramfs_gzip_corrupt:{exc!r}") from exc
    if len(raw) % 512 != 0:
        raise RuntimeError(f"initramfs_cpio_unaligned:{len(raw)}")
    entries = {}
    pos = 0
    saw_trailer = False
    while pos + 110 <= len(raw):
        magic = raw[pos : pos + 6]
        if magic != b"070701":
            raise RuntimeError(f"initramfs_bad_cpio_magic:{magic!r}@pos={pos}")
        mode = int(raw[pos + 14 : pos + 22], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        namesize = int(raw[pos + 94 : pos + 102], 16)
        pos += 110
        if namesize <= 0 or pos + namesize > len(raw):
            raise RuntimeError(f"initramfs_bad_namesize:{namesize}@pos={pos}")
        name = raw[pos : pos + namesize - 1].decode("utf-8", errors="replace")
        pos += namesize
        pos += (4 - (pos % 4)) % 4
        if pos + filesize > len(raw):
            raise RuntimeError(f"initramfs_truncated_data:{name}")
        data = raw[pos : pos + filesize]
        pos += filesize
        pos += (4 - (pos % 4)) % 4
        if name == "TRAILER!!!":
            saw_trailer = True
            break
        # 严格禁止压缩内核模块进入 cpio，并校验所有 .ko 条目的 ELF magic
        if name.startswith("lib/modules/"):
            low = name.lower()
            if low.endswith(COMPRESSED_MOD_SUFFIXES):
                raise RuntimeError(f"initramfs_compressed_module_forbidden:{name}")
            if low.endswith(".ko") and stat.S_ISREG(mode):
                if len(data) < 64 or data[:4] != ELF_MAGIC:
                    raise RuntimeError(
                        f"initramfs_invalid_elf_module:{name}:len={len(data)}:magic={data[:4]!r}"
                    )
        entries[name] = (mode, filesize)
    if not saw_trailer:
        raise RuntimeError("initramfs_missing_trailer")
    missing = [req for req in required_entries if req not in entries]
    if missing:
        raise RuntimeError(f"initramfs_missing_entries:{missing}")
    if "init" in entries and not (entries["init"][0] & 0o111):
        raise RuntimeError("initramfs_init_not_executable")
    return len(entries), len(raw)


def write_initramfs_image(out_path, root_uuid, busybox_path, mod_paths, kver, *, staged_modules=None):
    """构建含原始 ELF `.ko`、kmod、util-linux(blkid/findfs/mount/switch_root)与动态库的 initramfs 并回读校验。"""
    with tempfile.TemporaryDirectory(prefix="syst-cb-initrd-", dir="/tmp") as staging:
        stage_path = Path(staging)
        (stage_path / "newroot").mkdir(parents=True, exist_ok=True)
        copied_tools, rel_mods = populate_common_userland(
            stage_path,
            busybox_path,
            mod_paths,
            kver,
            include_switch_root=True,
            staged_modules=staged_modules,
        )
        init_file = stage_path / "init"
        init_file.write_text(build_initramfs_init(root_uuid), encoding="utf-8", newline="\n")
        os.chmod(init_file, 0o755)
        entry_count, img_bytes = build_cpio_newc_from_dir(stage_path, out_path)
    verified_entries, raw_cpio_bytes = verify_cpio_newc_image(out_path)
    return {
        "tools": copied_tools,
        "modules": len(rel_mods),
        "entries": entry_count,
        "bytes": img_bytes,
        "verified_entries": verified_entries,
        "raw_cpio_bytes": raw_cpio_bytes,
    }


def _unescape_mount_path(value):
    """还原 /proc/mounts 中的八进制转义（如空格 \\040）。"""
    out = []
    i = 0
    n = len(value)
    while i < n:
        if value[i] == "\\" and i + 3 < n and all(c in "01234567" for c in value[i + 1 : i + 4]):
            out.append(chr(int(value[i + 1 : i + 4], 8)))
            i += 4
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def find_path_ci(base, *parts):
    """在 base 下逐级不区分大小写查找路径（优先精确匹配，其次按字典序稳定匹配）。"""
    cur = Path(base)
    for part in parts:
        try:
            if not cur.is_dir():
                return None
            entries = list(cur.iterdir())
        except OSError:
            return None
        exact = None
        ci_matches = []
        part_low = part.lower()
        for entry in entries:
            if entry.name == part:
                exact = entry
                break
            if entry.name.lower() == part_low:
                ci_matches.append(entry)
        if exact is not None:
            cur = exact
        elif ci_matches:
            cur = sorted(ci_matches, key=lambda p: p.name)[0]
        else:
            return None
    return cur


def resolve_iso_file(iso_root, path):
    """解析 ISO 内普通文件或符号链接（兼容相对/ISO 内绝对路径及大小写差异），并拒绝逃逸出 ISO。"""
    if path is None:
        return None
    root_path = Path(iso_root)
    try:
        root_real = root_path.resolve(strict=False)
    except OSError:
        root_real = root_path
    cur = Path(path)
    seen = set()
    for _ in range(8):
        key = str(cur)
        if key in seen:
            return None
        seen.add(key)
        try:
            st = os.lstat(cur)
        except OSError:
            return None
        if stat.S_ISREG(st.st_mode):
            try:
                cur_real = cur.resolve(strict=False)
                cur_real.relative_to(root_real)
            except (OSError, ValueError):
                return None
            return cur
        if not stat.S_ISLNK(st.st_mode):
            return None
        try:
            link_target = os.readlink(cur)
        except OSError:
            return None
        if not link_target:
            return None
        if link_target.startswith("/"):
            parts = [p for p in link_target.split("/") if p and p != "."]
            nxt = find_path_ci(root_path, *parts) if parts else None
        else:
            joined = cur.parent / link_target
            if joined.exists() or joined.is_symlink():
                nxt = joined
            else:
                parts = [p for p in link_target.split("/") if p and p != "."]
                rel_parts = []
                base = cur.parent
                for p in parts:
                    if p == "..":
                        base = base.parent
                    else:
                        rel_parts.append(p)
                nxt = find_path_ci(base, *rel_parts) if rel_parts else None
        if nxt is None:
            return None
        try:
            if not nxt.is_symlink():
                nxt.resolve(strict=False).relative_to(root_real)
        except (OSError, ValueError):
            return None
        cur = nxt
    return None


def parse_proc_mounts_iso9660(mounts_path="/proc/mounts"):
    """读取 /proc/mounts 中所有 fstype=iso9660 的挂载点路径。"""
    p = Path(mounts_path)
    if not p.is_file():
        return []
    result = []
    seen = set()
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or parts[2] != "iso9660":
            continue
        mnt = _unescape_mount_path(parts[1])
        if mnt not in seen:
            seen.add(mnt)
            result.append(Path(mnt))
    return result


def _dir_has_efi_files(efi_dir):
    if efi_dir is None:
        return False
    try:
        for item in efi_dir.iterdir():
            if (item.is_file() or item.is_symlink()) and item.name.lower().endswith(".efi"):
                return True
    except OSError:
        return False
    return False


def _inspect_iso_candidate(candidate):
    """检查单个 ISO 挂载点（逐级不区分大小写），返回 (media_info | None, diag_str)。"""
    cand = Path(candidate)
    if not cand.exists() or not cand.is_dir():
        return None, f"cand={cand} exists=False"
    try:
        top_names = sorted(e.name for e in cand.iterdir())[:12]
    except OSError as exc:
        return None, f"cand={cand} iter_err={exc!r}"

    vmlinuz_raw = find_path_ci(cand, "casper", "vmlinuz")
    vmlinuz_real = resolve_iso_file(cand, vmlinuz_raw) if vmlinuz_raw is not None else None
    efi_boot_dir = find_path_ci(cand, "EFI", "BOOT")
    efi_ubuntu_dir = find_path_ci(cand, "EFI", "ubuntu")
    has_efi_boot = bool(efi_boot_dir and efi_boot_dir.is_dir() and _dir_has_efi_files(efi_boot_dir))

    efi_img = None
    for img_parts in (("boot", "grub", "efi.img"), ("casper", "efi.img"), ("EFI.img",)):
        found_img = find_path_ci(cand, *img_parts)
        resolved_img = resolve_iso_file(cand, found_img) if found_img is not None else None
        if resolved_img is not None:
            efi_img = resolved_img
            break

    diag = (
        f"cand={cand} top={top_names} vmlinuz={vmlinuz_raw} vmlinuz_real={vmlinuz_real} "
        f"efi_boot={efi_boot_dir} has_efi_files={has_efi_boot} efi_ubuntu={efi_ubuntu_dir} efi_img={efi_img}"
    )
    if vmlinuz_real is not None and (has_efi_boot or efi_img is not None):
        return {
            "mount": cand,
            "efi_boot_dir": efi_boot_dir if has_efi_boot else None,
            "efi_ubuntu_dir": efi_ubuntu_dir if (efi_ubuntu_dir and efi_ubuntu_dir.is_dir()) else None,
            "efi_img": efi_img,
            "vmlinuz_raw": vmlinuz_raw,
            "vmlinuz_real": vmlinuz_real,
        }, diag
    return None, diag


def copy_efi_tree(iso_root, src_dir, dst_dir):
    """使用 shutil.copyfile 复制 EFI 引导文件（避免在 vfat 上调用 copystat 失败）。"""
    dst_dir = Path(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    for item in sorted(Path(src_dir).iterdir(), key=lambda p: p.name):
        if item.is_dir():
            continue
        real_src = resolve_iso_file(iso_root, item)
        if real_src is None:
            continue
        dst_file = dst_dir / item.name
        shutil.copyfile(str(real_src), str(dst_file))
        copied.append(item.name)
    return copied


def extract_efi_from_image(efi_img_path, dst_efi_boot, dst_efi_ubuntu, *, run_fn=None, tmp_dir="/tmp"):
    """从 ISO 内嵌 FAT EFI 分区镜像只读挂载提取 EFI/BOOT 与 EFI/ubuntu（使用 copyfile）。"""
    runner = run_fn or run_cmd
    tmp_mnt = Path(tempfile.mkdtemp(prefix="syst-cb-efiimg-", dir=str(tmp_dir)))
    copied_boot = []
    copied_ubuntu = []
    try:
        res = runner(["mount", "-t", "vfat", "-o", "ro,loop,nodev,nosuid,noexec", str(efi_img_path), str(tmp_mnt)])
        if res.returncode != 0:
            raise RuntimeError(f"mount_efi_img_failed:{efi_img_path}:{res.stderr.strip()}")
        src_boot = find_path_ci(tmp_mnt, "EFI", "BOOT")
        if src_boot is not None and src_boot.is_dir():
            copied_boot = copy_efi_tree(tmp_mnt, src_boot, dst_efi_boot)
        src_ubuntu = find_path_ci(tmp_mnt, "EFI", "ubuntu")
        if src_ubuntu is not None and src_ubuntu.is_dir():
            copied_ubuntu = copy_efi_tree(tmp_mnt, src_ubuntu, dst_efi_ubuntu)
    finally:
        runner(["umount", str(tmp_mnt)])
        try:
            tmp_mnt.rmdir()
        except OSError:
            pass
    return copied_boot, copied_ubuntu


def locate_live_iso_media(
    *,
    candidates=(Path("/cdrom"), Path("/media/cdrom"), Path("/run/live/medium"), Path("/mnt/cdrom")),
    mounts_path="/proc/mounts",
    sr_devices=None,
    allow_sr_mount=True,
    run_fn=None,
    blkid_fn=None,
    diag_fn=None,
    tmp_dir="/tmp",
):
    """定位 Ubuntu Live ISO 挂载点（逐级不区分大小写 + /proc/mounts iso9660 + 已验证 VM 内 sr0 只读挂载兜底）。"""
    diags = []
    log_diag = diag_fn or (lambda msg: None)
    runner = run_fn or run_cmd
    read_label = blkid_fn or read_blkid_value

    checked = []
    seen = set()
    for c in list(candidates) + parse_proc_mounts_iso9660(mounts_path):
        cp = Path(c)
        key = str(cp)
        if key not in seen:
            seen.add(key)
            checked.append(cp)

    for cand in checked:
        info, diag = _inspect_iso_candidate(cand)
        diags.append(diag)
        if info is not None:
            info["temp_mount"] = None
            info["diagnostics"] = diags
            return info

    # 兜底：在已通过 VMware 守卫的 VM 内，对 sr0（及其他非 CIDATA sr*）只读挂载到独立临时目录
    if allow_sr_mount:
        if sr_devices is None:
            sr_devices = sorted(Path("/dev").glob("sr[0-9]*"))
        for sr_dev in sr_devices:
            sr_path = Path(sr_dev)
            try:
                st = os.lstat(sr_path)
                if not stat.S_ISBLK(st.st_mode):
                    diags.append(f"sr={sr_path} skip=not_block")
                    continue
            except OSError as exc:
                diags.append(f"sr={sr_path} skip={exc!r}")
                continue
            label = read_label(str(sr_path), "LABEL").strip()
            if label.upper() == "CIDATA":
                diags.append(f"sr={sr_path} skip=label_CIDATA")
                continue
            tmp_iso = Path(tempfile.mkdtemp(prefix="syst-cb-iso-", dir=str(tmp_dir)))
            res = runner(["mount", "-t", "iso9660", "-o", "ro,nodev,nosuid,noexec", str(sr_path), str(tmp_iso)])
            if res.returncode != 0:
                err_txt = (getattr(res, "stderr", "") or "").strip()
                diags.append(f"sr={sr_path} mount_rc={res.returncode} err={err_txt}")
                try:
                    tmp_iso.rmdir()
                except OSError:
                    pass
                continue
            info, diag = _inspect_iso_candidate(tmp_iso)
            diags.append(f"sr={sr_path} mounted_at={tmp_iso} {diag}")
            if info is not None:
                info["temp_mount"] = tmp_iso
                info["diagnostics"] = diags
                return info
            runner(["umount", str(tmp_iso)])
            try:
                tmp_iso.rmdir()
            except OSError:
                pass

    for d in diags:
        log_diag(d)
    summary = " | ".join(diags[:8])
    raise RuntimeError(f"live_iso_boot_media_not_found:{summary}")


def locate_live_iso_mount():
    """兼容旧调用入口：返回已定位的 Live ISO 根目录。"""
    info = locate_live_iso_media(diag_fn=lambda msg: record("locate_iso_diag", "INFO", 0, msg))
    return info["mount"]


def build_grub_cfg(root_uuid):
    """生成串口优先、无 quiet、超时自动触发 panic/关机的 GRUB 配置（避免 console 顺序掩盖实际阻断）。"""
    return "\n".join([
        "serial --unit=0 --speed=115200",
        "terminal_input serial console",
        "terminal_output serial console",
        "set timeout=0",
        "set default=0",
        'menuentry "SysTraveler ColdBoot Test" {',
        f"  search --no-floppy --fs-uuid --set=root {root_uuid}",
        f"  linux /boot/vmlinuz root=UUID={root_uuid} console=tty0 console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=5",
        "  initrd /boot/initramfs-coldboot.img",
        "}",
        "",
    ])


def main():
    if hasattr(os, "umask"):
        os.umask(0o077)
    emit(f"SYST_CB_STAGE_BEGIN stage=factory run={RUN_ID} serial={EXPECTED_SERIAL}")
    meta_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/syst-cb-meta-data")
    try:
        verify_vmware_env()
        verify_meta_run_id(meta_path)
        disk = select_verified_unique_disk()
        record("guard", "PASS", 0, f"disk={disk['path']} size={disk['size_bytes']} serial={disk['dev_serial']}")
    except Exception as exc:
        record("guard", "FAIL", 3, repr(exc))
        emit(f"SYST_CB_STAGE_END stage=factory run={RUN_ID} exit=3")
        return 3

    disk_path = disk["path"]
    total_sectors = disk["size_bytes"] // 512
    efi_start = 2048
    efi_size = 131072  # 64 MiB
    root_start = efi_start + efi_size
    # 末尾严格预留 2048 扇区（1 MiB），确保尾部哨兵（末 1024 扇区）和备份 GPT 不受分区影响
    root_end_exclusive = total_sectors - 2048
    root_size = root_end_exclusive - root_start
    if root_size < 65536:
        record("partition", "FAIL", 4, f"root_too_small:{root_size}")
        emit(f"SYST_CB_STAGE_END stage=factory run={RUN_ID} exit=4")
        return 4

    try:
        sfdisk = find_tool("sfdisk")
        if not sfdisk:
            raise RuntimeError("sfdisk_not_found")
        script = "\n".join([
            "label: gpt",
            "unit: sectors",
            f'start={efi_start}, size={efi_size}, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"',
            f'start={root_start}, size={root_size}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="SYST_CB_ROOT"',
            "",
        ])
        res = run_cmd([sfdisk, "--wipe", "always", disk_path], input_text=script)
        if res.returncode != 0:
            raise RuntimeError(f"sfdisk_failed:{res.stderr.strip()}")
        udevadm = find_tool("udevadm")
        if udevadm:
            run_cmd([udevadm, "settle", "--timeout=5"])
        verify_disk_sentinels(disk_path)
        record("partition_and_sentinels", "PASS", 0, f"efi={efi_start}..{efi_start+efi_size} root={root_start}..{root_end_exclusive}")

        efi_dev = partition_node(disk_path, 1)
        root_dev = partition_node(disk_path, 2)
        mkfs_vfat = find_tool("mkfs.vfat") or find_tool("mkfs.fat")
        mkfs_ext4 = find_tool("mkfs.ext4")
        if not mkfs_vfat or not mkfs_ext4:
            raise RuntimeError("mkfs_tool_missing")

        mk_efi = run_cmd([mkfs_vfat, "-F", "32", "-n", "EFI", "-i", EFI_GOOD_VOL_ID, efi_dev])
        if mk_efi.returncode != 0:
            raise RuntimeError(f"mkfs_vfat_failed:{mk_efi.stderr.strip()}")
        actual_efi_uuid = read_blkid_value(efi_dev, "UUID").upper()
        if actual_efi_uuid != EFI_GOOD_UUID:
            raise RuntimeError(f"efi_uuid_mismatch:{actual_efi_uuid}!={EFI_GOOD_UUID}")

        mk_root = run_cmd([mkfs_ext4, "-q", "-F", "-L", "SYST_CB_ROOT", root_dev])
        if mk_root.returncode != 0:
            raise RuntimeError(f"mkfs_ext4_failed:{mk_root.stderr.strip()}")
        root_uuid = read_blkid_value(root_dev, "UUID")
        if not root_uuid:
            raise RuntimeError("root_uuid_missing")
        record("format", "PASS", 0, f"efi_uuid={actual_efi_uuid} root_uuid={root_uuid}")

        iso_info = locate_live_iso_media(
            diag_fn=lambda msg: record("locate_iso_diag", "INFO", 0, msg),
        )
        iso_mnt = iso_info["mount"]
        temp_iso_mnt = iso_info.get("temp_mount")
        efi_mnt = None
        root_mnt = None
        try:
            record(
                "locate_iso",
                "PASS",
                0,
                f"mount={iso_mnt} temp={temp_iso_mnt} efi_boot={iso_info['efi_boot_dir']} efi_img={iso_info['efi_img']} vmlinuz={iso_info['vmlinuz_real']}",
            )
            busybox = find_tool("busybox")
            if not busybox:
                raise RuntimeError("busybox_not_found")

            kver = os.uname().release
            mod_paths, builtins = collect_module_deps(REQUIRED_MODULES + OPTIONAL_MODULES, kver)
            missing_core = find_missing_core_modules(mod_paths, builtins)
            if missing_core:
                record(
                    "collect_modules",
                    "FAIL",
                    1,
                    f"kver={kver} missing_core={missing_core} modules={len(mod_paths)} builtins={len(builtins)}",
                )
                raise RuntimeError(f"missing_core_modules:{missing_core}")
            record("collect_modules", "PASS", 0, f"kver={kver} modules={len(mod_paths)} builtins={len(builtins)}")

            efi_mnt = Path(tempfile.mkdtemp(prefix="syst-cb-efi-", dir="/tmp"))
            root_mnt = Path(tempfile.mkdtemp(prefix="syst-cb-root-", dir="/tmp"))
            if run_cmd(["mount", "-t", "vfat", "-o", "rw", efi_dev, str(efi_mnt)]).returncode != 0:
                raise RuntimeError("mount_efi_failed")
            if run_cmd(["mount", "-t", "ext4", "-o", "rw", root_dev, str(root_mnt)]).returncode != 0:
                raise RuntimeError("mount_root_failed")

            # 复制光盘 EFI/BOOT 及可选 EFI/ubuntu 引导程序（仅用 copyfile，不在 vfat 上 copystat）
            dst_efi_boot = efi_mnt / "EFI" / "BOOT"
            dst_efi_ubuntu = efi_mnt / "EFI" / "ubuntu"
            dst_efi_boot.mkdir(parents=True, exist_ok=True)
            dst_efi_ubuntu.mkdir(parents=True, exist_ok=True)
            copied_boot = []
            copied_ubuntu = []
            if iso_info["efi_boot_dir"] is not None:
                copied_boot = copy_efi_tree(iso_mnt, iso_info["efi_boot_dir"], dst_efi_boot)
            if iso_info["efi_ubuntu_dir"] is not None:
                copied_ubuntu = copy_efi_tree(iso_mnt, iso_info["efi_ubuntu_dir"], dst_efi_ubuntu)
            if not any(name.lower().endswith(".efi") for name in copied_boot) and iso_info["efi_img"] is not None:
                img_boot, img_ubuntu = extract_efi_from_image(iso_info["efi_img"], dst_efi_boot, dst_efi_ubuntu)
                copied_boot.extend(img_boot)
                copied_ubuntu.extend(img_ubuntu)
            if not any(name.lower().endswith(".efi") for name in copied_boot):
                record("copy_efi_boot", "FAIL", 1, f"boot={copied_boot} ubuntu={copied_ubuntu} efi_img={iso_info['efi_img']}")
                raise RuntimeError("no_efi_bootloader_copied")
            record("copy_efi_boot", "PASS", 0, f"boot={copied_boot} ubuntu={copied_ubuntu}")

            # 离线解压全部内核模块为原始 ELF .ko（校验 magic，保持模块签名）
            with tempfile.TemporaryDirectory(prefix="syst-cb-ko-", dir="/tmp") as ko_stage_dir:
                staged_mods, mod_stats = stage_decompressed_modules(mod_paths, ko_stage_dir)
                record(
                    "decompress_modules",
                    "PASS",
                    0,
                    f"count={mod_stats['count']} signed={mod_stats['signed']} methods={mod_stats['methods']}",
                )

                # 构建最小 Linux 根文件系统（含 util-linux、kmod、动态库依赖与原始 ELF 内核模块）
                for rel in ("etc", "boot/efi", "boot/grub", "root", "var/log"):
                    (root_mnt / rel).mkdir(parents=True, exist_ok=True)
                root_tools, root_mods = populate_common_userland(
                    root_mnt,
                    busybox,
                    mod_paths,
                    kver,
                    include_switch_root=False,
                    staged_modules=staged_mods,
                )

                # 复制已解析的 casper/vmlinuz（兼容符号链接），避免在目标上保留失效链接
                shutil.copyfile(str(iso_info["vmlinuz_real"]), str(root_mnt / "boot" / "vmlinuz"))
                try:
                    initrd_info = write_initramfs_image(
                        root_mnt / "boot" / "initramfs-coldboot.img",
                        root_uuid,
                        busybox,
                        mod_paths,
                        kver,
                        staged_modules=staged_mods,
                    )
                except Exception as initrd_exc:
                    record("build_initramfs", "FAIL", 1, repr(initrd_exc))
                    raise
                record(
                    "build_initramfs",
                    "PASS",
                    0,
                    f"modules={initrd_info['modules']} entries={initrd_info['entries']} bytes={initrd_info['bytes']} verified={initrd_info['verified_entries']} root_tools={len(root_tools)} root_mods={len(root_mods)}",
                )

            init_path = root_mnt / "sbin" / "init"
            init_path.write_text(MINIMAL_ROOT_INIT, encoding="utf-8", newline="\n")
            os.chmod(init_path, 0o755)

            (root_mnt / "etc" / "hostname").write_text("syst-coldboot\n", encoding="utf-8", newline="\n")
            (root_mnt / "etc" / "os-release").write_text(
                "\n".join([
                    'PRETTY_NAME="Ubuntu 24.04.5 LTS"',
                    'NAME="Ubuntu"',
                    'VERSION_ID="24.04"',
                    'VERSION="24.04.5 LTS (Noble Numbat)"',
                    "ID=ubuntu",
                    "VERSION_CODENAME=noble",
                    "",
                ]),
                encoding="utf-8",
                newline="\n",
            )
            # 故意写入失配的 EFI UUID（C707-7421），真实 EFI 卷 UUID 为 C707-7420
            fstab_text = "\n".join([
                f"UUID={root_uuid} / ext4 defaults 0 1",
                f"UUID={EFI_BAD_UUID} /boot/efi vfat umask=0077 0 1",
                "",
            ])
            (root_mnt / "etc" / "fstab").write_text(fstab_text, encoding="utf-8", newline="\n")

            grub_cfg = build_grub_cfg(root_uuid)
            grub_targets = (
                root_mnt / "boot" / "grub" / "grub.cfg",
                efi_mnt / "boot" / "grub" / "grub.cfg",
                efi_mnt / "EFI" / "BOOT" / "grub.cfg",
                efi_mnt / "EFI" / "ubuntu" / "grub.cfg",
            )
            for gpath in grub_targets:
                gpath.parent.mkdir(parents=True, exist_ok=True)
                gpath.write_text(grub_cfg, encoding="utf-8", newline="\n")

            (efi_mnt / "EFI" / "BOOT" / "syst-coldboot.marker").write_text(
                f"run={RUN_ID} serial={EXPECTED_SERIAL} efi_uuid={actual_efi_uuid}\n",
                encoding="utf-8",
                newline="\n",
            )
            record("populate_system", "PASS", 0, f"fstab_bad_uuid={EFI_BAD_UUID} real_efi_uuid={actual_efi_uuid} grub_copies=4")
        finally:
            run_cmd(["sync"])
            for d in (root_mnt, efi_mnt, temp_iso_mnt):
                if d is not None:
                    run_cmd(["umount", str(d)])
                    try:
                        d.rmdir()
                    except OSError:
                        pass

        verify_disk_sentinels(disk_path)
        record("post_sentinels", "PASS", 0, "head_and_tail_intact")
        emit(f"SYST_CB_STAGE_END stage=factory run={RUN_ID} exit=0")
        return 0
    except Exception as exc:
        record("factory_failed", "FAIL", 1, repr(exc))
        emit(traceback.format_exc()[-1000:])
        emit(f"SYST_CB_STAGE_END stage=factory run={RUN_ID} exit=1")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_factory_guest_script(
    *,
    run_id: str,
    serial: str,
    disk_size_bytes: int,
    head_offset: int,
    tail_offset: int,
    head_nonce: str,
    tail_nonce: str,
) -> str:
    """生成 stage 1 (`factory`) 客机脚本：在已核验临时盘上构造可真实 UEFI 启动的最小 Linux 系统。"""
    guard = _shared_guest_guard_code(
        stage="factory",
        run_id=run_id,
        serial=serial,
        disk_size_bytes=disk_size_bytes,
        head_offset=head_offset,
        tail_offset=tail_offset,
        head_nonce=head_nonce,
        tail_nonce=tail_nonce,
    )
    return _render_template(_FACTORY_SCRIPT_TEMPLATE, {"__GUARD_CODE__": guard})


_RESCUE_SCRIPT_TEMPLATE = r'''#!/usr/bin/env python3
"""SysTraveler UEFI 冷启动验收 Stage 3 (rescue)：真实调用 direct_repair 取消/审批/备份/回读。"""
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
__GUARD_CODE__


def read_fstab_readonly(root_dev):
    mnt = Path(tempfile.mkdtemp(prefix="syst-cb-ro-", dir="/tmp"))
    try:
        res = run_cmd(["mount", "-t", "ext4", "-o", "ro,noload,nodev,nosuid,noexec", root_dev, str(mnt)])
        if res.returncode != 0:
            raise RuntimeError(f"ro_mount_failed:{res.stderr.strip()}")
        return (mnt / "etc" / "fstab").read_bytes()
    finally:
        run_cmd(["umount", str(mnt)])
        try:
            mnt.rmdir()
        except OSError:
            pass


def verify_audit_events(audit_path, expected_events):
    """核验 direct_repair 写入的审计日志包含期望事件。"""
    if not audit_path.is_file():
        return False, []
    found = []
    for line in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        ev = item.get("event") or item.get("action")
        if ev:
            found.append(ev)
    return all(e in found for e in expected_events), found


def main():
    if hasattr(os, "umask"):
        os.umask(0o077)
    emit(f"SYST_CB_STAGE_BEGIN stage=rescue run={RUN_ID} serial={EXPECTED_SERIAL}")
    meta_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/syst-cb-meta-data")
    zipapp = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("/tmp/syst.pyz")
    try:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise RuntimeError(f"require_root_euid:{os.geteuid()}")
        verify_vmware_env()
        verify_meta_run_id(meta_path)
        disk = select_verified_unique_disk()
        record("guard_and_tail_sentinel", "PASS", 0, f"disk={disk['path']} size={disk['size_bytes']} serial={disk['dev_serial']}")
    except Exception as exc:
        record("guard_and_tail_sentinel", "FAIL", 3, repr(exc))
        emit(f"SYST_CB_STAGE_END stage=rescue run={RUN_ID} exit=3")
        return 3

    if not zipapp.is_file():
        record("locate_zipapp", "FAIL", 2, f"missing:{zipapp}")
        emit(f"SYST_CB_STAGE_END stage=rescue run={RUN_ID} exit=2")
        return 2

    try:
        sys.path.insert(0, str(zipapp))
        import labdisk
        import linuxfs
        import offline
        import remedies
        import repair
        import simulation
        import skills
        import storage
        import treatment
        record("import_service_deps", "PASS", 0, f"mods=9 repairs_dir={labdisk.REPAIRS}")

        rows = storage.discover(storage.inventory())
        target_disk_path = disk["path"]
        matches = [
            r for r in rows
            if r.get("disk") == target_disk_path
            and r.get("type") == "part"
            and r.get("fs") == "ext4"
            and r.get("os")
            and r.get("selectable")
        ]
        if len(matches) != 1:
            diag_rows = [
                {
                    "path": r.get("path"),
                    "disk": r.get("disk"),
                    "type": r.get("type"),
                    "fs": r.get("fs"),
                    "mounts": r.get("mounts"),
                    "protected": r.get("protected"),
                    "conflict": r.get("conflict"),
                    "ro": r.get("ro"),
                    "uuid": r.get("uuid"),
                    "os": r.get("os"),
                    "selectable": r.get("selectable"),
                    "status": r.get("status"),
                }
                for r in rows
            ]
            record("discover_diag", "FAIL", 1, json.dumps(diag_rows, ensure_ascii=False)[:1200])
            raise RuntimeError(f"target_root_not_selectable:count={len(matches)}")
        root_row = matches[0]
        token = simulation.identity(root_row)

        # 通过 labdisk 真实入口 direct_target 核对身份与组约束
        verified_root, verified_group = labdisk.direct_target(token)
        if verified_root.get("path") != root_row["path"] or verified_root.get("uuid") != root_row["uuid"]:
            raise RuntimeError("labdisk_direct_target_identity_mismatch")
        record(
            "discover_target",
            "PASS",
            0,
            f"path={root_row['path']} uuid={root_row['uuid']} group={len(verified_group)}",
        )

        before_bytes = read_fstab_readonly(root_row["path"])
        before_sha = hashlib.sha256(before_bytes).hexdigest()
        record("snapshot_before", "PASS", 0, f"sha={before_sha[:12]}")

        # 第一次：真实 direct_repair，自动输入空回车触发取消，验证配置未被改动
        with patch("builtins.input", return_value=""):
            rc_cancel = labdisk.direct_repair(token, guided=False)
        after_cancel_bytes = read_fstab_readonly(root_row["path"])
        if rc_cancel != 0 or after_cancel_bytes != before_bytes:
            raise RuntimeError(f"cancel_check_failed:rc={rc_cancel} changed={after_cancel_bytes != before_bytes}")
        record("direct_repair_cancel", "PASS", 0, "fstab_unchanged_after_cancel")

        # 第二次：真实 direct_repair，自动输入精确设备路径触发显式审批修复
        with patch("builtins.input", return_value=root_row["path"]):
            rc_apply = labdisk.direct_repair(token, guided=False)
        after_apply_bytes = read_fstab_readonly(root_row["path"])
        after_text = after_apply_bytes.decode("utf-8", errors="replace")
        if rc_apply != 0 or EFI_GOOD_UUID not in after_text or EFI_BAD_UUID in after_text:
            raise RuntimeError(f"apply_check_failed:rc={rc_apply}")

        # 校验真实备份文件与审计记录
        backup_dir = labdisk.REPAIRS / root_row["uuid"]
        backup_file = backup_dir / f"{before_sha}.before"
        if not backup_file.is_file() or backup_file.read_bytes() != before_bytes:
            raise RuntimeError(f"backup_verify_failed:{backup_file}")
        audit_ok, audit_events = verify_audit_events(
            backup_dir / "audit.jsonl",
            ("repair-cancelled", "repair-verified"),
        )
        if not audit_ok:
            raise RuntimeError(f"audit_events_incomplete:{audit_events}")
        record(
            "direct_repair_apply",
            "PASS",
            0,
            f"backup={backup_file.name} new_uuid={EFI_GOOD_UUID} audit={len(audit_events)}",
        )

        # 再次核验头尾哨兵未被破坏
        verify_disk_sentinels(target_disk_path)
        record("post_sentinels", "PASS", 0, "head_and_tail_intact")
        emit(f"SYST_CB_STAGE_END stage=rescue run={RUN_ID} exit=0")
        return 0
    except Exception as exc:
        record("rescue_failed", "FAIL", 1, repr(exc))
        emit(traceback.format_exc()[-1000:])
        emit(f"SYST_CB_STAGE_END stage=rescue run={RUN_ID} exit=1")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def build_rescue_guest_script(
    *,
    run_id: str,
    serial: str,
    disk_size_bytes: int,
    head_offset: int,
    tail_offset: int,
    head_nonce: str,
    tail_nonce: str,
) -> str:
    """生成 stage 3 (`rescue`) 客机脚本：复核尾部哨兵后调用 SysTraveler 真实 direct_repair。"""
    guard = _shared_guest_guard_code(
        stage="rescue",
        run_id=run_id,
        serial=serial,
        disk_size_bytes=disk_size_bytes,
        head_offset=head_offset,
        tail_offset=tail_offset,
        head_nonce=head_nonce,
        tail_nonce=tail_nonce,
    )
    return _render_template(_RESCUE_SCRIPT_TEMPLATE, {"__GUARD_CODE__": guard})


def build_stage_vmx_text(
    *,
    stage: str,
    run_id: str,
    vmdk_path: str,
    serial_log: str,
    nvram_path: str,
    ubuntu_iso: str | None = None,
    cidata_iso: str | None = None,
    memory_mb: int = 4096,
    vcpus: int = 2,
) -> str:
    """生成指定阶段的独立 UEFI 无网 VMX。

    - `factory` / `rescue`：挂载只读 Ubuntu ISO（sata0:0）+ 只读 CIDATA ISO（sata0:1）+ 共享测试盘（sata0:2），从光盘启动。
    - `broken` / `repaired`：仅挂载共享测试盘（sata0:2），无任何 ISO，从硬盘冷启动。
    """
    validate_run_id(run_id)
    if stage not in STAGE_ORDER:
        raise ValueError(f"未知阶段：{stage!r}")
    uses_iso = stage in ("factory", "rescue")
    if uses_iso and (not ubuntu_iso or not cidata_iso):
        raise ValueError(f"阶段 {stage} 必须同时提供 ubuntu_iso 与 cidata_iso")

    lines = [
        '.encoding = "UTF-8"',
        'config.version = "8"',
        'virtualHW.version = "20"',
        'uuid.action = "create"',
        f'displayName = "SysTraveler-EFI-ColdBoot-{stage}-{_vmx_quote(run_id)}"',
        'guestOS = "ubuntu-64"',
        'firmware = "efi"',
        'uefi.secureBoot.enabled = "FALSE"',
        f'nvram = "{_vmx_quote(_vmx_path(nvram_path))}"',
        f'memsize = "{int(memory_mb)}"',
        f'numvcpus = "{int(vcpus)}"',
        # 严格禁止网卡、USB、共享文件夹、声卡、软驱与剪贴板/拖放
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
        'sata0.present = "TRUE"',
    ]
    if uses_iso:
        # cdrom-image 本身只读，不设 readOnly 属性，避免 VMware 报错不支持 guestReadOnly
        lines.extend([
            'sata0:0.present = "TRUE"',
            'sata0:0.deviceType = "cdrom-image"',
            f'sata0:0.fileName = "{_vmx_quote(_vmx_path(str(ubuntu_iso)))}"',
            'sata0:0.startConnected = "TRUE"',
            'sata0:1.present = "TRUE"',
            'sata0:1.deviceType = "cdrom-image"',
            f'sata0:1.fileName = "{_vmx_quote(_vmx_path(str(cidata_iso)))}"',
            'sata0:1.startConnected = "TRUE"',
        ])
    lines.extend([
        'sata0:2.present = "TRUE"',
        'sata0:2.deviceType = "disk"',
        f'sata0:2.fileName = "{_vmx_quote(_vmx_path(vmdk_path))}"',
        'sata0:2.startConnected = "TRUE"',
        f'bios.bootOrder = "{"cdrom" if uses_iso else "hdd"}"',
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
    return "\n".join(lines)


def prepare_coldboot_bundle(
    *,
    smoke_root: Path = DEFAULT_COLDBOOT_ROOT,
    src_dir: Path = SRC_DIR,
    ubuntu_iso: str = DEFAULT_UBUNTU_ISO,
    vmrun_path: str = DEFAULT_VMRUN,
    run_id: str | None = None,
    serial: str | None = None,
    disk_size_mib: int = DEFAULT_DISK_SIZE_MIB,
) -> dict[str, object]:
    """在 `smoke_root/<run_id>` 下生成四阶段隔离 UEFI 冷启动验收材料，不启动虚拟机。"""
    rid = validate_run_id(run_id or generate_run_id())
    disk_serial = validate_disk_serial(serial or generate_disk_serial())

    _ensure_safe_dir(smoke_root)
    run_dir = smoke_root / rid
    if run_dir.exists() or run_dir.is_symlink():
        raise FileExistsError(f"目标目录已存在，拒绝覆盖：{run_dir}")
    run_dir.mkdir(parents=False, exist_ok=False)

    disk_info = create_marked_flat_disk(
        run_dir=run_dir,
        run_id=rid,
        serial=disk_serial,
        disk_size_mib=disk_size_mib,
    )
    zipapp_bytes = build_syst_zipapp_bytes(src_dir)

    # 构造 factory 与 rescue 两个阶段的独立脚本与 CIDATA ISO
    factory_py_text = build_factory_guest_script(
        run_id=rid,
        serial=disk_serial,
        disk_size_bytes=int(disk_info["disk_size_bytes"]),
        head_offset=int(disk_info["head_offset"]),
        tail_offset=int(disk_info["tail_offset"]),
        head_nonce=str(disk_info["head_nonce"]),
        tail_nonce=str(disk_info["tail_nonce"]),
    )
    compile(factory_py_text, "factory.py", "exec")

    rescue_py_text = build_rescue_guest_script(
        run_id=rid,
        serial=disk_serial,
        disk_size_bytes=int(disk_info["disk_size_bytes"]),
        head_offset=int(disk_info["head_offset"]),
        tail_offset=int(disk_info["tail_offset"]),
        head_nonce=str(disk_info["head_nonce"]),
        tail_nonce=str(disk_info["tail_nonce"]),
    )
    compile(rescue_py_text, "rescue.py", "exec")

    stages_manifest: dict[str, dict[str, str]] = {}
    for stage in STAGE_ORDER:
        vmx_path = run_dir / f"efi-coldboot-{stage}-{rid}.vmx"
        serial_log = run_dir / f"serial-{stage}.log"
        nvram_path = run_dir / f"nvram-{stage}.nvram"
        stage_entry: dict[str, str] = {
            "vmx": str(vmx_path),
            "serial_log": str(serial_log),
            "nvram": str(nvram_path),
        }
        if stage in ("factory", "rescue"):
            script_name = f"{stage}.py"
            meta_bytes = build_stage_meta_data(stage, rid, disk_serial).encode("utf-8")
            user_bytes = build_stage_user_data(stage, rid, script_name).encode("utf-8")
            script_bytes = (factory_py_text if stage == "factory" else rescue_py_text).encode("utf-8")
            cidata_files = {
                "meta-data": meta_bytes,
                "user-data": user_bytes,
                "vendor-data": b"",
                script_name: script_bytes,
            }
            if stage == "rescue":
                cidata_files["syst.pyz"] = zipapp_bytes
            cidata_bytes = build_iso9660_cidata(cidata_files)
            cidata_path = run_dir / f"cidata-{stage}.iso"
            cidata_path.write_bytes(cidata_bytes)
            (run_dir / f"meta-data-{stage}").write_bytes(meta_bytes)
            (run_dir / f"user-data-{stage}").write_bytes(user_bytes)
            (run_dir / script_name).write_bytes(script_bytes)
            stage_entry["cidata_iso"] = str(cidata_path)
            stage_entry["cidata_sha256"] = hashlib.sha256(cidata_bytes).hexdigest()
            vmx_text = build_stage_vmx_text(
                stage=stage,
                run_id=rid,
                vmdk_path=str(disk_info["vmdk"]),
                serial_log=str(serial_log),
                nvram_path=str(nvram_path),
                ubuntu_iso=ubuntu_iso,
                cidata_iso=str(cidata_path),
            )
        else:
            vmx_text = build_stage_vmx_text(
                stage=stage,
                run_id=rid,
                vmdk_path=str(disk_info["vmdk"]),
                serial_log=str(serial_log),
                nvram_path=str(nvram_path),
            )
        vmx_path.write_text(vmx_text, encoding="utf-8", newline="\n")
        stages_manifest[stage] = stage_entry

    manifest: dict[str, object] = {
        "run_id": rid,
        "run_dir": str(run_dir),
        "serial": disk_serial,
        "efi_good_uuid": EFI_GOOD_UUID,
        "efi_bad_uuid": EFI_BAD_UUID,
        "disk": disk_info,
        "stages": stages_manifest,
        "ubuntu_iso_reference": ubuntu_iso,
        "vmrun_reference": vmrun_path,
        "syst_zipapp_sha256": hashlib.sha256(zipapp_bytes).hexdigest(),
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def format_guidance(manifest: dict[str, object] | None = None) -> str:
    """输出四阶段人工独立启动指引与串口日志查看命令（脚本不调用 vmrun）。"""
    if manifest is None:
        return (
            "SysTraveler 完全本地 VMware UEFI 冷启动前后验收准备工具\n"
            f"输出根目录：{DEFAULT_COLDBOOT_ROOT}\n"
            "用法：python -B scripts/efi_coldboot.py --prepare\n"
            "安全说明：脚本仅生成隔离材料与新建带哨兵虚拟盘，不会调用 vmrun 或访问真实设备。\n"
            "详见文档：doc/evaluation.md\n"
        )
    vmrun = PureWindowsPath(str(manifest["vmrun_reference"]))
    stages = manifest["stages"]
    assert isinstance(stages, dict)
    disk = manifest["disk"]
    assert isinstance(disk, dict)
    lines = [
        f"已生成四阶段 UEFI 冷启动验收目录：{manifest['run_dir']}",
        f"  run-id    : {manifest['run_id']}",
        f"  序列号    : {manifest['serial']}",
        f"  虚拟盘    : {disk['vmdk']} ({disk['disk_size_mib']} MiB monolithicFlat)",
        f"  参考 ISO  : {manifest['ubuntu_iso_reference']}（未访问）",
        "",
        "请按顺序手动独立启动每个阶段（确认上一阶段已完全关机后再启动下一阶段）：",
    ]
    for idx, stage in enumerate(STAGE_ORDER, 1):
        entry = stages[stage]
        lines.append(f'  [{idx}] {stage}: "{vmrun}" -T ws start "{entry["vmx"]}" nogui')
        lines.append(f'      串口: Get-Content -Path "{entry["serial_log"]}" -Wait -Tail 50')
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="efi_coldboot.py",
        description="生成完全本地 VMware UEFI 冷启动前后验收四阶段 VMX、CIDATA ISO 与新建带哨兵虚拟盘（不启动虚拟机）。",
    )
    parser.add_argument(
        "--prepare",
        action="store_true",
        help="在工作区父目录 .vm-smoke/ 下新建随机目录并生成全部隔离材料（不在仓库内生成）。",
    )
    parser.add_argument(
        "--disk-size-mib",
        type=int,
        default=DEFAULT_DISK_SIZE_MIB,
        help=f"新建测试虚拟盘容量（MiB，默认 {DEFAULT_DISK_SIZE_MIB}）。",
    )
    parser.add_argument(
        "--ubuntu-iso",
        default=DEFAULT_UBUNTU_ISO,
        help="写入 factory/rescue VMX 的只读 Ubuntu Live Server ISO 路径（脚本不读取该文件）。",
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
    manifest = prepare_coldboot_bundle(
        smoke_root=DEFAULT_COLDBOOT_ROOT,
        src_dir=SRC_DIR,
        ubuntu_iso=args.ubuntu_iso,
        vmrun_path=args.vmrun,
        run_id=args.run_id,
        disk_size_mib=args.disk_size_mib,
    )
    print(format_guidance(manifest))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
