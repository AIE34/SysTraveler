"""SysTraveler 2.7 跨发行版兼容性自动回归矩阵工具（纯标准库）。

设计原则：
1. 严格区分两张结果表：
   - synthetic：在独立临时目录中构建的合成样本，真实调用探测、诊断、注入、修复、回读与回退 API。
   - image_qemu：用户显式通过 --manifest 提供的本地只读镜像 QEMU 启动场景；未提供或前置条件不满足时
     一律标记 not_run / skipped / blocked，绝不虚构成功或计入已测分母。
2. 零副作用、无网络、不扫描真实块设备、不触碰仓库外默认路径。
3. 逐例输出结构化 JSON 证据与四个严格指标：
   - 识别率（recognition_rate）
   - 自动修复成功率（auto_repair_success_rate）
   - 修复后启动成功率（post_repair_boot_success_rate）
   - 误修改次数（false_modifications）
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
from unittest import mock

# 确保直接运行 `python scripts/compat_matrix.py` 或由 unittest 导入时均可解析 src/ 模块。
REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import faults  # noqa: E402
import host  # noqa: E402
import linuxfs  # noqa: E402
import offline  # noqa: E402
import remedies  # noqa: E402
import repair  # noqa: E402
import storage  # noqa: E402
import targets  # noqa: E402
import treatment  # noqa: E402
import uefi_lab  # noqa: E402

SCHEMA_VERSION = "syst.compat.matrix/2"
CONFIRM_IMAGE_MATRIX_PHRASE = "CONFIRM-ISOLATED-COPY"
EXECUTED_STATUSES = frozenset({"passed", "failed", "error", "timeout"})
ALLOWED_STATUSES = frozenset({
    "passed", "failed", "error", "timeout", "not_run", "skipped", "blocked",
})
IMAGE_ACTIONS = ("boot_only", "fault_cycle")


@dataclass(frozen=True)
class SampleSpec:
    """跨发行版合成样本定义，至少覆盖 7 类典型发行版与文件系统组合。"""
    id: str
    distro: str
    filesystem: str
    layout: str
    os_id: str
    os_release: str | None
    fault_key: str | None
    repair_applicable: bool
    boot_check_mode: str = "not_run"
    is_windows: bool = False
    is_lvm: bool = False
    is_efi_case: bool = False
    btrfs_subvol: str | None = None
    notes: tuple[str, ...] = ()


# 7 个必选跨发行版核心样本。
CORE_SAMPLES: tuple[SampleSpec, ...] = (
    SampleSpec(
        id="ubuntu-24.04-ext4",
        distro="Ubuntu 24.04",
        filesystem="ext4",
        layout="gpt-separate-boot",
        os_id="ubuntu",
        os_release=(
            'NAME="Ubuntu"\n'
            'VERSION_ID="24.04"\n'
            'VERSION_CODENAME=noble\n'
            'ID=ubuntu\n'
            'PRETTY_NAME="Ubuntu 24.04.5 LTS"\n'
        ),
        fault_key="updates",
        repair_applicable=True,
        notes=("同时覆盖 /boot ext4 UUID 失配修复与 ubuntu.sources 软件源修复闭环",),
    ),
    SampleSpec(
        id="debian-13-ext4",
        distro="Debian 13",
        filesystem="ext4",
        layout="gpt-separate-boot",
        os_id="debian",
        os_release=(
            'NAME="Debian GNU/Linux"\n'
            'VERSION_ID="13"\n'
            'VERSION_CODENAME=trixie\n'
            'ID=debian\n'
            'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
        ),
        fault_key="keyboard",
        repair_applicable=True,
        notes=("验证 Debian 不误套用 Ubuntu 软件源规则（remedies.propose 返回 None）",),
    ),
    SampleSpec(
        id="openeuler-24.03-xfs",
        distro="openEuler 24.03",
        filesystem="xfs",
        layout="gpt-single-xfs",
        os_id="openEuler",
        os_release=(
            'NAME="openEuler"\n'
            'VERSION_ID="24.03"\n'
            'ID="openEuler"\n'
            'PRETTY_NAME="openEuler 24.03 (LTS-SP3)"\n'
        ),
        fault_key="clock",
        repair_applicable=True,
        notes=("验证 XFS norecovery 挂载选项、超级块/日志解析及脏日志拒绝写入",),
    ),
    SampleSpec(
        id="rocky-9-xfs-lvm",
        distro="Rocky 9",
        filesystem="xfs",
        layout="gpt-lvm-linear",
        os_id="rocky",
        os_release=(
            'NAME="Rocky Linux"\n'
            'VERSION_ID="9.4"\n'
            'ID="rocky"\n'
            'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n'
        ),
        fault_key="logs",
        repair_applicable=True,
        is_lvm=True,
        notes=("验证单盘线性已激活 LV 准入、未激活 PV 仅报告不激活、跨盘 LV 拒绝",),
    ),
    SampleSpec(
        id="fedora-btrfs",
        distro="Fedora",
        filesystem="btrfs",
        layout="gpt-btrfs-subvol",
        os_id="fedora",
        os_release=(
            'NAME="Fedora Linux"\n'
            'VERSION_ID="41"\n'
            'ID=fedora\n'
            'PRETTY_NAME="Fedora Linux 41 (Workstation Edition)"\n'
        ),
        fault_key="hostname",
        repair_applicable=True,
        btrfs_subvol="root",
        notes=("验证 Btrfs nologreplay、根子卷 root 唯一识别及多设备 Btrfs 拒绝写入",),
    ),
    SampleSpec(
        id="arch-ext4",
        distro="Arch",
        filesystem="ext4",
        layout="gpt-uefi-vfat",
        os_id="arch",
        os_release=(
            'NAME="Arch Linux"\n'
            'ID=arch\n'
            'PRETTY_NAME="Arch Linux"\n'
        ),
        fault_key="console",
        repair_applicable=True,
        is_efi_case=True,
        notes=("验证无 VERSION_ID 解析及 /boot/efi vfat 8 位 UUID 推导（不冒充 UEFI 启动通过）",),
    ),
    SampleSpec(
        id="windows-11-ntfs",
        distro="Windows 11",
        filesystem="ntfs",
        layout="gpt-ntfs-system",
        os_id="windows",
        os_release=None,
        fault_key=None,
        repair_applicable=False,
        is_windows=True,
        notes=("Windows 仅支持只读定位与识别，离线 Linux 评估必须拒绝且零修改",),
    ),
)

# 可选镜像矩阵 runner 回调签名（用于外部/测试接入）：
# (entry: dict, workdir: Path, timeout_sec: float) -> dict
SandboxRunner = Callable[[dict[str, Any], Path, float], dict[str, Any]]
# 可选隔离客户机后端工厂 / 启动执行器（便于无 QEMU/libguestfs 环境使用假 runner 测试真实流程）
BootRunner = Callable[..., uefi_lab.BootEvidence]
GuestBackend = Any


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _snapshot_tree(root: Path) -> dict[str, str]:
    """记录临时目录内所有普通文件的相对路径 -> SHA-256，用于误修改审计。"""
    snap: dict[str, str] = {}
    if not root.exists():
        return snap
    for path in sorted(root.rglob("*")):
        try:
            meta = path.lstat()
        except OSError:
            continue
        if stat.S_ISREG(meta.st_mode):
            rel = path.relative_to(root).as_posix()
            snap[rel] = _sha256_bytes(path.read_bytes())
    return snap


def _diff_snapshots(before: dict[str, str], after: dict[str, str]) -> list[str]:
    """返回新增、删除或内容发生变化的相对路径列表。"""
    keys = sorted(set(before) | set(after))
    return [k for k in keys if before.get(k) != after.get(k)]


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _build_minimal_regf_header() -> bytes:
    """构造带合法 XOR 校验和的最小 4096 字节 regf 头，仅用于 Windows 合成样本离线只读检测。"""
    import struct
    buf = bytearray(4096)
    buf[0:4] = b"regf"
    # 主备序列号一致（表示正常卸载）
    struct.pack_into("<II", buf, 4, 1, 1)
    # 版本 1.5、根 cell 偏移 0x20、hbins_size 0（仅文件头）
    struct.pack_into("<IIIIII", buf, 20, 1, 5, 0, 1, 0x20, 0)
    name = "SYSTEM".encode("utf-16-le")
    buf[48:48 + len(name)] = name
    checksum = 0
    for offset in range(0, 508, 4):
        checksum ^= struct.unpack_from("<I", buf, offset)[0]
    checksum &= 0xFFFFFFFF
    struct.pack_into("<I", buf, 508, checksum)
    return bytes(buf)


def _build_minimal_pe_header() -> bytes:
    """构造最小合法 MZ/PE x86_64 头，仅用于 Windows 合成样本引导文件只读检测。"""
    import struct
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x44, 0x8664)
    return bytes(buf)


def _needs_posix_compat() -> bool:
    """判断当前运行宿主是否缺少 POSIX 专有符号或非 root 身份（仅用于临时合成目录）。"""
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "fchown"):
        return True
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return True
    return False


@contextmanager
def _synthetic_fs_compat(allowed_root: Path):
    """仅在临时合成目录范围内补齐 Windows/非 root 缺失的 POSIX 语义，不修改源码。

    生产环境（Linux root）完全跳过此垫片，直接执行 src/repair.py 原生实现。
    """
    shims: list[str] = []
    if not _needs_posix_compat():
        yield shims
        return

    resolved_root = allowed_root.resolve()

    def _ensure_in_root(target: Path) -> None:
        resolved = target.resolve()
        try:
            resolved.relative_to(resolved_root)
        except ValueError as exc:
            raise ValueError(f"合成测试越界访问被拒绝: {resolved}") from exc

    def _compat_private_file(path: Path) -> Path:
        _ensure_in_root(path)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("合成测试文件权限或类型异常")
        return path

    def _compat_sync_directory(path: Path) -> None:
        _ensure_in_root(Path(path))

    def _compat_atomic(file: Path, before: bytes, after: bytes) -> None:
        _ensure_in_root(file)
        if file.read_bytes() != before:
            raise ValueError("配置已变化，请重新检查")
        fd, name = tempfile.mkstemp(dir=file.parent)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(after)
                out.flush()
                os.fsync(out.fileno())
            os.replace(name, file)
        finally:
            Path(name).unlink(missing_ok=True)

    def _compat_audit(directory: Path, action: str, before: bytes, after: bytes, **details) -> None:
        _ensure_in_root(directory)
        record = dict(
            time=time.time(),
            action=action,
            user="synthetic",
            before=repair.digest(before),
            after=repair.digest(after),
            **details,
        )
        with (directory / "audit.jsonl").open("a", encoding="utf-8") as out:
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
            out.flush()

    shims.extend(["private_file", "sync_directory", "atomic", "audit"])
    with mock.patch.object(repair, "private_file", _compat_private_file), \
            mock.patch.object(repair, "sync_directory", _compat_sync_directory), \
            mock.patch.object(repair, "atomic", _compat_atomic), \
            mock.patch.object(repair, "audit", _compat_audit), \
            mock.patch.object(treatment, "private_file", _compat_private_file), \
            mock.patch.object(treatment, "sync_directory", _compat_sync_directory), \
            mock.patch.object(treatment, "atomic", _compat_atomic), \
            mock.patch.object(treatment, "audit", _compat_audit):
        yield shims


def _healthy_configs(spec: SampleSpec) -> dict[str, str]:
    """生成对应发行版的健康基线配置文件内容。"""
    if spec.is_windows:
        return {}
    files = {
        "etc/hostname": "syst-lab-node\n",
        "etc/hosts": "127.0.0.1 localhost\n127.0.1.1 syst-lab-node\n",
        "etc/default/keyboard": 'XKBMODEL="pc105"\nXKBLAYOUT="us"\n',
        "etc/systemd/timesyncd.conf": "[Time]\n#NTP=\n",
        "etc/logrotate.conf": "weekly\nrotate 4\ncreate\n",
        "etc/default/console-setup": 'ACTIVE_CONSOLES="/dev/tty[1-6]"\nCHARMAP="UTF-8"\n',
        "etc/apt/sources.list.d/ubuntu.sources": (
            "Types: deb\n"
            "URIs: https://archive.ubuntu.com/ubuntu/\n"
            "Suites: noble noble-updates noble-backports\n"
            "Components: main universe\n"
            "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        ),
        "var/log/boot.log": "2026-12-24T08:00:00+08:00 host systemd[1]: Started boot target.\n",
        "var/log/syslog": "2026-12-24T08:00:01+08:00 host kernel: Linux booted normally.\n",
        "etc/fstab": (
            f"UUID=11111111-1111-4111-8111-111111111111 / {spec.filesystem} "
            f"{'subvol=root,' if spec.btrfs_subvol else ''}defaults 0 1\n"
            "UUID=22222222-2222-4222-8222-222222222222 /boot ext4 defaults 0 2\n"
        ),
    }
    if spec.is_efi_case:
        files["etc/fstab"] = (
            "UUID=11111111-1111-4111-8111-111111111111 / ext4 defaults 0 1\n"
            "UUID=ABCD-1234 /boot/efi vfat defaults 0 2\n"
        )
    if spec.os_release:
        files["etc/os-release"] = spec.os_release
    return files


def _build_device_tree(spec: SampleSpec) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """构建模拟 lsblk JSON 设备树，确保当前系统根盘与目标盘物理分离。"""
    current_disk = {
        "name": "sda",
        "path": "/dev/sda",
        "maj:min": "8:0",
        "type": "disk",
        "size": 40 * 2**30,
        "fstype": None,
        "uuid": None,
        "partuuid": None,
        "mountpoints": [],
        "children": [
            {
                "name": "sda1",
                "path": "/dev/sda1",
                "maj:min": "8:1",
                "type": "part",
                "size": 40 * 2**30,
                "fstype": "ext4",
                "uuid": "99999999-9999-4999-8999-999999999999",
                "partuuid": "88888888-8888-4888-8888-888888888888",
                "mountpoints": ["/"],
            }
        ],
    }

    root_uuid = "11111111-1111-4111-8111-111111111111"
    root_partuuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    boot_uuid = "22222222-2222-4222-8222-222222222222"
    efi_uuid = "ABCD-1234"

    target_children: list[dict[str, Any]] = []
    if spec.is_lvm:
        root_node = {
            "name": "rocky-root",
            "path": "/dev/mapper/rocky-root",
            "maj:min": "253:0",
            "type": "lvm",
            "size": 20 * 2**30,
            "fstype": "xfs",
            "uuid": root_uuid,
            "partuuid": root_partuuid,
            "mountpoints": [],
        }
        pv_node = {
            "name": "sdb2",
            "path": "/dev/sdb2",
            "maj:min": "8:18",
            "type": "part",
            "size": 25 * 2**30,
            "fstype": "LVM2_member",
            "uuid": "33333333-3333-4333-8333-333333333333",
            "partuuid": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "mountpoints": [],
            "children": [root_node],
        }
        target_children.append({
            "name": "sdb1",
            "path": "/dev/sdb1",
            "maj:min": "8:17",
            "type": "part",
            "size": 1024 * 2**20,
            "fstype": "ext4",
            "uuid": boot_uuid,
            "partuuid": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "mountpoints": [],
        })
        target_children.append(pv_node)
    else:
        target_children.append({
            "name": "sdb1",
            "path": "/dev/sdb1",
            "maj:min": "8:17",
            "type": "part",
            "size": 512 * 2**20,
            "fstype": "vfat" if spec.is_efi_case else "ext4",
            "uuid": efi_uuid if spec.is_efi_case else boot_uuid,
            "partuuid": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "mountpoints": [],
        })
        target_children.append({
            "name": "sdb2",
            "path": "/dev/sdb2",
            "maj:min": "8:18",
            "type": "part",
            "size": 20 * 2**30,
            "fstype": spec.filesystem,
            "uuid": root_uuid,
            "partuuid": root_partuuid,
            "mountpoints": [],
        })

    target_disk = {
        "name": "sdb",
        "path": "/dev/sdb",
        "maj:min": "8:16",
        "type": "disk",
        "size": 30 * 2**30,
        "fstype": None,
        "uuid": None,
        "partuuid": None,
        "mountpoints": [],
        "children": target_children,
    }

    expected_root = {
        "uuid": root_uuid,
        "partuuid": root_partuuid,
        "path": "/dev/mapper/rocky-root" if spec.is_lvm else "/dev/sdb2",
        "fs": spec.filesystem,
    }
    expected_boot = {
        "uuid": efi_uuid if spec.is_efi_case else boot_uuid,
        "path": "/dev/sdb1",
        "fs": "vfat" if spec.is_efi_case else "ext4",
    }
    return [current_disk, target_disk], expected_root, expected_boot


def _run_extra_fs_checks(spec: SampleSpec, sample_dir: Path) -> dict[str, Any]:
    """执行文件系统专属的只读 API 验证（XFS / Btrfs / LVM / EFI）。"""
    details: dict[str, Any] = {}
    if spec.filesystem == "xfs":
        opts = linuxfs.mount_options("xfs", write=False)
        details["ro_mount_options"] = opts
        details["has_norecovery"] = "norecovery" in opts.split(",")
        details["xfs_uuid_parse"] = linuxfs.parse_xfs_db_sb(
            "uuid = 11111111-1111-4111-8111-111111111111\n"
        )
        details["xfs_clean_parse"] = linuxfs.parse_xfs_logprint("LOG IS CLEAN\n<CLEAN>")
        details["xfs_dirty_parse"] = linuxfs.parse_xfs_logprint("dirty: 1\nneeds recovery")

        def _fake_xfs_run(cmd, timeout=8):
            if "xfs_db" in cmd[0]:
                return subprocess.CompletedProcess(
                    cmd, 0, "uuid = 11111111-1111-4111-8111-111111111111\n", "",
                )
            return subprocess.CompletedProcess(cmd, 0, "dirty: 1\n", "")

        with mock.patch.object(linuxfs, "_tool", side_effect=lambda *n: f"/usr/sbin/{n[0]}"):
            dirty_info = linuxfs.inspect_xfs(
                "/dev/sdb2",
                expected_uuid="11111111-1111-4111-8111-111111111111",
                run_cmd=_fake_xfs_run,
            )
        details["dirty_xfs_rejected"] = dirty_info["clean"] is False and dirty_info["dirty_log"] is True

    if spec.filesystem == "btrfs":
        opts = linuxfs.mount_options("btrfs", write=False, subvol=spec.btrfs_subvol)
        details["ro_mount_options"] = opts
        details["has_nologreplay"] = "nologreplay" in opts.split(",")
        btrfs_mnt = sample_dir / "btrfs_top"
        _write_text(btrfs_mnt / "root" / "etc" / "os-release", spec.os_release or "")
        (btrfs_mnt / "home").mkdir(parents=True, exist_ok=True)
        sub_name, sub_info = linuxfs.select_btrfs_root(
            btrfs_mnt,
            subvols=[
                {"id": 256, "top_level": 5, "path": "root"},
                {"id": 257, "top_level": 5, "path": "home"},
                {"id": 258, "top_level": 5, "path": ".snapshots"},
            ],
            default_subvol="root",
        )
        details["selected_subvol"] = sub_name
        details["selected_subvol_os"] = sub_info["id"] if sub_info else None
        multi = linuxfs.parse_btrfs_dump_super(
            "fsid 11111111-1111-4111-8111-111111111111\nnum_devices 2\nlog_root 0\n"
        )
        details["multi_device_detected"] = multi["num_devices"] == 2

    if spec.is_lvm:
        lvs_ok = [{
            "vg_name": "rocky", "lv_name": "root", "lv_path": "/dev/mapper/rocky-root",
            "lv_uuid": "11111111-1111-4111-8111-111111111111",
            "lv_active": "active", "lv_attr": "-wi-ao----", "segtype": "linear",
        }]
        vgs_ok = [{"vg_name": "rocky", "pv_count": "1"}]
        ok_res = linuxfs.evaluate_lvm_topology(
            {"type": "lvm", "path": "/dev/mapper/rocky-root", "uuid": "11111111-1111-4111-8111-111111111111",
             "disk": "/dev/sdb", "lvm_parents": ["/dev/sdb"]},
            lvs_rows=lvs_ok, vgs_rows=vgs_ok,
        )
        multi_res = linuxfs.evaluate_lvm_topology(
            {"type": "lvm", "path": "/dev/mapper/rocky-root", "uuid": "11111111-1111-4111-8111-111111111111",
             "disk": "/dev/sdb", "lvm_parents": ["/dev/sdb", "/dev/sdc"]},
            lvs_rows=lvs_ok, vgs_rows=vgs_ok,
        )
        inactive_pv = linuxfs.evaluate_lvm_topology({"type": "part", "fs": "LVM2_member"})
        details["lvm_linear_admitted"] = ok_res["single_disk"] is True
        details["lvm_multi_disk_rejected"] = multi_res["single_disk"] is False
        details["lvm_inactive_pv_rejected"] = inactive_pv["active"] is False

    return details


def _check_fstab_repair_plan(spec: SampleSpec, rows: list[dict[str, Any]], root_row: dict[str, Any],
                             healthy_fstab: str, expected_boot: dict[str, Any]) -> dict[str, Any]:
    """独立构造 /boot 或 /boot/efi UUID 失配故障并验证修复方案推导。"""
    if spec.is_efi_case:
        bad_fstab = healthy_fstab.replace("UUID=" + expected_boot["uuid"], "UUID=DEAD-BEEF", 1)
        diag_before = repair.diagnose(bad_fstab.encode("utf-8"), rows, root_row)
        fixed_bytes, candidate = repair.plan_efi(bad_fstab.encode("utf-8"), rows, root_row, expected_boot["uuid"])
        diag_after = repair.diagnose(fixed_bytes, rows, root_row)
        return {
            "kind": "efi_vfat_uuid",
            "before_status": diag_before.status,
            "after_status": diag_after.status,
            "candidate_path": candidate["path"],
            "passed": (diag_before.status == "risk" and diag_after.status == "clear"
                       and candidate["uuid"].lower() == expected_boot["uuid"].lower()),
        }
    bad_fstab = healthy_fstab.replace("UUID=" + expected_boot["uuid"],
                                      "UUID=00000000-0000-4000-8000-000000000000", 1)
    diag_before = repair.diagnose(bad_fstab.encode("utf-8"), rows, root_row)
    fixed_bytes, candidate = repair.plan(bad_fstab.encode("utf-8"), rows, root_row, expected_boot["uuid"])
    diag_after = repair.diagnose(fixed_bytes, rows, root_row)
    return {
        "kind": "boot_ext4_uuid",
        "before_status": diag_before.status,
        "after_status": diag_after.status,
        "candidate_path": candidate["path"],
        "passed": (diag_before.status == "risk" and diag_after.status == "clear"
                   and candidate["uuid"].lower() == expected_boot["uuid"].lower()),
    }


def _read_audit_actions(folder: Path) -> list[str]:
    log_path = folder / "audit.jsonl"
    if not log_path.is_file():
        return []
    actions = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            actions.append(json.loads(line).get("action", ""))
        except ValueError:
            continue
    return actions


def run_synthetic_sample(spec: SampleSpec, workdir: Path, timeout_sec: float) -> dict[str, Any]:
    """在独立临时目录内真实调用探测/诊断/注入/修复/回读/回退 API。"""
    started = time.monotonic()
    sample_dir = workdir / "synthetic" / spec.id
    root_dir = sample_dir / "rootfs"
    audit_dir = sample_dir / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    root_dir.mkdir(parents=True, exist_ok=True)

    result: dict[str, Any] = {
        "id": spec.id,
        "distro": spec.distro,
        "filesystem": spec.filesystem,
        "layout": spec.layout,
        "table": "synthetic",
        "status": "error",
        "elapsed_ms": 0,
        "timeout_sec": timeout_sec,
        "recognition": {
            "applicable": True,
            "passed": False,
            "expected_os_id": spec.os_id,
            "detected_os_id": None,
            "status_text": "",
            "selectable": False,
            "evidence": {},
        },
        "diagnosis": {
            "applicable": True,
            "passed": False,
            "assessment": "",
            "risks": [],
            "gaps": [],
            "repair_candidates": [],
            "fstab_status": None,
        },
        "injection": {"applicable": spec.repair_applicable, "performed": False, "fault_key": spec.fault_key, "details": {}},
        "repair": {
            "applicable": spec.repair_applicable,
            "performed": False,
            "verified": False,
            "readback_ok": False,
            "backup_verified": False,
            "details": {},
        },
        "rollback": {
            "applicable": spec.repair_applicable,
            "performed": False,
            "restored_ok": False,
            "audit_events": [],
        },
        "boot_verification": {
            "applicable": False,
            "executed": False,
            "status": "not_run",
            "evidence": "纯合成临时测试不执行 QEMU 启动，避免虚构启动成功率",
        },
        "false_modifications": 0,
        "untouched_files_checked": 0,
        "mutated_paths": [],
        "platform_compat_shims": [],
        "error": None,
        "notes": list(spec.notes),
    }

    try:
        # 1. 构建合成目标根目录与基线文件
        healthy_files = _healthy_configs(spec)
        if spec.is_windows:
            _write_bytes(root_dir / "Windows/System32/ntoskrnl.exe", _build_minimal_pe_header())
            _write_bytes(root_dir / "Windows/System32/winload.efi", _build_minimal_pe_header())
            _write_bytes(root_dir / "Windows/System32/config/SYSTEM", _build_minimal_regf_header())
            _write_bytes(root_dir / "EFI/Microsoft/Boot/BCD", _build_minimal_regf_header())
            _write_bytes(root_dir / "EFI/Microsoft/Boot/bootmgfw.efi", _build_minimal_pe_header())
        else:
            for rel, content in healthy_files.items():
                _write_text(root_dir / rel, content)
            _write_bytes(root_dir / "boot/vmlinuz-synthetic", b"synthetic-kernel")

        # 2. 探测阶段：真实调用 host.release / targets.identify / storage.discover / linuxfs.*
        tree, expected_root, _expected_boot = _build_device_tree(spec)

        def _fake_probe(row):
            if row["path"] == expected_root["path"]:
                return targets.identify(root_dir)
            return None

        rows = storage.discover(tree, reader=_fake_probe)
        matched_rows = [r for r in rows if r["path"] == expected_root["path"]]
        if len(matched_rows) != 1:
            raise AssertionError(f"未能唯一定位目标设备: {expected_root['path']}")
        root_row = matched_rows[0]
        identified = targets.identify(root_dir)
        extra_fs = _run_extra_fs_checks(spec, sample_dir)

        rec = result["recognition"]
        rec["detected_os_id"] = (identified or {}).get("id")
        rec["status_text"] = root_row.get("status", "")
        rec["selectable"] = bool(root_row.get("selectable"))
        rec["evidence"] = {
            "discover_os_id": (root_row.get("os") or {}).get("id"),
            "protected": bool(root_row.get("protected")),
            "fs_checks": extra_fs,
        }
        rec_ok = (
            rec["detected_os_id"] == spec.os_id
            and rec["evidence"]["discover_os_id"] == spec.os_id
            and rec["selectable"] is True
            and rec["evidence"]["protected"] is False
        )
        if spec.filesystem == "xfs":
            rec_ok = rec_ok and extra_fs.get("has_norecovery") and extra_fs.get("dirty_xfs_rejected")
        if spec.filesystem == "btrfs":
            rec_ok = rec_ok and extra_fs.get("has_nologreplay") and extra_fs.get("selected_subvol") == spec.btrfs_subvol \
                and extra_fs.get("multi_device_detected")
        if spec.is_lvm:
            rec_ok = rec_ok and extra_fs.get("lvm_linear_admitted") and extra_fs.get("lvm_multi_disk_rejected") \
                and extra_fs.get("lvm_inactive_pv_rejected")
        if spec.is_windows:
            rec_ok = rec_ok and rec["status_text"] == "Windows 系统候选"
        rec["passed"] = bool(rec_ok)

        # 记录基线快照，用于检验误修改次数
        baseline_snap = _snapshot_tree(root_dir)

        # 3. 诊断阶段：当前不适配 Windows，仅验证 offline.assess 拒绝且零修改
        if spec.is_windows:
            dir_row = {
                "path": str(root_dir),
                "os": identified,
                "selectable": True,
            }
            rejected = False
            try:
                offline.assess(dir_row, rows)
            except ValueError as exc:
                rejected = "仅支持已识别的 Linux" in str(exc)
                result["diagnosis"]["assessment"] = str(exc)
            after_snap = _snapshot_tree(root_dir)
            mutated = _diff_snapshots(baseline_snap, after_snap)
            result["diagnosis"]["passed"] = bool(rejected)
            result["untouched_files_checked"] = len(baseline_snap)
            result["mutated_paths"] = mutated
            result["false_modifications"] = len(mutated)
            result["status"] = "passed" if (rec["passed"] and rejected and not mutated) else "failed"
            result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
            return result

        # Linux 样本：先验证健康基线 offline.assess 无风险
        dir_row = {"path": str(root_dir), "os": identified, "selectable": True}
        healthy_report = offline.assess(dir_row, rows)
        result["diagnosis"]["assessment"] = healthy_report["assessment"]
        result["diagnosis"]["gaps"] = list(healthy_report["gaps"])

        # 验证 Debian 等非 Ubuntu 系统不误套用 Ubuntu 软件源修复规则
        if spec.os_id == "debian":
            broken_ubuntu_src = healthy_files["etc/apt/sources.list.d/ubuntu.sources"].replace(
                "https://archive.ubuntu.com/ubuntu/", "invalid-source", 1,
            )
            debian_res = remedies.propose(
                "updates", broken_ubuntu_src,
                lambda name: (root_dir / name).read_text(encoding="utf-8") if (root_dir / name).is_file() else None,
            )
            if debian_res is not None:
                raise AssertionError("Debian 不应误套用 Ubuntu 软件源修复规则")
            result["notes"].append("已验证 Debian 对 Ubuntu 软件源规则返回 None（拒绝误修）")

        # 验证 /boot 或 /boot/efi fstab 诊断与方案推导（在内存中不改动原盘文件）
        fstab_plan_res = _check_fstab_repair_plan(
            spec, rows, root_row, healthy_files["etc/fstab"], _expected_boot,
        )
        result["diagnosis"]["fstab_status"] = fstab_plan_res["before_status"]
        result["repair"]["details"]["fstab_plan"] = fstab_plan_res

        # 4. 注入阶段：调用 faults.BY_KEY[fault_key].inject 构造可撤销故障
        fault = faults.BY_KEY[spec.fault_key]
        target_rel = fault.path
        target_file = root_dir / target_rel
        original_bytes = target_file.read_bytes()
        broken_bytes = fault.inject(original_bytes)
        _write_bytes(target_file, broken_bytes)
        result["injection"]["performed"] = True
        result["injection"]["details"] = {
            "target_path": target_rel,
            "before_sha256": _sha256_bytes(original_bytes),
            "broken_sha256": _sha256_bytes(broken_bytes),
            "detects_broken": fault.detects(broken_bytes.decode("utf-8")),
        }

        # 注入后真实调用 offline.assess 确认检出风险与候选修复项
        broken_report = offline.assess(dir_row, rows)
        result["diagnosis"]["risks"] = list(broken_report["risks"])
        result["diagnosis"]["repair_candidates"] = list(broken_report["repair_candidates"])
        expected_candidate = "repair." + fault.key
        diag_ok = (
            broken_report["assessment"] == "发现静态风险"
            and expected_candidate in broken_report["repair_candidates"]
            and fstab_plan_res["passed"]
        )
        result["diagnosis"]["passed"] = bool(diag_ok)

        # 5. 修复 + 回读 + 回退阶段：真实调用 treatment.evaluate & treatment.execute
        rule = remedies.INDEX[fault.key]
        repair_target = {
            "uuid": expected_root["uuid"],
            "partuuid": expected_root["partuuid"],
            "path": expected_root["path"],
        }
        untouched_before = {k: v for k, v in baseline_snap.items() if k != target_rel}

        with _synthetic_fs_compat(sample_dir) as shims:
            result["platform_compat_shims"] = shims

            @contextmanager
            def _access(_write=False):
                yield root_dir

            proposal = treatment.evaluate(rule, root_dir, rows, repair_target, lambda _r: True)
            if not isinstance(proposal, treatment.Proposal):
                raise AssertionError(f"未能生成修复方案: {fault.key}")

            executed = treatment.execute(
                audit_dir,
                proposal,
                rows,
                repair_target,
                _access,
                lambda _r: True,
                lambda _item: True,
                lambda: None,
            )
            repaired_bytes = target_file.read_bytes()
            readback_ok = (
                repaired_bytes == proposal.after
                and treatment.evaluate(rule, root_dir, rows, repair_target, lambda _r: True) is False
            )
            backup_path = audit_dir / (repair.digest(broken_bytes) + ".before")
            backup_ok = backup_path.is_file() and backup_path.read_bytes() == broken_bytes

            result["repair"]["performed"] = True
            result["repair"]["verified"] = bool(executed and readback_ok and backup_ok)
            result["repair"]["readback_ok"] = bool(readback_ok)
            result["repair"]["backup_verified"] = bool(backup_ok)
            result["repair"]["details"]["after_sha256"] = _sha256_bytes(repaired_bytes)

            # 6. 回退演练：再次写入故障字节，在复查阶段注入异常，验证 treatment.execute 自动回退并记录 repair-restored
            _write_bytes(target_file, broken_bytes)
            rb_proposal = treatment.evaluate(rule, root_dir, rows, repair_target, lambda _r: True)
            if not isinstance(rb_proposal, treatment.Proposal):
                raise AssertionError("回退演练无法重新生成修复方案")
            rb_folder = sample_dir / "audit_rollback"
            rb_folder.mkdir(parents=True, exist_ok=True)
            call_count = {"n": 0}

            def _fail_recheck_once(r, p, rs, rt, k):
                call_count["n"] += 1
                # 第 1 次为执行前重核（必须与审批一致）；第 2 次为写后复查（故意触发回退）。
                if call_count["n"] == 2:
                    raise ValueError("合成演练：模拟写后复查失败触发回退")
                return orig_eval(r, p, rs, rt, k)

            orig_eval = treatment.evaluate
            rollback_triggered = False
            with mock.patch.object(treatment, "evaluate", side_effect=_fail_recheck_once):
                try:
                    treatment.execute(
                        rb_folder,
                        rb_proposal,
                        rows,
                        repair_target,
                        _access,
                        lambda _r: True,
                        lambda _item: True,
                        lambda: None,
                    )
                except ValueError as exc:
                    rollback_triggered = "已恢复修复前配置" in str(exc)

            restored_bytes = target_file.read_bytes()
            rb_events = _read_audit_actions(rb_folder)
            result["rollback"]["performed"] = True
            result["rollback"]["restored_ok"] = bool(
                rollback_triggered
                and restored_bytes == broken_bytes
                and "repair-restored" in rb_events
            )
            result["rollback"]["audit_events"] = rb_events

            # 恢复为已修复状态，核对非目标文件零误修改
            _write_bytes(target_file, repaired_bytes)

        # 7. 误修改审计：所有非目标文件必须逐字节不变
        final_snap = _snapshot_tree(root_dir)
        untouched_after = {k: v for k, v in final_snap.items() if k != target_rel}
        mutated = _diff_snapshots(untouched_before, untouched_after)
        result["untouched_files_checked"] = len(untouched_before)
        result["mutated_paths"] = mutated
        result["false_modifications"] = len(mutated)

        elapsed_ms = (time.monotonic() - started) * 1000
        result["elapsed_ms"] = round(elapsed_ms, 2)
        if elapsed_ms > timeout_sec * 1000:
            result["status"] = "timeout"
            result["error"] = f"超出单样本超时上限 {timeout_sec}s"
            return result

        all_ok = (
            result["recognition"]["passed"]
            and result["diagnosis"]["passed"]
            and result["repair"]["verified"]
            and result["rollback"]["restored_ok"]
            and result["false_modifications"] == 0
        )
        result["status"] = "passed" if all_ok else "failed"
    except Exception as exc:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
        result["status"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def _validate_raw_image_source(raw_path: Path) -> Path:
    """只读校验用户指定的普通原始镜像文件，拒绝符号链接、重解析点与特殊文件。"""
    if not raw_path.exists() and not raw_path.is_symlink():
        raise ValueError(f"镜像文件不存在: {raw_path}")
    info = raw_path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"拒绝符号链接或重解析点: {raw_path}")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"仅支持普通镜像文件: {raw_path}")
    return raw_path.resolve(strict=True)


def _validate_manifest_entry(entry: dict[str, Any]) -> tuple[bool, str]:
    """严格校验用户提供的只读本地普通 raw 镜像清单条目，拒绝不安全路径、软链和可写声明。"""
    if not isinstance(entry, dict):
        return False, "清单条目必须为 JSON 对象"
    for field in ("id", "distro", "filesystem", "image_path", "sha256"):
        if not entry.get(field):
            return False, f"缺少必填字段: {field}"
    if entry.get("readonly") is not True:
        return False, "安全策略拒绝未显式声明 readonly=true 的镜像条目"
    raw_path = Path(str(entry["image_path"]))
    if not raw_path.is_absolute():
        return False, "镜像路径必须为绝对路径"
    if raw_path.suffix.lower() not in (".raw", ".img"):
        return False, "仅允许用户指定的普通 raw 镜像文件（.raw / .img）"
    try:
        checked = _validate_raw_image_source(raw_path)
    except (OSError, ValueError) as exc:
        return False, str(exc)
    if os.access(checked, os.W_OK) and sys.platform != "win32":
        mode = checked.stat().st_mode
        if mode & 0o222:
            return False, "镜像文件具备写权限，请先设为只读（如 chmod 0444）"
    expected_sha = str(entry["sha256"]).lower()
    if len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha):
        return False, "sha256 字段格式无效"
    actual_sha = _sha256_file(checked)
    if actual_sha != expected_sha:
        return False, f"镜像 SHA-256 不匹配: expected={expected_sha[:12]} actual={actual_sha[:12]}"
    return True, "只读普通 raw 镜像校验通过"


def load_manifest(path: Path) -> list[dict[str, Any]]:
    """读取用户显式指定的本地只读镜像清单文件。"""
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("images"), list):
        return data["images"]
    if isinstance(data, list):
        return data
    raise ValueError("清单 JSON 必须为列表或包含 images 列表的对象")


def _qemu_environment_ready(
    firmware: str = "bios",
    *,
    ovmf_code: str | None = None,
    ovmf_vars: str | None = None,
) -> tuple[bool, str]:
    """检查当前环境是否具备 Linux x86_64 QEMU/UEFI 隔离启动前置条件。"""
    if sys.platform != "linux":
        return False, "当前宿主非 Linux，无法执行 QEMU 隔离启动"
    qemu = shutil.which("qemu-system-x86_64") or shutil.which("qemu-kvm")
    if not qemu:
        return False, "缺少 qemu-system-x86_64 / qemu-kvm"
    if not shutil.which("qemu-img"):
        return False, "缺少 qemu-img"
    if not Path("/usr/bin/setpriv").is_file():
        return False, "缺少 setpriv"
    if firmware == "uefi":
        try:
            uefi_lab.find_ovmf(ovmf_code, ovmf_vars)
        except (OSError, ValueError, FileNotFoundError) as exc:
            return False, f"缺少可用 OVMF 固件: {exc}"
    return True, "QEMU 环境就绪"


def _guestfish_ready() -> tuple[bool, str]:
    """检查当前环境是否具备 libguestfs (guestfish) 离线镜像访问条件。"""
    if shutil.which("guestfish"):
        return True, "guestfish 就绪"
    return False, "缺少 libguestfs (guestfish)，无法执行镜像副本故障注入/诊断/修复"


def _is_strict_post_repair_boot_pass(ev: dict[str, Any] | None) -> bool:
    """严格判定修复后启动成功：禁止仅进程、仅内核、紧急模式或仅登录提示冒充成功。"""
    if not isinstance(ev, dict) or not ev.get("passed"):
        return False
    level = ev.get("level", "unavailable")
    if level in ("unavailable", "process_only", "kernel_only", "emergency", "login_only"):
        return False
    return level in ("boot_mounted", "esp_mounted") and (
        bool(ev.get("boot_mounted")) or bool(ev.get("esp_mounted"))
    )


def _interactive_confirm_image_matrix(entries: list[dict[str, Any]]) -> bool:
    """在交互终端下要求用户显式输入确认短语，非交互或 EOF 时默认拒绝。"""
    if not sys.stdin or not sys.stdin.isatty():
        return False
    print(f"即将对 {len(entries)} 个只读 raw 镜像创建独立副本并执行隔离验证（绝不修改源镜像）。")
    try:
        ans = input(f"请输入 {CONFIRM_IMAGE_MATRIX_PHRASE} 以确认继续: ").strip()
    except (EOFError, OSError):
        return False
    return ans == CONFIRM_IMAGE_MATRIX_PHRASE


def _empty_image_item(entry_id: str, entry: dict[str, Any] | None, timeout_sec: float) -> dict[str, Any]:
    return {
        "id": entry_id,
        "distro": entry.get("distro", "unknown") if isinstance(entry, dict) else "unknown",
        "filesystem": entry.get("filesystem", "unknown") if isinstance(entry, dict) else "unknown",
        "layout": entry.get("layout", "unknown") if isinstance(entry, dict) else "unknown",
        "table": "image_qemu",
        "action": "boot_only",
        "status": "not_run",
        "elapsed_ms": 0,
        "timeout_sec": timeout_sec,
        "source_verified": None,
        "recognition": {"applicable": False, "passed": None},
        "diagnosis": {"applicable": False, "passed": None, "risks": []},
        "injection": {"applicable": False, "performed": False, "fault_key": None},
        "repair": {
            "applicable": False,
            "performed": False,
            "verified": None,
            "readback_ok": False,
        },
        "rollback": {
            "applicable": False,
            "performed": False,
            "restored_ok": None,
            "audit_events": [],
        },
        "boot_verification": {
            "applicable": True,
            "executed": False,
            "kind": "existing_boot",
            "status": "not_run",
            "level": "unavailable",
            "evidence": "",
            "fault_boot_evidence": None,
            "cold_boot_evidence": None,
        },
        "false_modifications": 0,
        "error": None,
        "notes": [],
    }


def _execute_image_entry(
    entry: dict[str, Any],
    entry_workdir: Path,
    timeout_sec: float,
    *,
    image_action: str,
    guest_backend: GuestBackend | None = None,
    boot_runner: BootRunner | None = None,
) -> dict[str, Any]:
    """已移除独立 sandbox_lab；未接入外部 runner 时统一安全跳过。"""
    entry_id = str(entry["id"])
    item = _empty_image_item(entry_id, entry, timeout_sec)
    firmware = str(entry.get("firmware") or "bios")
    ovmf_code = entry.get("ovmf_code")
    ovmf_vars = entry.get("ovmf_vars")
    fault_key = entry.get("fault") or entry.get("fault_key")
    # 默认仅验证已有镜像启动；仅在显式要求 fault_cycle 且清单提供故障键时执行完整故障闭环
    entry_action = str(entry.get("action") or image_action)
    if entry_action not in IMAGE_ACTIONS:
        item["status"] = "blocked"
        item["error"] = f"不支持的镜像操作模式: {entry_action}"
        item["boot_verification"]["status"] = "blocked"
        item["boot_verification"]["evidence"] = item["error"]
        return item
    if entry_action == "fault_cycle" and not fault_key:
        entry_action = "boot_only"
        item["notes"].append("清单未指定 fault，已自动降级为仅验证已有镜像启动（boot_only）")

    item["action"] = entry_action
    item["boot_verification"]["kind"] = "post_repair_boot" if entry_action == "fault_cycle" else "existing_boot"
    item["status"] = "skipped"
    item["boot_verification"]["status"] = "skipped"
    item["boot_verification"]["evidence"] = (
        "已移除独立 sandbox_lab；真实镜像实验请使用专业模式独立副本与 QEMU 隔离启动流程"
    )
    item["notes"].append("未接入独立 sandbox_lab runner，已安全跳过")
    return item


def run_manifest_entries(
    entries: list[dict[str, Any]],
    workdir: Path,
    timeout_sec: float,
    *,
    dry_run: bool = False,
    allow_real_images: bool = False,
    confirm_token: str | None = None,
    approver: Callable[[list[dict[str, Any]]], bool] | None = None,
    image_action: str = "boot_only",
    guest_backend: GuestBackend | None = None,
    boot_runner: BootRunner | None = None,
    sandbox_runner: SandboxRunner | None = None,
) -> list[dict[str, Any]]:
    """处理用户提供的只读普通 raw 镜像清单（已移除独立 sandbox_lab；支持可选 runner 回调，严格分表）。"""
    results: list[dict[str, Any]] = []
    if not entries:
        return [
            {
                **_empty_image_item(spec.id, {
                    "distro": spec.distro,
                    "filesystem": spec.filesystem,
                    "layout": spec.layout,
                }, timeout_sec),
                "boot_verification": {
                    "applicable": True,
                    "executed": False,
                    "kind": "existing_boot",
                    "status": "not_run",
                    "level": "unavailable",
                    "evidence": "未通过 --manifest 提供本地只读独立镜像，未执行 QEMU 启动",
                    "fault_boot_evidence": None,
                    "cold_boot_evidence": None,
                },
                "notes": ["未提供独立镜像清单，不计入启动成功率分母"],
            }
            for spec in CORE_SAMPLES
        ]

    # 先逐项完成只读安全校验
    validated: list[tuple[dict[str, Any], bool, str]] = []
    for entry in entries:
        ok, reason = _validate_manifest_entry(entry)
        validated.append((entry, ok, reason))

    # 显式 opt-in + 确认校验（dry_run 或可选 sandbox_runner 覆盖时按各自语义处理）
    confirmed = False
    if not dry_run and allow_real_images and sandbox_runner is None:
        if confirm_token is not None and confirm_token != "":
            # 显式传入令牌时必须严格匹配，禁止无效令牌回退至交互提示。
            confirmed = confirm_token == CONFIRM_IMAGE_MATRIX_PHRASE
        elif approver is not None:
            confirmed = bool(approver([e for e, ok, _ in validated if ok]))
        else:
            confirmed = _interactive_confirm_image_matrix([e for e, ok, _ in validated if ok])

    for idx, (entry, valid, reason) in enumerate(validated):
        entry_id = str(entry.get("id") or f"manifest-{idx}") if isinstance(entry, dict) else f"manifest-{idx}"
        item = _empty_image_item(entry_id, entry if isinstance(entry, dict) else None, timeout_sec)
        if not valid:
            item["status"] = "blocked"
            item["error"] = reason
            item["boot_verification"]["status"] = "blocked"
            item["boot_verification"]["evidence"] = reason
            results.append(item)
            continue
        if dry_run:
            item["status"] = "skipped"
            item["boot_verification"]["status"] = "skipped"
            item["boot_verification"]["evidence"] = "dry-run 仅完成只读镜像校验，未创建副本或启动 QEMU"
            item["notes"].append(reason)
            results.append(item)
            continue
        if sandbox_runner is not None:
            started = time.monotonic()
            try:
                out = sandbox_runner(entry, workdir / "image_qemu" / entry_id, timeout_sec)
                item["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
                st = out.get("status", "error")
                item["status"] = st if st in ALLOWED_STATUSES else "error"
                item["boot_verification"]["executed"] = bool(out.get("executed", st in EXECUTED_STATUSES))
                item["boot_verification"]["status"] = item["status"]
                item["boot_verification"]["evidence"] = str(out.get("evidence", ""))
                item["error"] = out.get("error")
            except Exception as exc:
                item["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
                item["status"] = "error"
                item["boot_verification"]["executed"] = True
                item["boot_verification"]["status"] = "error"
                item["error"] = f"{type(exc).__name__}: {exc}"
            results.append(item)
            continue
        if not allow_real_images:
            item["status"] = "not_run"
            item["boot_verification"]["status"] = "not_run"
            item["boot_verification"]["evidence"] = (
                "未显式传入 --run-image-matrix（opt-in），已保持只读未执行副本创建与启动"
            )
            item["notes"].append(reason)
            results.append(item)
            continue
        if not confirmed:
            item["status"] = "blocked"
            item["error"] = f"缺少有效确认（需传入 --confirm-image-matrix {CONFIRM_IMAGE_MATRIX_PHRASE}）"
            item["boot_verification"]["status"] = "blocked"
            item["boot_verification"]["evidence"] = item["error"]
            results.append(item)
            continue

        entry_workdir = workdir / "image_qemu" / entry_id
        results.append(
            _execute_image_entry(
                entry,
                entry_workdir,
                timeout_sec,
                image_action=image_action,
                guest_backend=guest_backend,
                boot_runner=boot_runner,
            )
        )
    return results


def _ratio(numerator: int, denominator: int) -> dict[str, Any]:
    """严格计算指标比例；分母为 0 时返回 null，绝不虚构 0% 或 100%。"""
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": round(numerator / denominator, 4) if denominator > 0 else None,
        "label": f"{numerator}/{denominator} ({numerator / denominator:.1%})" if denominator > 0 else "N/A (0/0, 未测)",
    }


def _compute_group_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """基于单组结果（模拟或真实）计算四个严格指标，未测/不适用样本排除在分母外。"""
    rec_exec = [
        r for r in rows
        if r.get("status") in EXECUTED_STATUSES and r.get("recognition", {}).get("applicable") is True
    ]
    rec_pass = [r for r in rec_exec if r["recognition"].get("passed") is True]

    rep_exec = [
        r for r in rows
        if r.get("status") in EXECUTED_STATUSES and r.get("repair", {}).get("applicable") is True
    ]
    rep_pass = [r for r in rep_exec if r["repair"].get("verified") is True]

    # 修复后启动成功率：仅统计真正完成注入+修复+回读后执行冷启验证的样本
    boot_exec = [
        r for r in rows
        if r.get("boot_verification", {}).get("executed") is True
        and r.get("boot_verification", {}).get("status") in EXECUTED_STATUSES
        and r.get("boot_verification", {}).get("kind", "post_repair_boot") == "post_repair_boot"
    ]
    boot_pass = [r for r in boot_exec if r["boot_verification"].get("status") == "passed"]

    executed_rows = [r for r in rows if r.get("status") in EXECUTED_STATUSES]
    false_mods = sum(int(r.get("false_modifications", 0)) for r in rows)
    has_false_mod_scope = bool(executed_rows) or false_mods > 0
    false_mod_value = false_mods if has_false_mod_scope else None
    false_mod_label = str(false_mods) if has_false_mod_scope else "N/A (0/0, 未测)"

    return {
        "recognition_rate": _ratio(len(rec_pass), len(rec_exec)),
        "auto_repair_success_rate": _ratio(len(rep_pass), len(rep_exec)),
        "post_repair_boot_success_rate": _ratio(len(boot_pass), len(boot_exec)),
        "false_modifications": false_mod_value,
        "false_modifications_label": false_mod_label,
    }


def compute_metrics(synthetic_results: list[dict[str, Any]],
                    image_results: list[dict[str, Any]]) -> dict[str, Any]:
    """四项指标严格按 simulated（模拟）与 real（真实镜像）分开统计，绝不混算。"""
    simulated = _compute_group_metrics(synthetic_results)
    real = _compute_group_metrics(image_results)
    return {
        "simulated": simulated,
        "real": real,
    }


def build_report(
    synthetic_results: list[dict[str, Any]],
    image_results: list[dict[str, Any]],
    *,
    workdir: Path,
    timeout_sec: float,
    manifest_path: Path | None = None,
    image_action: str = "boot_only",
) -> dict[str, Any]:
    """组装完整的双表兼容性报告（含模拟/真实分表指标与逐例 JSON 证据）。"""
    metrics = compute_metrics(synthetic_results, image_results)
    return {
        "schema": SCHEMA_VERSION,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "workdir": str(workdir),
        "timeout_sec": timeout_sec,
        "manifest": str(manifest_path) if manifest_path else None,
        "image_action": image_action,
        "metrics": metrics,
        "tables": {
            "synthetic": synthetic_results,
            "image_qemu": image_results,
        },
        "integration_notes": [
            "已移除独立 src/sandbox_lab.py；真实镜像实验请使用专业模式独立副本与 QEMU 隔离启动流程。",
            "表 A（synthetic）为独立临时目录合成样本（当前不适配 Windows，Windows 样本仅核验只读识别与离线评估拒绝），仅代表模拟/离线 API 回归。",
            "表 B（image_qemu）保留可选 runner 回调接口；未提供或未接入 runner 时严格跳过且排除出分母。",
            "四项指标按 metrics.simulated 与 metrics.real 严格分开统计；仅完成注入+修复+回读+挂载证据冷启的样本计入修复后启动成功率。",
        ],
    }


def run_matrix(
    *,
    workdir: Path | None = None,
    manifest_path: Path | None = None,
    timeout_sec: float = 60.0,
    mode: str = "synthetic",
    dry_run: bool = False,
    allow_real_images: bool = False,
    confirm_token: str | None = None,
    approver: Callable[[list[dict[str, Any]]], bool] | None = None,
    image_action: str = "boot_only",
    guest_backend: GuestBackend | None = None,
    boot_runner: BootRunner | None = None,
    sandbox_runner: SandboxRunner | None = None,
) -> dict[str, Any]:
    """执行跨发行版兼容性回归矩阵并返回完整报告字典。"""
    if timeout_sec <= 0:
        raise ValueError("timeout_sec 必须大于 0")
    if mode not in ("synthetic", "manifest", "all"):
        raise ValueError("mode 必须为 synthetic、manifest 或 all")
    if image_action not in IMAGE_ACTIONS:
        raise ValueError("image_action 必须为 boot_only 或 fault_cycle")

    created_temp = workdir is None
    work_path = Path(tempfile.mkdtemp(prefix="syst-compat-")) if workdir is None else Path(workdir)
    work_path = work_path.resolve()
    if work_path == REPO_ROOT:
        raise ValueError("禁止将兼容性工作目录设为仓库根目录")
    work_path.mkdir(parents=True, exist_ok=True)

    synthetic_results: list[dict[str, Any]] = []
    image_results: list[dict[str, Any]] = []
    try:
        if mode in ("synthetic", "all"):
            if dry_run:
                for spec in CORE_SAMPLES:
                    synthetic_results.append({
                        "id": spec.id,
                        "distro": spec.distro,
                        "filesystem": spec.filesystem,
                        "layout": spec.layout,
                        "table": "synthetic",
                        "status": "skipped",
                        "elapsed_ms": 0,
                        "timeout_sec": timeout_sec,
                        "recognition": {"applicable": True, "passed": None},
                        "diagnosis": {"applicable": True, "passed": None},
                        "injection": {"applicable": spec.repair_applicable, "performed": False},
                        "repair": {"applicable": spec.repair_applicable, "performed": False, "verified": None},
                        "rollback": {"applicable": spec.repair_applicable, "performed": False, "restored_ok": None},
                        "boot_verification": {"applicable": False, "executed": False, "status": "not_run", "evidence": "dry-run"},
                        "false_modifications": 0,
                        "error": None,
                        "notes": ["dry-run 未执行合成样本"],
                    })
            else:
                for spec in CORE_SAMPLES:
                    synthetic_results.append(run_synthetic_sample(spec, work_path, timeout_sec))

        entries: list[dict[str, Any]] = []
        if manifest_path is not None and mode in ("manifest", "all"):
            entries = load_manifest(manifest_path)
        image_results = run_manifest_entries(
            entries,
            work_path,
            timeout_sec,
            dry_run=dry_run,
            allow_real_images=allow_real_images,
            confirm_token=confirm_token,
            approver=approver,
            image_action=image_action,
            guest_backend=guest_backend,
            boot_runner=boot_runner,
            sandbox_runner=sandbox_runner,
        )

        return build_report(
            synthetic_results,
            image_results,
            workdir=work_path,
            timeout_sec=timeout_sec,
            manifest_path=manifest_path,
            image_action=image_action,
        )
    finally:
        if created_temp and work_path.exists():
            shutil.rmtree(work_path, ignore_errors=True)


def _print_metric_block(title: str, m: dict[str, Any]) -> None:
    fm_label = m.get("false_modifications_label")
    if fm_label is None:
        fm_label = "N/A (0/0, 未测)" if m.get("false_modifications") is None else str(m["false_modifications"])
    print(f"{title}：")
    print(f"  识别率:           {m['recognition_rate']['label']}")
    print(f"  自动修复成功率:   {m['auto_repair_success_rate']['label']}")
    print(f"  修复后启动成功率: {m['post_repair_boot_success_rate']['label']}")
    print(f"  误修改次数:       {fm_label}")


def _print_summary(report: dict[str, Any]) -> None:
    """在终端输出两张独立分表与按模拟/真实分开的四项指标。"""
    print(f"SysTraveler 兼容性回归矩阵 ({report['schema']})")
    print("表 A · 临时合成模拟样本（synthetic）")
    for row in report["tables"]["synthetic"]:
        print(
            f"  - {row['id']:22s} | {row['distro']:14s} | {row['filesystem']:5s} | "
            f"{row['status']:7s} | 误修改={row['false_modifications']}"
        )
    print("表 B · 用户提供独立镜像 QEMU 启动场景（image_qemu）")
    for row in report["tables"]["image_qemu"]:
        print(
            f"  - {row['id']:22s} | {row['distro']:14s} | {row['filesystem']:5s} | "
            f"{row['status']:7s} | 动作={row.get('action', 'boot_only'):11s} | "
            f"启动={row['boot_verification']['status']} ({row['boot_verification'].get('level', 'unavailable')})"
        )
    _print_metric_block("指标汇总 · 模拟（simulated）", report["metrics"]["simulated"])
    _print_metric_block("指标汇总 · 真实镜像（real）", report["metrics"]["real"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SysTraveler 跨发行版兼容性自动回归矩阵")
    parser.add_argument("--manifest", type=Path, help="本地只读普通 raw 镜像清单 JSON 路径")
    parser.add_argument("--workdir", type=Path, help="独立工作目录（默认使用临时目录）")
    parser.add_argument("--output", type=Path, help="逐例 JSON 证据报告输出路径")
    parser.add_argument("--timeout", type=float, default=60.0, help="单样本超时秒数")
    parser.add_argument(
        "--mode", choices=("synthetic", "manifest", "all"), default=None,
        help="执行模式（默认 synthetic；提供 --manifest 时默认为 all）",
    )
    parser.add_argument(
        "--run-image-matrix", action="store_true",
        help="显式启用真实隔离镜像矩阵（对只读 raw 镜像新建独立副本，绝不修改源镜像）",
    )
    parser.add_argument(
        "--confirm-image-matrix", type=str, default=None,
        help=f"非交互确认短语（需为 {CONFIRM_IMAGE_MATRIX_PHRASE}）",
    )
    parser.add_argument(
        "--image-action", choices=IMAGE_ACTIONS, default="boot_only",
        help="镜像矩阵动作：默认 boot_only（仅验证已有镜像启动）；fault_cycle 执行完整故障注入修复冷启回退闭环",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅校验前置条件与清单，不执行写入、复制或启动")
    args = parser.parse_args(argv)

    mode = args.mode or ("all" if args.manifest else "synthetic")
    report = run_matrix(
        workdir=args.workdir,
        manifest_path=args.manifest,
        timeout_sec=args.timeout,
        mode=mode,
        dry_run=args.dry_run,
        allow_real_images=args.run_image_matrix,
        confirm_token=args.confirm_image_matrix,
        image_action=args.image_action,
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_summary(report)

    bad = [
        r for table in report["tables"].values() for r in table
        if r.get("status") in ("failed", "error", "timeout")
    ]
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
