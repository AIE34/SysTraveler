"""Linux 跨发行版与能力自检工具（只读取证、前提展示与 CLI/--json 输出）。

设计原则：
1. 使用已有只读 `storage.discover`、`targets.path_row` 与 `host.sense` 取证，
   不执行目标程序、不自动执行宿主机修复命令、不修改设备或配置。
2. 严格区分目标系统证据与救援宿主机证据，绝不将宿主机 /boot 或工具误归因到离线目标。
3. 根据当前代码真实可调用接口（`linuxfs`、`storage`、`simulation`、`uefi_lab`）、
   宿主机可见工具（含 `OVMF_CODE`/`OVMF_VARS`）与目标特征，
   动态展示前提条件与未验证范围；绝不报告授权（所有写/注入/覆盖能力 `authorized: False`）。
   明确区分普通 `simulation.command`（SeaBIOS `-machine pc`）与独立
   `uefi_lab.run_isolated_boot` 的 UEFI 封装；当前不适配 Windows 救援与客户端，
   VMware 独立实验亦不等同于直接修复，`--target` 离线样本仅只读、不写入。
4. 未提供可核验实测证据时，一律如实标注 `unverified`，绝不伪造实测结论。
5. 挂入 `boot_health.diagnose_boot_health`，对离线根目录样本做跨发行版 GRUB、initramfs
   与内核版本配对只读诊断，并产出需人工审批建议。
"""
import argparse
import json
import os
import platform
import subprocess
import sys

from boot_health import diagnose_boot_health
from host import release, sense, system_release
from linuxfs import DIRECT_FS, LINUX_FS
from platform_matrix import (
    dispatch_profile,
    make_dir_accessor,
    probe_platform,
    supported_distros,
    validate_dispatch,
)
import simulation
from storage import EXT, discover, inventory
from targets import path_row
import uefi_lab

SCHEMA_VERSION = "syst.capabilities/1"

# 常见宿主机只读/隔离工具与 UEFI 固件路径，仅做文件存在性检查，不执行命令。
HOST_TOOL_PATHS = {
    "debugfs": ("/usr/sbin/debugfs", "/sbin/debugfs"),
    "xfs_db": ("/usr/sbin/xfs_db", "/sbin/xfs_db", "/usr/bin/xfs_db"),
    "xfs_logprint": ("/usr/sbin/xfs_logprint", "/sbin/xfs_logprint", "/usr/bin/xfs_logprint"),
    "btrfs": ("/usr/sbin/btrfs", "/sbin/btrfs", "/usr/bin/btrfs"),
    "lvs": ("/usr/sbin/lvs", "/sbin/lvs", "/usr/bin/lvs"),
    "vgs": ("/usr/sbin/vgs", "/sbin/vgs", "/usr/bin/vgs"),
    "ntfsls": ("/usr/bin/ntfsls", "/usr/sbin/ntfsls", "/bin/ntfsls", "/sbin/ntfsls"),
    "guestfish": ("/usr/bin/guestfish", "/usr/local/bin/guestfish"),
    "qemu": ("/usr/bin/qemu-system-x86_64", "/usr/bin/qemu-kvm"),
    "qemu_img": ("/usr/bin/qemu-img",),
    "setpriv": ("/usr/bin/setpriv",),
    "ovmf_firmware": uefi_lab.OVMF_CODE_CANDIDATES,
    "ovmf_vars": uefi_lab.OVMF_VARS_CANDIDATES,
}


def _dim_entry(state, detail):
    """构造统一的能力维度条目。"""
    return {"state": state, "detail": detail}


def _collect_host_evidence(host_info=None):
    """采集当前救援机只读上下文；非 Linux 环境安全返回受限摘要。"""
    if host_info is not None:
        return host_info
    if sys.platform == "linux":
        try:
            return sense()
        except OSError as exc:
            return {"os": system_release(), "architecture": platform.machine(), "error": str(exc)}
    return {
        "os": {"id": platform.system().lower(), "name": platform.platform(), "version": ""},
        "architecture": platform.machine(),
        "firmware": "非 Linux 运行环境",
        "network": {"up": [], "default_routes": [], "internet": "untested"},
        "note": "当前非 Linux 环境，仅可执行路径样本与兼容矩阵自检",
    }


def _collect_devices(devices=None):
    """复用已有只读 storage.discover 采集块设备列表；不可用时记录具体原因。"""
    if devices is not None:
        return list(devices), None
    if sys.platform != "linux":
        return [], "当前非 Linux 环境，跳过真实块设备枚举（避免接触设备）"
    try:
        rows = discover(inventory())
        return rows, None
    except subprocess.TimeoutExpired:
        return [], "块设备枚举超时，未取得设备清单"
    except subprocess.CalledProcessError as exc:
        return [], f"块设备枚举失败（退出码 {exc.returncode}），未取得设备清单"
    except (OSError, ValueError, RuntimeError) as exc:
        return [], f"无法枚举块设备：{exc}"


def _inspect_target(target_path, devices):
    """基于已有 discover 清单或 targets.path_row 解析只读目标样本。"""
    if not target_path:
        return None, None
    matched = [r for r in devices if r.get("path") == target_path]
    if len(matched) == 1:
        return matched[0], None
    if target_path.startswith("/dev/"):
        return None, "设备路径不在当前只读 discover 清单中，拒绝绕过清单访问"
    try:
        return path_row(target_path, devices, boot_files=True), None
    except (OSError, ValueError) as exc:
        return None, f"目标路径样本不可用：{exc}"


def _select_primary_candidate(target_row, devices):
    """若未显式指定目标，则从 discover 结果中只读挑出首个非保护离线候选供展示。"""
    if target_row is not None:
        return target_row
    for row in devices:
        if row.get("selectable") and not row.get("protected") and row.get("os"):
            return row
    return None


def _default_rescue_accessor(rescue_root=None):
    """构建只读根目录访问器。未指定且在 Linux 下时只读探测当前救援根目录。"""
    if rescue_root:
        return make_dir_accessor(rescue_root)
    if sys.platform == "linux":
        return make_dir_accessor("/")
    return None


def _detect_host_tools(host_tools=None):
    """只读检测宿主机可见工具与固件文件；支持测试注入覆盖。"""
    if host_tools is not None:
        return {k: bool(v) for k, v in host_tools.items()}
    is_linux = sys.platform == "linux"
    detected = {}
    for name, paths in HOST_TOOL_PATHS.items():
        detected[name] = any(os.path.isfile(p) for p in paths) if is_linux else False
    return detected


def _detect_code_capabilities():
    """基于当前已加载模块的真实可调用接口推导能力，不使用源码字符串检索猜测。"""
    seabios_wired = callable(getattr(simulation, "command", None))
    uefi_lab_wired = all(
        callable(getattr(uefi_lab, name, None))
        for name in ("run_isolated_boot", "build_boot_command", "find_ovmf", "prepare_vars_copy")
    )
    return {
        "linux_fs": sorted(LINUX_FS),
        "ext_fs": sorted(EXT),
        "direct_fs": sorted(DIRECT_FS),
        "lvm_linear_direct": True,
        "efi_vfat_repair": True,
        "windows_detection": "ntfs_via_ntfsls_or_mounted_dir",
        "windows_offline_repair": False,
        "vmware_lab_is_direct_repair": False,
        "target_sample_read_only": True,
        "qemu_seabios_wired": seabios_wired,
        "qemu_seabios_fs": sorted(EXT) if seabios_wired else [],
        # 明确区分：普通 simulation.command 为 SeaBIOS，UEFI 封装位于 uefi_lab.run_isolated_boot。
        "qemu_uefi_wired": uefi_lab_wired,
        "uefi_lab_wired": uefi_lab_wired,
        "boot_health_diag": callable(diagnose_boot_health),
    }


def _tested_dim(cap_id, test_evidence=None, fallback_detail="当前自检未附带可核验实测证据，不推断实测结论"):
    """仅当调用方显式传入对应实测证据时报告实测状态，否则一律返回 unverified。"""
    entry = (test_evidence or {}).get(cap_id)
    if isinstance(entry, dict) and entry.get("state") and entry.get("detail"):
        src = entry.get("source")
        detail = f"{entry['detail']}（证据源：{src}）" if src else entry["detail"]
        return _dim_entry(entry["state"], detail)
    return _dim_entry("unverified", fallback_detail)


def _build_capabilities(
    host_info,
    host_tools,
    code_caps,
    devices,
    devices_gap,
    target_row,
    target_error,
    platform_report,
    host_platform_report,
    boot_health_report,
    test_evidence=None,
):
    """汇总全部能力条目，动态展示前提与未验证范围，绝不报告授权。"""
    is_linux = sys.platform == "linux"
    row = target_row or {}
    os_info = (target_row or {}).get("os") or ({} if target_error else host_info.get("os")) or {}
    is_block = "device" in row
    is_root_dir = bool(row and not is_block and row.get("type") == "root")
    is_protected = bool(row.get("protected", True)) if row else True
    is_mounted = bool(row.get("mounts")) if row else True
    row_fs = (row.get("fs") or "").lower() if is_block else ""
    row_type = (row.get("type") or "").lower()
    is_ext = row_fs in EXT if is_block else False
    is_supported_linux_fs = row_fs in code_caps["linux_fs"] if is_block else False
    is_direct_fs = row_fs in code_caps["direct_fs"] if is_block else False
    is_lvm = row_type == "lvm"
    is_lvm_single = bool(row.get("lvm_single_disk")) if is_lvm else False
    has_stable_id = bool(row.get("uuid") and (row.get("partuuid") or is_lvm)) if is_block else False
    is_windows = (row.get("os") or {}).get("id") == "windows" or row_fs in ("ntfs", "ntfs3")
    is_macos = (row.get("os") or {}).get("id") == "macos"
    is_vfat = row_fs == "vfat"

    target_evidence = []
    if target_row:
        extra_meta = []
        if is_block:
            extra_meta.append(f"fs={row_fs or 'unknown'}")
        if is_lvm:
            extra_meta.append(f"lvm_single_disk={is_lvm_single}")
        suffix = f", {', '.join(extra_meta)}" if extra_meta else ""
        target_evidence.append({
            "source": "storage.discover" if is_block else "targets.path_row",
            "detail": f"path={row.get('path')}, type={row.get('type')}, protected={is_protected}, status={row.get('status')}{suffix}",
        })
    elif target_error:
        target_evidence.append({"source": "target", "detail": target_error})
    elif devices_gap:
        target_evidence.append({"source": "storage.discover", "detail": devices_gap})
    else:
        target_evidence.append({"source": "storage.discover", "detail": f"共发现 {len(devices)} 项设备，未选中离线目标"})

    host_evidence = [{
        "source": "host.sense",
        "detail": f"os={(host_info.get('os') or {}).get('id', 'unknown')}, arch={host_info.get('architecture', 'unknown')}",
    }]

    items = []

    def add(cap_id, name, category, status, allowed, reason, evidence, dimensions,
            *, prerequisites=None, unverified_scope=None, authorized=False):
        items.append({
            "id": cap_id,
            "name": name,
            "category": category,
            "status": status,
            "allowed": allowed,
            "authorized": False,  # 自检入口绝不报告授权。
            "reason": reason,
            "prerequisites": prerequisites or [],
            "unverified_scope": unverified_scope or [],
            "evidence": evidence,
            "dimensions": dimensions,
        })

    # 1. 目标定位（覆盖 Linux ext/XFS/Btrfs/LVM、vfat、Windows NTFS 与目录/VM 样本）
    locate_ok = not target_error and (bool(target_row) or (is_linux and not devices_gap))
    locate_unverified = ["VM 镜像文件仅识别头签名，内部系统未验证"]
    if is_windows:
        if is_block and not is_mounted and not host_tools.get("ntfsls"):
            locate_unverified.append("宿主机缺少 ntfsls，未挂载 NTFS 卷无法核验 Windows 系统标识")
        else:
            locate_unverified.append("Windows 目标支持只读识别/定位，暂未实现注册表与引导修复")
    add(
        "target.locate",
        "目标系统与路径定位",
        "discovery",
        "available" if locate_ok else "limited",
        locate_ok,
        "可通过只读 discover / path_row 定位目标（覆盖 "
        + "/".join(code_caps["linux_fs"])
        + "、vfat、NTFS 及目录/VM 样本）"
        if locate_ok else (target_error or devices_gap or "未定位到目标"),
        target_evidence,
        {
            "locate": _dim_entry("available" if locate_ok else "blocked", target_error or devices_gap or "只读清单或路径样本可用"),
            "read": _dim_entry("not_applicable", "仅定位元数据，不读取系统配置内容"),
            "diagnose": _dim_entry("not_applicable", "不包含故障诊断"),
            "inject": _dim_entry("denied", "只读能力禁止注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "定位成功不代表具备修复前提"),
            "tested": _tested_dim("target.locate", test_evidence),
        },
        prerequisites=["只读 discover 清单或真实非链接路径样本"],
        unverified_scope=locate_unverified,
    )

    # 2. 离线读取（动态匹配 Linux ext/XFS/Btrfs 与所需宿主机工具）
    fs_read_tool_ok = True
    fs_read_tool_note = ""
    if is_block and not is_mounted and is_supported_linux_fs:
        if is_ext and not host_tools.get("debugfs"):
            fs_read_tool_ok = False
            fs_read_tool_note = "宿主机缺少 debugfs，无法离线读取 ext 分区"
        elif row_fs == "xfs" and not host_tools.get("xfs_db"):
            fs_read_tool_ok = False
            fs_read_tool_note = "宿主机缺少 xfs_db，无法核验 XFS 超级块"
        elif row_fs == "btrfs" and not host_tools.get("btrfs"):
            fs_read_tool_ok = False
            fs_read_tool_note = "宿主机缺少 btrfs 工具，无法核验 Btrfs 超级块与子卷"

    can_read_offline = bool(
        target_row
        and row.get("selectable")
        and not is_windows and not is_macos
        and (
            is_root_dir
            or (is_block and not is_mounted and is_supported_linux_fs and fs_read_tool_ok)
        )
    )
    if row.get("boot_files"):
        read_reason = f'{os_info["name"]} 仅核对目录标识，详情见 syst boot-files，不支持 Linux 离线修复'
    elif is_windows:
        if is_block and not is_mounted:
            read_reason = (
                "检测到 Windows NTFS 卷且宿主机存在 ntfsls，可做只读系统标识探测；暂不支持离线配置诊断与修复"
                if host_tools.get("ntfsls")
                else "检测到 Windows NTFS 卷，但宿主机缺少 ntfsls；可改用已只读挂载目录做标识识别"
            )
        else:
            read_reason = "检测到 Windows 目标，当前代码支持系统标识识别与定位；暂不支持离线故障诊断与修复"
    elif is_vfat:
        read_reason = "vfat 分区仅用于只读核验 /boot/efi（.efi 引导文件与 UUID 匹配），不作为 Linux 根分区读取"
    elif not target_row:
        read_reason = (
            "未选中未挂载离线 Linux 分区（"
            + "/".join(code_caps["linux_fs"])
            + "）或系统根目录样本"
        )
    elif not fs_read_tool_ok:
        read_reason = fs_read_tool_note
    elif can_read_offline:
        read_reason = f"满足离线只读读取条件（{'目录样本' if is_root_dir else row_fs}）"
    else:
        read_reason = "当前目标受保护、已挂载或非受支持的离线文件系统"

    add(
        "target.read_offline",
        "离线系统文件只读读取",
        "read",
        "available" if can_read_offline else ("limited" if is_windows or is_macos or is_vfat else "blocked"),
        can_read_offline,
        read_reason,
        target_evidence,
        {
            "locate": _dim_entry("available" if target_row else "blocked", "依赖有效目标定位"),
            "read": _dim_entry("available" if can_read_offline else ("limited" if is_windows or is_macos or is_vfat else "blocked"), read_reason),
            "diagnose": _dim_entry("not_applicable", "仅读取静态文本，由诊断模块判定"),
            "inject": _dim_entry("denied", "只读能力禁止注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "可读不等于可写或可修复"),
            "tested": _tested_dim("target.read_offline", test_evidence),
        },
        prerequisites=[
            f"目标为离线 Linux 根目录或未挂载 {'/'.join(code_caps['linux_fs'])} 分区",
            "逐级拒绝符号链接、跨设备访问与目标程序执行",
        ],
        unverified_scope=["未对真实挂载中的系统执行在线离线混读", "Windows 注册表/BCD 解析尚未实现"],
    )

    # 3. 离线诊断
    add(
        "target.diagnose_offline",
        "离线配置与引导静态诊断",
        "diagnose",
        "available" if can_read_offline else "blocked",
        can_read_offline,
        "可基于离线静态证据生成诊断与缺口报告" if can_read_offline else read_reason,
        target_evidence,
        {
            "locate": _dim_entry("available" if target_row else "blocked", "依赖目标定位"),
            "read": _dim_entry("available" if can_read_offline else "blocked", read_reason),
            "diagnose": _dim_entry("available" if can_read_offline else "blocked", "仅做只读规则诊断，不执行目标程序"),
            "inject": _dim_entry("denied", "诊断能力禁止注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "诊断发现风险不代表满足自动修复条件"),
            "tested": _tested_dim("target.diagnose_offline", test_evidence),
        },
        prerequisites=["具备安全离线只读访问条件"],
        unverified_scope=["静态诊断不代表目标实际可启动", "未执行目标 chroot 内命令"],
    )

    # 4. 离线根目录 GRUB + initramfs + 内核版本配对诊断（boot_health）
    bh_status = boot_health_report.get("status", "unknown")
    bh_state = (
        "available" if bh_status in ("clear", "clue", "risk") and boot_health_report.get("evidence_scope") == "offline_target"
        else ("limited" if boot_health_report.get("evidence_scope") == "offline_target" else "blocked")
    )
    bh_evidence = [{
        "source": f"boot_health ({boot_health_report.get('source', 'none')})",
        "detail": (
            f"scope={boot_health_report.get('evidence_scope')}, status={bh_status}, "
            f"kernels={len(boot_health_report.get('kernels', []))}, "
            f"initramfs={len(boot_health_report.get('initramfs', []))}, "
            f"suggestions={len(boot_health_report.get('suggestions', []))}"
        ),
    }]
    add(
        "target.boot_health",
        "跨发行版 GRUB / initramfs / 内核配对诊断",
        "diagnose",
        bh_state,
        bh_state in ("available", "limited"),
        boot_health_report.get("summary", "未提供离线根目录样本"),
        bh_evidence,
        {
            "locate": _dim_entry(
                "available" if boot_health_report.get("evidence_scope") == "offline_target" else "blocked",
                f"evidence_scope={boot_health_report.get('evidence_scope')}",
            ),
            "read": _dim_entry(
                "available" if boot_health_report.get("evidence_scope") == "offline_target" else "blocked",
                "独立只读访问目标根目录（无链接逃逸、受限字节/条目数）",
            ),
            "diagnose": _dim_entry(bh_state, f"status={bh_status}（绝不混淆救援机 /boot 证据）"),
            "inject": _dim_entry("denied", "只读诊断禁止注入"),
            "repair_prerequisites": _dim_entry(
                "not_satisfied",
                "仅产出适配发行版的前置条件与需审批建议，不自动执行宿主机命令",
            ),
            "tested": _tested_dim("target.boot_health", test_evidence),
        },
        prerequisites=boot_health_report.get("prerequisites", []),
        unverified_scope=[
            "不解析动态 GRUB 脚本变量，未核实引用保留为 unknown",
            "不执行 grub-mkconfig / dracut / update-initramfs / mkinitcpio",
        ] + boot_health_report.get("gaps", [])[:3],
    )

    # 5. 本机实时诊断
    add(
        "host.diagnose_live",
        "救援机本机实时诊断",
        "diagnose",
        "available" if is_linux else "blocked",
        is_linux,
        "可在 Linux 本机只读采集运行态指标" if is_linux else "需要 Linux 运行环境（/proc、/sys、systemd）",
        host_evidence,
        {
            "locate": _dim_entry("available", "指向当前救援运行系统"),
            "read": _dim_entry("available" if is_linux else "blocked", "读取救援机 /proc、/sys 与日志"),
            "diagnose": _dim_entry("available" if is_linux else "blocked", "严格与离线目标证据隔离"),
            "inject": _dim_entry("denied", "当前运行系统受保护，禁止故障注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "当前运行系统仅允许只读观测"),
            "tested": _tested_dim("host.diagnose_live", test_evidence),
        },
        prerequisites=["Linux 运行环境"],
        unverified_scope=["本机实时指标不得归因到离线目标"],
    )

    # 6. QEMU 隔离验证（明确区分普通 simulation.command SeaBIOS 与独立 uefi_lab.run_isolated_boot UEFI 封装）
    # 与 simulation 和 uefi_lab 的运行前提一致，只使用救援机架构。
    host_gaps = []
    if not is_linux:
        host_gaps.append("非 Linux 运行环境")
    if host_info.get("architecture") != "x86_64":
        host_gaps.append("当前隔离启动仅支持 x86_64 救援机")
    sim_tools_ok = bool(not host_gaps and host_tools.get("qemu") and host_tools.get("qemu_img") and host_tools.get("setpriv"))
    qemu_ok = bool(code_caps.get("qemu_seabios_wired")) and sim_tools_ok and can_read_offline and is_block and is_ext and has_stable_id
    uefi_code_present = bool(host_tools.get("ovmf_firmware"))
    uefi_vars_present = bool(host_tools.get("ovmf_vars"))
    uefi_lab_wired = bool(code_caps.get("uefi_lab_wired"))

    if uefi_lab_wired:
        if uefi_code_present and uefi_vars_present:
            uefi_note = (
                "普通 simulation.command 仍为 SeaBIOS（-machine pc）；"
                "独立 uefi_lab.run_isolated_boot 封装可用，宿主机已检测到 OVMF_CODE 与 OVMF_VARS"
                "（仍未完成真实镜像端到端实测）"
            )
        else:
            missing_ovmf = []
            if not uefi_code_present:
                missing_ovmf.append("OVMF_CODE")
            if not uefi_vars_present:
                missing_ovmf.append("OVMF_VARS")
            uefi_note = (
                "普通 simulation.command 仍为 SeaBIOS（-machine pc）；"
                "独立 uefi_lab.run_isolated_boot 封装可用，"
                f"但宿主机缺少 {'/'.join(missing_ovmf)} 固件模板"
            )
    else:
        uefi_note = (
            "普通 simulation.command 仍为 SeaBIOS（-machine pc），"
            "未检测到 uefi_lab.run_isolated_boot UEFI 验证接口（OVMF 未就绪）"
        )

    for tool, label in (("qemu", "qemu-system-x86_64/qemu-kvm"),
                        ("qemu_img", "qemu-img"), ("setpriv", "setpriv")):
        if not host_tools.get(tool):
            host_gaps.append("缺少 " + label)
    qemu_missing = host_gaps.copy()
    if not code_caps.get("qemu_seabios_wired"):
        qemu_missing.append("缺少 simulation.command SeaBIOS 启动接口")
    if is_block and is_ext and not can_read_offline:
        qemu_missing.append(read_reason)
    if not (is_block and is_ext and has_stable_id and not is_mounted):
        qemu_missing.append(
            f"需要未挂载、带稳定 UUID/PARTUUID 的离线 {'/'.join(code_caps['qemu_seabios_fs'])} 分区"
        )
    qemu_reason = "具备普通 simulation.command SeaBIOS 隔离试启动工具与目标前提" if qemu_ok else "；".join(qemu_missing)

    add(
        "simulation.qemu",
        "QEMU 无网卡隔离验证（SeaBIOS）",
        "verify",
        "available" if qemu_ok else "blocked",
        qemu_ok,
        qemu_reason,
        target_evidence + host_evidence,
        {
            "locate": _dim_entry("available" if target_row else "blocked", "需唯一定位离线整盘"),
            "read": _dim_entry("available" if qemu_ok else "blocked", "基础盘只读挂载，临时写层退出即丢弃"),
            "diagnose": _dim_entry("available" if qemu_ok else "blocked", "读取串口启动阶段证据"),
            "inject": _dim_entry("denied", "隔离验证本身不注入故障"),
            "repair_prerequisites": _dim_entry("not_satisfied", uefi_note),
            "tested": _tested_dim("simulation.qemu", test_evidence),
        },
        prerequisites=[
            "simulation.command 可调用（SeaBIOS -machine pc）",
            "x86_64 Linux + qemu + qemu-img + setpriv",
            f"未挂载、带稳定标识的离线 {'/'.join(code_caps['qemu_seabios_fs'])} 分区",
        ],
        unverified_scope=[uefi_note],
    )

    # 6b. UEFI OVMF 隔离验证（独立于普通 simulation.command SeaBIOS）
    uefi_missing = host_gaps.copy()
    if not uefi_lab_wired:
        uefi_missing.append("缺少 uefi_lab.run_isolated_boot 等可调用接口")
    if not uefi_code_present:
        uefi_missing.append("缺少只读 OVMF_CODE 固件模板")
    if not uefi_vars_present:
        uefi_missing.append("缺少 OVMF_VARS 变量模板（无法创建独立副本）")
    uefi_ready = uefi_lab_wired and sim_tools_ok and uefi_code_present and uefi_vars_present
    if uefi_ready:
        uefi_status = "available"
        uefi_reason = "独立 uefi_lab.run_isolated_boot 封装可用，且具备 QEMU/OVMF 工具条件（未实测）"
    else:
        uefi_status = "blocked"
        uefi_reason = "；".join(uefi_missing)
    uefi_unverified = [
        "UEFI OVMF（-machine q35 + 只读 OVMF_CODE + 独立 OVMF_VARS 副本）尚未在真实物理设备或真实镜像上完成端到端实测",
        "与普通 simulation.command（SeaBIOS -machine pc）相互独立，隔离验证不等于直接修复",
    ]
    add(
        "simulation.uefi_lab",
        "UEFI OVMF 隔离启动封装（uefi_lab）",
        "verify",
        uefi_status,
        uefi_ready,
        uefi_reason,
        host_evidence + [{
            "source": "uefi_lab.run_isolated_boot",
            "detail": (
                f"uefi_lab_wired={uefi_lab_wired}, "
                f"ovmf_code={uefi_code_present}, ovmf_vars={uefi_vars_present}"
            ),
        }],
        {
            "locate": _dim_entry("available" if target_row else "blocked", "需绑定隔离镜像副本（不支持直接透传真实系统盘）"),
            "read": _dim_entry("limited", "独立启动封装仅采集串口启动与挂载证据"),
            "diagnose": _dim_entry(uefi_status, "仅输出串口与挂载分级证据（BootEvidence）"),
            "inject": _dim_entry("denied", "UEFI 隔离验证本身不注入故障"),
            "repair_prerequisites": _dim_entry("not_satisfied", "隔离验证通过不等于已修复或授权写入真实目标盘"),
            "tested": _tested_dim("simulation.uefi_lab", test_evidence),
        },
        prerequisites=[
            "uefi_lab.run_isolated_boot 可调用",
            "x86_64 Linux + qemu + qemu-img + setpriv + OVMF_CODE + OVMF_VARS",
        ],
        unverified_scope=uefi_unverified,
    )

    # 6c. Windows 支持边界（当前不适配 Windows，仅只读识别 Windows 盘标识以防误写）
    ntfsls_ok = bool(host_tools.get("ntfsls"))
    win_reason = (
        f"当前不适配 Windows 客户端与系统修复（ntfsls={ntfsls_ok}）；"
        "仅保留 Windows 分区只读标识识别并拒绝离线修改"
    )
    add(
        "windows.forensics",
        "Windows 目标支持边界",
        "discovery",
        "unsupported",
        False,
        win_reason,
        target_evidence + [{
            "source": "storage/targets",
            "detail": f"ntfsls={ntfsls_ok}, offline_repair=False, client=removed",
        }],
        {
            "locate": _dim_entry("available" if ntfsls_ok else "limited", "仅用于识别并保护 Windows 分区，避免误当 Linux 目标"),
            "read": _dim_entry("denied", "当前不适配 Windows 取证客户端"),
            "diagnose": _dim_entry("denied", "当前不适配 Windows 故障诊断"),
            "inject": _dim_entry("denied", "禁止对 Windows 目标执行故障注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "当前不适配 Windows，不支持离线修复或模拟启动"),
            "tested": _tested_dim("windows.forensics", test_evidence),
        },
        prerequisites=[
            "仅在 Linux 宿主机探测未挂载 NTFS 标识时可选 ntfsls",
        ],
        unverified_scope=[
            "当前不适配 Windows 救援、诊断或客户端",
        ],
    )

    # 7. 受控写修复能力（动态基于代码、工具和目标特征计算前提；绝不报告授权）
    dispatch_ctx = {
        "platform": "linux" if is_linux else "non_linux",
        "os": os_info,
        "type": row_type,
        "protected": is_protected,
        "mounts": row.get("mounts", []) if row else ["unknown"],
        "fs": row_fs if is_block else None,
        "uuid": row.get("uuid") if is_block else "",
        "partuuid": row.get("partuuid") if is_block else "",
        "lvm_single_disk": is_lvm_single,
        "verified_backup": False,  # 自检入口本身不创建备份、不授权写入。
        "code_capabilities": code_caps,
        "test_evidence": (test_evidence or {}).get("repair.boot"),
    }
    for cap_id, name in (
        ("repair.boot", "/boot (ext4) 与 /boot/efi (vfat) UUID 受控修复"),
        ("repair.config", "系统单文件配置受控修复"),
        ("repair.updates", "Ubuntu 官方软件源受控修复"),
    ):
        local_ctx = dict(dispatch_ctx, test_evidence=(test_evidence or {}).get(cap_id))
        verdict = validate_dispatch(cap_id, local_ctx, platform_report)
        extra_missing = list(verdict.get("missing_prerequisites", []))
        if row_fs == "xfs" and not host_tools.get("xfs_logprint"):
            extra_missing.append("宿主机缺少 xfs_logprint，无法复核 XFS 日志 clean")
        elif row_fs == "btrfs" and not host_tools.get("btrfs"):
            extra_missing.append("宿主机缺少 btrfs 工具，无法复核 Btrfs 设备数与日志树")
        elif is_lvm and not (host_tools.get("lvs") and host_tools.get("vgs")):
            extra_missing.append("宿主机缺少 lvs/vgs，无法核验 LVM 单盘线性拓扑")
        reason = "；".join(dict.fromkeys(extra_missing)) if extra_missing else verdict["reason"]
        add(
            cap_id,
            name,
            "repair",
            "limited" if verdict["prerequisites_met"] and not extra_missing else "blocked",
            False,  # 自检入口绝不授权写入。
            reason,
            verdict["evidence"],
            {
                "locate": _dim_entry("available" if target_row else "blocked", "写入前必须唯一定位目标"),
                "read": _dim_entry("available" if can_read_offline else "blocked", read_reason),
                "diagnose": _dim_entry("available" if can_read_offline else "blocked", "写入前必须由只读证据独立推导"),
                "inject": _dim_entry("denied", "修复能力与注入能力物理分离"),
                "repair_prerequisites": _dim_entry(
                    "satisfied_awaiting_approval" if verdict["prerequisites_met"] and not extra_missing else "not_satisfied",
                    reason,
                ),
                "tested": _tested_dim(cap_id, test_evidence),
            },
            prerequisites=verdict.get("prerequisites", []),
            unverified_scope=verdict.get("unverified_scope", []),
        )

    # 8. 实验故障注入（极度保守，不报告授权）
    inject_missing = []
    if not is_linux:
        inject_missing.append("当前非 Linux 救援环境")
    if not (is_block and not is_protected and not is_mounted and is_ext and has_stable_id):
        inject_missing.append("需要未挂载、非保护的已登记 demo 实验盘（ext 分区）")
    inject_missing.append("自检入口不校验实验盘登记且不授权注入；VMware 独立实验不等于直接修复")
    inject_reason = "；".join(inject_missing)
    add(
        "lab.inject",
        "实验副本故障注入",
        "inject",
        "blocked",
        False,
        inject_reason,
        target_evidence,
        {
            "locate": _dim_entry("available" if target_row else "blocked", "需绑定已登记实验盘"),
            "read": _dim_entry("available" if can_read_offline else "blocked", read_reason),
            "diagnose": _dim_entry("not_applicable", "注入不属于诊断"),
            "inject": _dim_entry("blocked", inject_reason),
            "repair_prerequisites": _dim_entry("not_satisfied", "必须保留写前备份与显式确认；独立实验不等于直接修复"),
            "tested": _tested_dim("lab.inject", test_evidence),
        },
        prerequisites=["Linux 救援环境", "已登记 demo 实验盘", "写前整盘备份与人工显式确认"],
        unverified_scope=["自检不检查 /var/lib/syst/lab-target 登记态", "VMware 独立实验仅限测试副本，不等于直接修复真实系统盘"],
    )

    # 8b. VMware 独立实验边界（明确不等于直接修复）
    add(
        "lab.vmware_standalone",
        "VMware 独立实验环境边界",
        "lab",
        "limited",
        False,
        "VMware 独立实验仅用于已登记测试盘或独立副本验证，不等于直接修复真实系统盘；--target 离线样本严格只读、不写入",
        target_evidence,
        {
            "locate": _dim_entry("available" if target_row else "blocked", "仅作边界声明，不自动绑定实验盘"),
            "read": _dim_entry("not_applicable", "不直接访问 VMware 宿主机或真实虚拟机磁盘"),
            "diagnose": _dim_entry("not_applicable", "不包含故障诊断"),
            "inject": _dim_entry("blocked", "自检入口禁止故障注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "VMware 独立实验不等于直接修复真实目标系统"),
            "tested": _tested_dim("lab.vmware_standalone", test_evidence),
        },
        prerequisites=["需在独立 VMware 测试盘/副本环境中按 lab/README.md 人工准备"],
        unverified_scope=[
            "历史 v2.2.0 / v2.2.1 虚拟机副本验证不代表当前 3.0.0 新增模块已完成真机验证",
            "VMware 独立实验不授予对真实系统盘或 --target 离线样本的写入权限",
        ],
    )

    # 9. 整盘覆盖发布（最高风险，不报告授权）
    publish_reason = "整盘覆盖仅限已登记实验盘，需身份令牌、双重确认与写后整盘回读校验；自检入口绝不授权覆盖"
    add(
        "disk.publish",
        "工作副本整盘覆盖发布",
        "overwrite",
        "blocked",
        False,
        publish_reason,
        target_evidence,
        {
            "locate": _dim_entry("available" if target_row else "blocked", "需整盘身份令牌唯一匹配"),
            "read": _dim_entry("available" if can_read_offline else "blocked", read_reason),
            "diagnose": _dim_entry("not_applicable", "覆盖不属于诊断"),
            "inject": _dim_entry("denied", "覆盖不用于故障注入"),
            "repair_prerequisites": _dim_entry("not_satisfied", "缺少已登记工作副本、独立备份与双重确认"),
            "tested": _tested_dim("disk.publish", test_evidence),
        },
        prerequisites=["已登记工作副本", "独立整盘备份", "双重确认与写后回读校验"],
        unverified_scope=["自检不核验物理整盘覆盖安全性"],
    )

    # 10. 四项跨发行版工具与配置只读探测（明确区分探测源是目标还是救援机）
    probe_scope_label = platform_report.get("evidence_scope", "unknown")
    for key, label in (
        ("package_manager", "跨发行版包管理探测"),
        ("network", "跨发行版网络栈探测"),
        ("grub", "跨发行版 GRUB 探测"),
        ("initramfs", "跨发行版 initramfs 探测"),
    ):
        comp = platform_report["components"][key]
        cap_id = "platform." + key
        verdict = validate_dispatch(cap_id, dict(dispatch_ctx, test_evidence=(test_evidence or {}).get(cap_id)), platform_report)
        status = "available" if comp["status"] == "detected" else ("limited" if comp["status"] == "partial" else "blocked")
        add(
            cap_id,
            label,
            "platform_probe",
            status,
            verdict["allowed"],
            f"[{probe_scope_label}] {comp['reason']}",
            comp["evidence"],
            {
                "locate": _dim_entry("available" if platform_report["source"] != "none" else "blocked", f"scope={probe_scope_label}, source={platform_report['source']}"),
                "read": _dim_entry(status, f"status={comp['status']}（不执行目标程序）"),
                "diagnose": _dim_entry(status, "仅输出组件存在与配置线索，不推断可修复"),
                "inject": _dim_entry("denied", "探测能力禁止注入"),
                "repair_prerequisites": _dim_entry("not_satisfied", "文件存在不等同可修复，对应自动写入未开放"),
                "tested": _tested_dim(cap_id, test_evidence),
            },
            prerequisites=verdict.get("prerequisites", []),
            unverified_scope=verdict.get("unverified_scope", []),
        )

    return items


def inspect_capabilities(*, target_path=None, distro=None, rescue_root=None,
                         devices=None, host_info=None, accessor=None,
                         target_accessor=None, host_tools=None, test_evidence=None):
    """执行只读能力自检并返回结构化报告（严格隔离目标与救援机证据）。"""
    host = _collect_host_evidence(host_info)
    detected_tools = _detect_host_tools(host_tools)
    code_caps = _detect_code_capabilities()
    device_rows, devices_gap = _collect_devices(devices)
    explicit_target, target_error = _inspect_target(target_path, device_rows)
    selected_target = None if target_error else _select_primary_candidate(explicit_target, device_rows)

    # 救援宿主机访问器：仅代表救援系统（--rescue-root 或 Linux /）。
    rescue_accessor = accessor if accessor is not None else _default_rescue_accessor(rescue_root)

    # 离线目标访问器：仅当目标为可安全读取的目录样本或显式传入 target_accessor 时构建。
    # 绝不将救援机 / 当作离线目标的访问器！
    is_target_dir = bool(
        selected_target
        and "device" not in selected_target
        and selected_target.get("type") == "root"
        and (selected_target.get("os") or {}).get("id") not in ("windows", "macos")
    )
    directory_inventory = (selected_target or {}).get("boot_files")
    resolved_target_accessor = None if target_error or directory_inventory else target_accessor
    if resolved_target_accessor is None and is_target_dir and selected_target.get("path"):
        resolved_target_accessor = make_dir_accessor(selected_target["path"])

    target_os = (
        {"id": distro, "name": distro, "version": ""}
        if distro and not directory_inventory
        else (selected_target.get("os") if selected_target and selected_target.get("os") else None)
    )
    host_os = host.get("os")
    if rescue_root:
        # 样本的包管理器不能按运行机器的发行版筛选。缺少标识时保留通用探测。
        read = rescue_accessor.get("read_text")
        host_os = None
        if read:
            host_os = (release(read("etc/os-release") or "")
                       or release(read("usr/lib/os-release") or ""))

    host_platform_report = probe_platform(rescue_accessor, host_os)
    host_platform_report["evidence_scope"] = "rescue_host"

    if resolved_target_accessor is not None:
        platform_report = probe_platform(resolved_target_accessor, target_os)
        platform_report["evidence_scope"] = "offline_target"
    elif target_error or selected_target is not None:
        # 自动候选和手选目标都需要独立访问器，不能按候选发行版筛选宿主机文件。
        platform_report = probe_platform(None, target_os)
        platform_report["evidence_scope"] = "none"
    else:
        # 未指定离线根目录时，明确标记本次平台探测来自救援宿主机。
        platform_report = probe_platform(rescue_accessor, target_os or host_os)
        platform_report["evidence_scope"] = "rescue_host"

    boot_health_report = diagnose_boot_health(
        resolved_target_accessor,
        target_os,
        platform_report=platform_report if resolved_target_accessor is not None else None,
        root_info=(
            {k: selected_target.get(k) for k in ("uuid", "partuuid", "label", "partlabel")}
            if selected_target and "device" in selected_target
            else None
        ),
    )

    dispatch = dispatch_profile(
        target_os or (host_os if platform_report["evidence_scope"] == "rescue_host" else None),
        platform_report,
        code_capabilities=code_caps,
    )
    capabilities = _build_capabilities(
        host,
        detected_tools,
        code_caps,
        device_rows,
        devices_gap,
        selected_target,
        target_error,
        platform_report,
        host_platform_report,
        boot_health_report,
        test_evidence=test_evidence,
    )

    return {
        "schema": SCHEMA_VERSION,
        "read_only": True,
        "authorized": False,
        "executed_target_programs": False,
        "executed_host_commands": False,
        "evidence_separation": {
            "target_scope": platform_report.get("evidence_scope"),
            "target_source": platform_report.get("source"),
            "rescue_scope": host_platform_report.get("evidence_scope"),
            "rescue_source": host_platform_report.get("source"),
            "mixed": False,
        },
        "code_capabilities": code_caps,
        "host": {
            "os": host.get("os"),
            "architecture": host.get("architecture"),
            "runtime": sys.platform,
            "firmware": host.get("firmware"),
            "tools": detected_tools,
        },
        "discovery": {
            "device_count": len(device_rows),
            "selectable_count": sum(1 for r in device_rows if r.get("selectable")),
            "gap": devices_gap,
            "target": (
                {
                    "path": selected_target.get("path"),
                    "type": selected_target.get("type"),
                    "fs": selected_target.get("fs"),
                    "protected": selected_target.get("protected"),
                    "status": selected_target.get("status"),
                    "os": selected_target.get("os"),
                }
                if selected_target else None
            ),
            "target_error": target_error,
        },
        "boot_files": directory_inventory,
        "platform": platform_report,
        "host_platform": host_platform_report,
        "boot_health": boot_health_report,
        "dispatch": dispatch,
        "matrix_distros": [d["id"] for d in supported_distros()],
        "capabilities": capabilities,
    }


def format_brief(report, *, explicit=False, english=False):
    """说明实际目标和缺失条件。动态路径只作显示过滤，不参与词典翻译。"""
    def label(zh, en):
        return en if english else zh

    host = report["host"]
    system = host.get("os") or {}
    discovery = report["discovery"]
    target = discovery.get("target")
    caps = {item["id"]: item for item in report["capabilities"]}
    unknown = label("未知", "unknown")
    lines = [
        label("SysTraveler 自检 · 只读，未授权写入", "SysTraveler | Read-only, no writes"),
        f"{label('主机', 'Host')}  {system.get('id') or unknown} / {host.get('architecture') or unknown}",
    ]
    if discovery.get("gap") and host.get("runtime") == "linux":
        lines.append(label("设备  " + discovery["gap"], "Device inventory unavailable"))
    if discovery.get("target_error"):
        lines.extend([label("目标  定位失败", "Target  Not found or not allowed"),
                      label(discovery["target_error"], "No other target selected."),
                      label("下一步  请核对路径或重新选择目标。", "Next  Check path or change target.")])
    elif not target:
        lines.extend([label("目标  未选择", "Target  None selected"),
                      label("下一步  使用 --target 指定离线系统目录或设备。",
                            "Next  Use --target with an offline directory or device.")])
    else:
        heading = label("目标", "Target") if explicit else label("自动候选", "Auto candidate")
        lines.append(f"{heading}  {target.get('path') or unknown}")
        read = caps["target.read_offline"]
        if report.get("boot_files"):
            lines.append(label("仅识别目录  ", "Directory only  ") + target["os"]["name"])
            lines.append(label("下一步  ", "Next  ") + "syst boot-files <path>")
        elif read["allowed"]:
            lines.append(label("离线诊断  可读取静态配置", "Offline  Static configuration readable"))
            health = report["boot_health"]
            if health.get("extlinux"):
                menu = health["extlinux"]
                count = len(menu["entries"])
                message = {"review": "Check empty files or version mismatches",
                           "same_version": "Version names match. Boot selection unverified",
                           "unconfirmed": "References unverified"}[menu["status"]]
                lines.append(label(f"extlinux.conf  {count} 项，按 LABEL 行号核对启动分区",
                                   f"extlinux.conf  {count} entries. {message}"))
            status = {"risk": "Pairing risk detected", "clue": "Unpaired image found",
                      "clear": "Static checks passed"}.get(health.get("status"), "Insufficient evidence")
            lines.append(label("引导检查  " + (health.get("summary") or "证据不足"), "Boot files  " + status))
        else:
            lines.append(label("离线诊断  " + read["reason"], "Offline  " + read["status"]))
    if report.get("boot_files"):
        lines.append(label("未验证启动，未开放修复", "Boot unverified. Repair unavailable."))
    elif host.get("runtime") != "linux" or host.get("architecture") != "x86_64":
        lines.append(label("隔离启动  需要 x86_64 Linux，仍可检查已挂载目录",
                           "Boot lab requires x86_64 Linux. Directory checks available."))
    else:
        tools = host["tools"]
        qemu = label("qemu-system-x86_64 或 qemu-kvm", "qemu-system-x86_64 or qemu-kvm")
        missing = [name for key, name in (("qemu", qemu), ("qemu_img", "qemu-img"),
                   ("setpriv", "setpriv")) if not tools.get(key)]
        sep = label("、", ", ")
        if missing:
            lines.append(label("救援机缺少  ", "Missing  ") + sep.join(missing))
        firmware = [name for key, name in (("ovmf_firmware", "OVMF_CODE"),
                    ("ovmf_vars", "OVMF_VARS")) if not tools.get(key)]
        if firmware:
            lines.append(label("UEFI 缺少  ", "UEFI missing  ") + sep.join(firmware))
        if not missing:
            for key, name in (("simulation.qemu", "SeaBIOS"), ("simulation.uefi_lab", "UEFI")):
                if key == "simulation.uefi_lab" and firmware:
                    continue
                item = caps[key]
                if item["allowed"]:
                    state = label("前提满足，尚未启动", "Ready, not started")
                else:
                    state = label(item["reason"].split("；")[0] or "前提不足", item["status"])
                lines.append(f"{name}  {state}")
    suffix = label(" --target <原路径>", " --target <path>") if explicit else ""
    lines.append(label("完整报告  ", "Details  ") + "syst capabilities" + suffix)
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)


def wrap_brief(text, columns):
    """窄屏按显示列折行，不裁掉路径、错误或 UUID。"""
    import unicodedata
    output = []
    for line in text.split("\n"):
        start = used = split = at_split = 0
        for index, char in enumerate(line):
            cells = 0 if unicodedata.combining(char) else (
                2 if unicodedata.east_asian_width(char) in ("W", "F") else 1)
            if used and used + cells > columns:
                if split > start and used - at_split + cells <= columns:
                    output.append(line[start:split])
                    start, used = split, used - at_split
                else:
                    output.append(line[start:index])
                    start, used = index, 0
            used += cells
            if char == " ":
                split, at_split = index + 1, used
        output.append(line[start:])
    return "\n".join(output)


def format_report(report):
    """将自检结果渲染为简洁可读的中文终端报告。"""
    sep = report.get("evidence_separation", {})
    bh = report.get("boot_health", {})
    code_caps = report.get("code_capabilities", {})
    tools = report.get("host", {}).get("tools", {})
    boot = {item["id"]: item["status"] for item in report["capabilities"]}
    lines = [
        "SysTraveler 能力自检（默认只读 · --target 离线样本不写入 · 不执行目标程序 · 不报告授权）",
        f"发行版：{report['platform'].get('distro_id')}  ·  探测源：{report['platform'].get('source')}（{sep.get('target_scope')}）",
        f"证据隔离：目标={sep.get('target_scope')}:{sep.get('target_source')}  |  救援机={sep.get('rescue_scope')}:{sep.get('rescue_source')}",
        (
            f"救援机架构：{report['host'].get('architecture') or 'unknown'}  |  "
            f"SeaBIOS={boot['simulation.qemu']}  |  UEFI={boot['simulation.uefi_lab']}"
        ),
        (
            f"代码接口（不代表可启动）：SeaBIOS={code_caps.get('qemu_seabios_wired', False)} (simulation.command)  |  "
            f"UEFI={code_caps.get('uefi_lab_wired', False)} (uefi_lab.run_isolated_boot)  |  "
            f"OVMF_CODE={bool(tools.get('ovmf_firmware'))} OVMF_VARS={bool(tools.get('ovmf_vars'))}"
        ),
        "修复边界：Windows 和 macOS 目标只提供目录检查，不支持写入修复；VMware 独立实验不等于直接修复。",
        f"设备枚举：{report['discovery']['device_count']} 项（可选 {report['discovery']['selectable_count']} 项）",
        f"引导健康（boot_health）：{bh.get('status', 'unknown')} · {bh.get('summary', '未运行')}",
    ]
    if report["discovery"].get("gap"):
        lines.append(f"枚举缺口：{report['discovery']['gap']}")
    if report["discovery"].get("target_error"):
        lines.append(f"样本错误：{report['discovery']['target_error']}")
    if bh.get("suggestions"):
        lines.append("需审批建议（绝不自动执行）：")
        for sug in bh["suggestions"]:
            lines.append(f"  * [{sug['id']}] {sug['title']} -> {sug['command_hint']}")
    lines.append("")
    lines.append("能力清单（定位 / 读取 / 诊断 / 注入 / 可修复前提 / 实测）：")
    for item in report["capabilities"]:
        dims = item["dimensions"]
        summary = " / ".join(
            dims[k]["state"]
            for k in ("locate", "read", "diagnose", "inject", "repair_prerequisites", "tested")
        )
        lines.append(f"- [{item['status']}] {item['id']} ({item['name']})")
        lines.append(f"  维度：{summary}  |  authorized={item.get('authorized', False)}")
        lines.append(f"  原因：{item['reason']}")
        if item.get("unverified_scope"):
            lines.append(f"  未验证：{'；'.join(item['unverified_scope'][:2])}")
        for ev in item["evidence"][:3]:
            lines.append(f"  证据：{ev.get('source')} -> {ev.get('detail')}")
    return "\n".join(lines)


def main(argv=None):
    """capabilities CLI 入口，支持 --json、--target、--distro、--rescue-root。"""
    parser = argparse.ArgumentParser(
        prog="syst capabilities",
        description="只读自检 Linux 跨发行版工具/配置与 SysTraveler 各能力边界",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="输出机器可读 JSON")
    output.add_argument("--brief", action="store_true", help="仅显示目标、能力和下一步操作")
    parser.add_argument("--target", metavar="PATH", help="指定只读目标路径样本（不写入）")
    parser.add_argument("--distro", metavar="ID", help="显式指定发行版 ID 用于矩阵对照")
    parser.add_argument("--rescue-root", metavar="DIR", help="指定只读根目录用于工具与配置探测")
    args = parser.parse_args(argv)

    report = inspect_capabilities(
        target_path=args.target,
        distro=args.distro,
        rescue_root=args.rescue_root,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.brief:
        import i18n
        import shutil
        mode = i18n.get_mode()
        text = format_brief(report, explicit=bool(args.target), english=mode != "zh")
        if mode == "ascii":
            text = text.encode("ascii", "backslashreplace").decode()
        columns = shutil.get_terminal_size().columns
        if 0 < columns < 80:
            text = wrap_brief(text, columns)
        with i18n.raw_output():
            print(text)
    else:
        print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
