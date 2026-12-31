"""离线根目录的跨发行版 GRUB、initramfs 与内核版本配对只读诊断。

安全边界：
1. 仅使用独立只读访问器读取目标根目录内的有限元数据与配置文本。
2. 逐级拒绝符号链接、绝对路径、父目录穿越、跨设备访问与 Windows 重解析点。
3. 严禁执行目标系统中的任何程序，也不自动执行任何宿主机修复命令。
4. 仅产出适配发行版的修复前置条件与需人工审批建议，绝不混淆目标与救援机证据。
"""
from itertools import islice
import re

from boot_args import boot_args as _boot_args, root_reference as _root_reference
from platform_matrix import (
    INITRAMFS_STACKS,
    MATRIX,
    normalize_distro_id,
)

SCHEMA_VERSION = "syst.boot_health/1"

MAX_DIR_ENTRIES = 1024
MAX_CONFIG_BYTES = 131072
MAX_BLS_FILES = 64
MAX_BLS_BYTES = 16384
MAX_GRUB_ENTRIES = 64

# 常见的无版本号内核/镜像命名（主要见于 Arch Linux mkinitcpio 体系）。
ARCH_PRESET_KERNEL_RE = re.compile(r"^vmlinuz-(linux(?:-[a-z0-9_.-]+)?)$")
ARCH_PRESET_INITRD_RE = re.compile(r"^initramfs-(linux(?:-[a-z0-9_.-]+)?)\.img$")
# 标准带版本号内核命名。
VERSIONED_KERNEL_RE = re.compile(r"^vmlinuz-([0-9][A-Za-z0-9_.+-]*)$")
# 标准带版本号 initramfs 命名（Debian/Ubuntu、RHEL/Fedora/openEuler/Rocky、openSUSE）。
VERSIONED_INITRD_PATTERNS = (
    re.compile(r"^initrd\.img-([0-9][A-Za-z0-9_.+-]*)$"),
    re.compile(r"^initramfs-([0-9][A-Za-z0-9_.+-]*)\.img$"),
    re.compile(r"^initrd-([0-9][A-Za-z0-9_.+-]*)$"),
)

# 各发行版需人工审批的修复建议模板（仅作文字建议，绝不自动执行）。
DISTRO_REPAIR_PLANS = {
    "ubuntu": {
        "initramfs_cmd": "update-initramfs -u -k <内核版本>",
        "grub_cmd": "grub-mkconfig -o /boot/grub/grub.cfg",
        "grub_cfg": "boot/grub/grub.cfg",
        "initramfs_tool": "initramfs-tools",
        "notes": "若目标改用 dracut，请改用 `dracut --force /boot/initramfs-<内核版本>.img <内核版本>`。",
    },
    "debian": {
        "initramfs_cmd": "update-initramfs -u -k <内核版本>",
        "grub_cmd": "grub-mkconfig -o /boot/grub/grub.cfg",
        "grub_cfg": "boot/grub/grub.cfg",
        "initramfs_tool": "initramfs-tools",
        "notes": "若目标改用 dracut，请确认 /etc/dracut.conf 后再手工重建。",
    },
    "openeuler": {
        "initramfs_cmd": "dracut --force /boot/initramfs-<内核版本>.img <内核版本>",
        "grub_cmd": "grub2-mkconfig -o /boot/grub2/grub.cfg",
        "grub_cfg": "boot/grub2/grub.cfg",
        "initramfs_tool": "dracut",
        "notes": "UEFI 系统需核对 /boot/efi/EFI/openEuler/grub.cfg 是否为转发配置，避免误覆盖。",
    },
    "rocky": {
        "initramfs_cmd": "dracut --force /boot/initramfs-<内核版本>.img <内核版本>",
        "grub_cmd": "grub2-mkconfig -o /boot/grub2/grub.cfg",
        "grub_cfg": "boot/grub2/grub.cfg",
        "initramfs_tool": "dracut",
        "notes": "若启用 BLS（GRUB_ENABLE_BLSCFG=true），请同时核对 /boot/loader/entries/*.conf。",
    },
    "rhel": {
        "initramfs_cmd": "dracut --force /boot/initramfs-<内核版本>.img <内核版本>",
        "grub_cmd": "grub2-mkconfig -o /boot/grub2/grub.cfg",
        "grub_cfg": "boot/grub2/grub.cfg",
        "initramfs_tool": "dracut",
        "notes": "若启用 BLS，请勿手工覆盖转发用 grub.cfg；涉订阅源变更需人工确认。",
    },
    "fedora": {
        "initramfs_cmd": "dracut --force /boot/initramfs-<内核版本>.img <内核版本>",
        "grub_cmd": "grub2-mkconfig -o /boot/grub2/grub.cfg",
        "grub_cfg": "boot/grub2/grub.cfg",
        "initramfs_tool": "dracut",
        "notes": "Fedora 默认使用 BLS（/boot/loader/entries/*.conf），重建前确认 /etc/kernel/cmdline。",
    },
    "arch": {
        "initramfs_cmd": "mkinitcpio -P",
        "grub_cmd": "grub-mkconfig -o /boot/grub/grub.cfg",
        "grub_cfg": "boot/grub/grub.cfg",
        "initramfs_tool": "mkinitcpio",
        "notes": "可按预设仅重建单个内核（如 `mkinitcpio -p linux`）；若改用 dracut 请相应替换。",
    },
    "opensuse": {
        "initramfs_cmd": "dracut --force /boot/initramfs-<内核版本>.img <内核版本>",
        "grub_cmd": "grub2-mkconfig -o /boot/grub2/grub.cfg",
        "grub_cfg": "boot/grub2/grub.cfg",
        "initramfs_tool": "dracut",
        "notes": "若使用 Btrfs 快照，请确认当前子卷挂载点与 /boot 归属一致后再操作。",
    },
}


def _safe_list_dir(accessor, relative):
    """通过访问器安全列出目录项（限制最大条目数），不支持或不可读时返回 None。"""
    lister = accessor.get("list_dir")
    if lister is None:
        return None
    try:
        items = lister(relative)
        if items is None:
            return None
        names = list(islice(items, MAX_DIR_ENTRIES + 1))
    except OSError:
        return None
    return sorted(names) if len(names) <= MAX_DIR_ENTRIES else None


def _safe_read_text(accessor, relative, max_bytes=MAX_CONFIG_BYTES):
    """通过访问器安全读取有限大小文本，返回截断标记。"""
    reader = accessor.get("read_text")
    if reader is None:
        return None
    try:
        text = reader(relative)
    except OSError:
        return None
    if text is None:
        return None
    if len(text) > max_bytes:
        return text[:max_bytes]
    return text


def _safe_file_size(accessor, relative):
    """通过访问器获取常规文件字节数，不可用时返回 None。"""
    sizer = accessor.get("file_size")
    if sizer is None:
        return None
    try:
        return sizer(relative)
    except OSError:
        return None


def _is_rescue_initrd(name):
    """识别 dracut 救援镜像，避免将通用救援镜像误判为无配对内核的孤立文件。"""
    return name.startswith("initramfs-0-rescue-") and name.endswith(".img")


RISCV_KERNEL = re.compile(r"vmlinux-([0-9][A-Za-z0-9_.+-]*-riscv64)")


def riscv_image(accessor, relative, size):
    """Debian riscv64 Image v0.2 with a matching executable EFI stub."""
    from boot_inventory import efi_application
    read = accessor.get("read_prefix")
    if not size or not read or not RISCV_KERNEL.fullmatch(relative.split("/")[-1]):
        return False
    data = read(relative, 4096)
    return bool(data and len(data) >= 64 and data[32:36] == b"\x02\0\0\0"
                and not data[24] & 1 and int.from_bytes(data[16:24], "little") >= size
                and data[48:60] == b"RISCV\0\0\0RSC\x05"
                and efi_application(data, size, "BOOTRISCV64.EFI"))


def _classify_boot_files(boot_file_map, distro_id=None):
    """从 boot/ 目录条目中分类内核、initramfs 与其他引导文件（不跟进符号链接）。"""
    kernels = []
    initramfs = []
    for name, size in boot_file_map.items():
        rel = f"boot/{name}"
        rv = RISCV_KERNEL.fullmatch(name)
        if name.startswith("vmlinuz-") or rv:
            m_ver = rv or VERSIONED_KERNEL_RE.fullmatch(name)
            m_arch = None if m_ver else ARCH_PRESET_KERNEL_RE.fullmatch(name)
            if distro_id == "alpine" and name in ("vmlinuz-lts", "vmlinuz-virt"):
                key, kind = name.removeprefix("vmlinuz-"), "preset"
            elif m_ver and m_ver.group(1).startswith("0-rescue-"):
                key, kind = m_ver.group(1), "rescue"
            elif m_ver:
                key, kind = m_ver.group(1), "versioned"
            elif m_arch:
                key, kind = m_arch.group(1), "preset"
            else:
                key, kind = name.removeprefix("vmlinuz-"), "unknown"
            kernels.append({
                "name": name,
                "path": rel,
                "key": key,
                "naming": kind,
                "bytes": size,
                "matched_initramfs": [],
                "modules_present": None,
            })
            continue

        if distro_id == "alpine" and name in ("initramfs-lts", "initramfs-virt"):
            initramfs.append({
                "name": name, "path": rel, "key": name.removeprefix("initramfs-"),
                "naming": "preset", "fallback": False,
                "bytes": size, "matched_kernel": None,
            })
            continue
        if _is_rescue_initrd(name):
            initramfs.append({
                "name": name,
                "path": rel,
                "key": name.removeprefix("initramfs-").removesuffix(".img"),
                "naming": "rescue",
                "fallback": False,
                "bytes": size,
                "matched_kernel": None,
            })
            continue

        matched = False
        for pat in VERSIONED_INITRD_PATTERNS:
            m = pat.fullmatch(name)
            if m:
                initramfs.append({
                    "name": name,
                    "path": rel,
                    "key": m.group(1),
                    "naming": "versioned",
                    "fallback": False,
                    "bytes": size,
                    "matched_kernel": None,
                })
                matched = True
                break
        if matched:
            continue

        m_arch = ARCH_PRESET_INITRD_RE.fullmatch(name)
        if m_arch:
            arch_key = m_arch.group(1)
            is_fallback = arch_key.endswith("-fallback")
            if is_fallback:
                arch_key = arch_key[: -len("-fallback")]
            initramfs.append({
                "name": name,
                "path": rel,
                "key": arch_key,
                "naming": "preset",
                "fallback": is_fallback,
                "bytes": size,
                "matched_kernel": None,
            })
    return kernels, initramfs


def _scan_module_dirs(accessor):
    """只读收集 lib/modules 与 usr/lib/modules 目录名；二者均不存在时视为缺证。"""
    modules = set()
    found_any_root = False
    for rel in ("usr/lib/modules", "lib/modules"):
        entries = _safe_list_dir(accessor, rel)
        if entries is None and accessor.get("is_dir") and accessor["is_dir"](rel):
            return None
        if entries is not None:
            found_any_root = True
            modules.update(entries)
    return modules if found_any_root else None


def _parse_grub_cfg(text, boot_file_map, root_info=None):
    """静态解析 grub.cfg 中的字面内核、initramfs 与 root= 引用（不解析动态脚本）。"""
    refs = []
    missing_targets = []
    empty_targets = []
    root_mismatches = []
    unresolved = []

    expected_root = root_info or {}
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = _boot_args(stripped)
        cmd = parts[0]
        if cmd not in ("linux", "linuxefi", "linux16", "initrd", "initrdefi", "initrd16"):
            continue
        is_kernel = cmd.startswith("linux")
        if len(parts) < 2:
            unresolved.append({"line": line_no, "reason": f"{cmd} 缺少路径参数"})
            if len(refs) + len(unresolved) >= MAX_GRUB_ENTRIES:
                break
            continue
        args = parts[1:2] if is_kernel else parts[1:]
        for arg in args:
            if len(refs) + len(unresolved) >= MAX_GRUB_ENTRIES:
                break
            m = re.fullmatch(r"/(?:boot/)?([A-Za-z0-9_+.-]+)", arg)
            if not m:
                unresolved.append({"line": line_no, "reason": f"非常规或动态引用：{arg[:80]}"})
                continue
            fname = m.group(1)
            if is_kernel:
                root = _root_reference(parts[2:], expected_root)
                if root == {}:
                    unresolved.append({"line": line_no, "reason": "root 引用未核实或重复"})
                elif root and not root["match"]:
                    root_mismatches.append({"line": line_no, "reference": root["reference"],
                                            "expected": root["expected"]})
            if boot_file_map is None:
                unresolved.append({"line": line_no, "reason": "未能完整列举 boot/，无法核实引用"})
                continue
            fsize = boot_file_map.get(fname)
            present = fname in boot_file_map
            if present and fsize is None:
                unresolved.append({"line": line_no, "reason": "引用不是可核实的常规文件"})
                continue
            ref = {
                "line": line_no,
                "kind": "kernel" if is_kernel else "initrd",
                "name": fname,
                "present": present,
                "bytes": fsize,
            }
            if not present:
                missing_targets.append({"line": line_no, "kind": ref["kind"], "name": fname})
            elif fsize == 0:
                empty_targets.append({"line": line_no, "kind": ref["kind"], "name": fname})
            if is_kernel and root:
                ref["root_match"] = root["match"]
            refs.append(ref)
        if len(refs) + len(unresolved) >= MAX_GRUB_ENTRIES:
            unresolved.append({"line": line_no, "reason": f"解析达到上限（{MAX_GRUB_ENTRIES} 条）"})
            break
    return {
        "entries": refs,
        "missing_targets": missing_targets,
        "empty_targets": empty_targets,
        "root_mismatches": root_mismatches,
        "unresolved": unresolved,
    }


def _scan_bls_entries(accessor, boot_file_map, root_info=None):
    """只读检查 boot/loader/entries/*.conf（Fedora/RHEL/Rocky 常见 BLS 引导条目）。"""
    names = _safe_list_dir(accessor, "boot/loader/entries")
    conf_names = [n for n in names or [] if n.endswith(".conf")]
    result = {"present": names is not None, "entries": [], "missing_targets": [],
              "empty_targets": [], "root_mismatches": [], "truncated": len(conf_names) > MAX_BLS_FILES,
              "unresolved": []}
    for name in conf_names[:MAX_BLS_FILES]:
        rel = f"boot/loader/entries/{name}"
        text = _safe_read_text(accessor, rel, max_bytes=MAX_BLS_BYTES + 1)
        if text is None or len(text.encode("utf-8")) > MAX_BLS_BYTES:
            result["unresolved"].append(rel)
            continue
        item = {"file": rel, "linux": None, "initrd": [], "version": None}
        uncertain = False
        options = []
        for line_no, line in enumerate(text.splitlines(), 1):
            parts = _boot_args(line)
            if not parts:
                continue
            if parts[0] == "options":
                options.append((line_no, parts[1:]))
                continue
            if parts[0] == "version" and len(parts) > 1:
                item["version"] = parts[1]
            if parts[0] not in ("linux", "initrd"):
                continue
            if len(parts) < 2:
                uncertain = True
                continue
            if parts[0] == "linux":
                if item["linux"] is not None or len(parts) != 2:
                    uncertain = True
                item["linux"] = parts[1]
                args = parts[1:2]
                kind = "kernel"
            else:
                args = parts[1:]
                item["initrd"].extend(args)
                kind = "initrd"
            for arg in args:
                match = re.fullmatch(r"/(?:boot/)?([A-Za-z0-9_+.-]+)", arg)
                if not match:
                    uncertain = True
                    continue
                fname = match.group(1)
                ref = {"file": rel, "kind": kind, "name": fname}
                if boot_file_map is None:
                    uncertain = True
                elif fname not in boot_file_map:
                    result["missing_targets"].append(ref)
                elif boot_file_map[fname] == 0:
                    result["empty_targets"].append(ref)
                elif boot_file_map[fname] is None:
                    uncertain = True
        if len(options) > 1:
            uncertain = True
        elif options:
            number, args = options[0]
            root = _root_reference(args, root_info)
            if root == {} or any(arg.startswith("$") for arg in args):
                uncertain = True
            elif root:
                item["root_match"] = root["match"]
                if not root["match"]:
                    result["root_mismatches"].append({
                        "file": rel, "line": number, "reference": root["reference"],
                        "expected": root["expected"],
                    })
        if uncertain or not item["linux"]:
            result["unresolved"].append(rel)
        result["entries"].append(item)
    return result


def _select_grub_candidates(distro_id):
    spec = MATRIX.get(distro_id)
    if spec and spec["grub"]["variant"] == "grub2":
        return ("grub2", ("boot/grub2/grub.cfg", "boot/grub/grub.cfg"))
    if spec and spec["grub"]["variant"] == "grub":
        return ("grub", ("boot/grub/grub.cfg", "boot/grub2/grub.cfg"))
    return ("unknown", ("boot/grub/grub.cfg", "boot/grub2/grub.cfg"))


def _build_suggestions(distro_id, status, pairing, grub_info, gaps, platform_report=None, *, armbian=False, extlinux=False):
    """生成适配发行版的修复前置条件与需人工审批建议（绝不自动执行宿主命令）。"""
    plan = DISTRO_REPAIR_PLANS.get(distro_id)
    detected_initrd_tools = []
    if platform_report:
        detected_initrd_tools = [
            item["id"]
            for item in platform_report.get("components", {}).get("initramfs", {}).get("detected", [])
        ]
    initramfs_tool = detected_initrd_tools[0] if detected_initrd_tools else (
        plan["initramfs_tool"] if plan else "unknown"
    )
    grub_cfg_path = grub_info.get("config") or (plan["grub_cfg"] if plan else "boot/grub/grub.cfg 或 boot/grub2/grub.cfg")

    prerequisites = [
        "确认当前诊断仅读取目标根目录独立证据，未混入救援宿主机 /boot 或配置",
        "如目标存在独立 /boot 或 /boot/efi 分区，先核验其设备标识、文件系统与归属再执行任何手工修复",
        "任何写入或重建前必须完成目标关键配置文件备份（/etc/fstab、grub.cfg 与待重建镜像）",
        "如在救援环境 chroot 重建镜像，须由运维人员人工核对并挂载目标根、/boot、/proc、/sys、/dev 并审批",
        "重构或修改完成后须回读核验并在独立环境验证启动（本模块不自动执行宿主机命令）",
    ]
    if distro_id in ("opensuse", "sles"):
        prerequisites.append("若为 Btrfs 根文件系统，先确认默认根子卷与快照层级，避免在错误子卷上重建")
    elif distro_id in ("fedora", "rhel", "rocky", "almalinux", "centos", "amzn", "ol"):
        prerequisites.append("若启用 BLS，先核对 /etc/kernel/cmdline 与 /boot/loader/entries/*.conf 一致性")

    suggestions = []

    def add_suggestion(action_id, title, command_hint, rationale):
        suggestions.append({
            "id": action_id,
            "title": title,
            "distro_id": distro_id,
            "initramfs_tool": initramfs_tool,
            "command_hint": command_hint,
            "rationale": rationale,
            "approval_required": True,
            "auto_execute": False,
        })

    if extlinux:
        initramfs_tool = "unknown"
        add_suggestion(
            "boot.review_extlinux", "核对 extlinux.conf 的实际启动项",
            "确认启动分区、板型、设备树和所选 LABEL，再逐项核对内核与 initrd",
            "配置可能未启用，不能据此重建 GRUB 或覆盖引导文件",
        )
        return prerequisites, suggestions

    if armbian:
        initramfs_tool = "unknown"
        add_suggestion(
            "boot.review_armbian", "核对 Armbian 板级启动配置",
            "只读核对实际启动介质和板型对应的内核、uInitrd 及设备树",
            "基础发行版的通用重建命令可能不适用于原板，先确认启动方式",
        )
    elif pairing["missing_initramfs"] or any(m["kind"] == "initrd" for m in pairing["empty_media"]):
        missing_keys = [m["key"] for m in pairing["missing_initramfs"]]
        if plan:
            cmd = plan["initramfs_cmd"]
            if initramfs_tool == "dracut" and distro_id in ("ubuntu", "debian"):
                cmd = "dracut --force /boot/initramfs-<内核版本>.img <内核版本>"
            elif initramfs_tool == "dracut" and distro_id == "arch":
                cmd = "dracut --force /boot/initramfs-<预设>.img <内核版本>"
        elif distro_id in ("almalinux", "centos", "amzn", "ol"):
            cmd = "核对目标 dracut 配置、内核版本和 BLS 引用，先在隔离副本验证"
        elif distro_id == "sles":
            cmd = "核对目标 dracut 配置、内核与启动快照，仅在隔离副本验证"
        elif distro_id == "raspbian":
            cmd = "先核对原板固件、启动分区和 config.txt，确认实际使用的内核与内存盘"
        elif distro_id == "alpine":
            cmd = "人工核对 mkinitfs 配置、内核类型与独立 /boot 挂载情况"
        else:
            cmd = "按实际工具手工执行 update-initramfs / dracut / mkinitcpio"
        add_suggestion(
            "boot.rebuild_initramfs",
            "按目标发行版人工审批重建缺失或空 initramfs",
            cmd,
            f"检测到缺少或为空的 initramfs 配对项：{', '.join(missing_keys) or '详见 empty_media'}",
        )

    if any("file" in ref for ref in pairing["root_mismatches"]):
        add_suggestion(
            "boot.review_bls_root", "人工核对 BLS 根分区引用",
            "核对实际选择的启动项、根分区标识与 /etc/kernel/cmdline",
            "条目可能属于另一套系统，确认归属前不改写配置",
        )
    # BLS 可由多种引导器使用，不将其文件引用归因于 GRUB 主配置。
    if any("file" in ref for ref in pairing["missing_grub_targets"]):
        add_suggestion(
            "boot.review_bls_files", "核对 BLS 条目与启动分区",
            "只读比对实际选择的条目、启动分区和内核镜像路径",
            "BLS 引用的文件未找到，不能据此判断 GRUB 主配置错误",
        )
    if not armbian and grub_info.get("config") and any(
            "file" not in ref for key in ("missing_grub_targets", "root_mismatches") for ref in pairing[key]):
        cmd = plan["grub_cmd"] if plan else f"按发行版手工生成 {grub_cfg_path}"
        add_suggestion(
            "boot.regenerate_grub",
            "人工核对后重新生成或修正 GRUB 配置",
            cmd,
            "已读取的 GRUB 配置引用缺失文件或 root= 不匹配。先核实实际启动项，不自动写入",
        )

    if pairing["missing_modules"]:
        add_suggestion(
            "boot.verify_kernel_modules",
            "核对目标内核包与模块目录完整性",
            "进入受控环境核对已安装内核包与 /lib/modules/<内核版本> 是否完整",
            f"以下内核未见对应模块目录：{', '.join(pairing['missing_modules'])}",
        )

    if pairing["orphan_initramfs"]:
        add_suggestion(
            "boot.review_orphan_initramfs",
            "人工复核孤立 initramfs 镜像",
            "核对是否因卸载内核残留或自定义命名导致，确认前不要直接删除",
            f"未找到对应内核的镜像：{', '.join(item['name'] for item in pairing['orphan_initramfs'])}",
        )

    if gaps and not suggestions:
        add_suggestion(
            "boot.collect_missing_evidence",
            "补齐缺失的离线引导证据后复检",
            "只读挂载目标独立 /boot 或提供完整根目录副本后重新运行 capabilities --target",
            "；".join(gaps[:3]),
        )

    if plan and not armbian:
        prerequisites.append(plan["notes"])

    return prerequisites, suggestions


def _armbian_files(accessor):
    """只识别固定路径，不读取板级环境变量、脚本或设备树内容。"""
    marker = _safe_file_size(accessor, "etc/armbian-release")
    if not marker:
        return None
    files = {"etc/armbian-release": "present"}
    for path in ("boot/armbianEnv.txt", "boot/boot.scr", "boot/boot.cmd",
                 "boot/extlinux/extlinux.conf", "boot/Image", "boot/zImage", "boot/uInitrd"):
        size = _safe_file_size(accessor, path)
        if size is not None:
            files[path] = "present" if size else "empty"
    return files


def _scan_extlinux(accessor):
    """按 LABEL 核对直接引用。不展开变量、不读取脚本、启动参数和标签不进入报告。"""
    path = "boot/extlinux/extlinux.conf"
    size = _safe_file_size(accessor, path)
    if size is None:
        return None
    unknown = dict(status="unconfirmed", entries=[])
    if not 0 < size <= 32768:
        return unknown
    text = _safe_read_text(accessor, path)
    if not text or "\x00" in text or "\ufffd" in text or len(text.encode("utf-8")) != size:
        return unknown
    labels = {}
    current = default = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        value = parts[1] if len(parts) > 1 else ""
        if key in ("label", "default"):
            if not re.fullmatch(r"[a-zA-Z0-9_.+-]{1,64}", value):
                return unknown
            if key == "default":
                if default is not None:
                    return unknown
                default = value
            else:
                if value in labels or len(labels) >= 32:
                    return unknown
                current = labels[value] = {"line": number}
        elif key in ("linux", "kernel", "initrd"):
            field = "initrd" if key == "initrd" else "kernel"
            if current is None or field in current:
                return unknown
            current[field] = value
        elif key not in ("menu", "timeout", "prompt", "append", "fdt", "fdtdir", "fdtoverlays"):
            return unknown
    if not labels or (default is not None and default not in labels):
        return unknown

    entries = []
    for label, fields in labels.items():
        row = dict(line=fields["line"], declared_default=label == default, pairing="unconfirmed")
        versions = {}
        for field in ("kernel", "initrd"):
            match = re.fullmatch(r"/(?:boot/)?([A-Za-z0-9_+.-]{1,240})", fields.get(field, ""))
            if not match or match[1] in (".", ".."):
                row[field] = "unconfirmed"
                continue
            name = match[1]
            length = _safe_file_size(accessor, "boot/" + name)
            row[field] = "unconfirmed" if length is None else "empty" if length == 0 else "present"
            patterns = (VERSIONED_KERNEL_RE,) if field == "kernel" else VERSIONED_INITRD_PATTERNS
            if field == "kernel" and riscv_image(accessor, "boot/" + name, length):
                patterns = (RISCV_KERNEL,)
            for pattern in patterns:
                version = pattern.fullmatch(name)
                if version and length and not version[1].startswith("0-rescue-"):
                    versions[field] = version[1]
                    break
        if len(versions) == 2:
            row["pairing"] = "same_version" if versions["kernel"] == versions["initrd"] else "version_mismatch"
        entries.append(row)
    if any("empty" in (r["kernel"], r["initrd"]) or r["pairing"] == "version_mismatch" for r in entries):
        status = "review"
    elif all(r["pairing"] == "same_version" for r in entries):
        status = "same_version"
    else:
        status = "unconfirmed"
    return dict(status=status, entries=entries)


def _entry_version_gaps(refs, bls, kernels, images):
    """仅比较相邻 GRUB 指令或同一 BLS 文件中的显式版本名，不推断镜像内容。"""
    def versions(items):
        return {row["name"]: row["key"] for row in items
                if row["naming"] == "versioned" and row["bytes"]}

    kernel_versions, image_versions = versions(kernels), versions(images)
    gaps = []

    def compare(source, kernel, name):
        if kernel in kernel_versions and name in image_versions and kernel_versions[kernel] != image_versions[name]:
            gaps.append(f"{source} 引用的 {kernel} 与 {name} 版本名不一致，请核对启动项")

    previous = None
    for ref in refs:
        if ref["kind"] == "kernel":
            previous = ref
        elif previous and ref["line"] == previous["line"] + 1:
            compare(f"GRUB L{previous['line']}", previous["name"], ref["name"])
    for entry in bls["entries"]:
        if entry["file"] in bls["unresolved"] or not entry["linux"]:
            continue
        for image in entry["initrd"]:
            compare(f"BLS {entry['file']!r}", entry["linux"].rsplit("/", 1)[-1], image.rsplit("/", 1)[-1])
    return gaps


def pairing_status(pairing, gaps):
    """目录诊断和个人规则按相同优先级核对配对明细。"""
    risks = ("missing_initramfs", "empty_media", "missing_grub_targets", "root_mismatches", "missing_modules")
    fields = (*risks, "paired_kernels", "orphan_initramfs")
    if not isinstance(gaps, list) or any(not isinstance(pairing[key], list) for key in fields):
        raise ValueError("启动配对明细不完整")
    if any(pairing[key] for key in risks):
        return "risk"
    if gaps or not pairing["paired_kernels"]:
        return "unknown"
    return "clue" if pairing["orphan_initramfs"] else "clear"


def diagnose_boot_health(accessor, os_info=None, *, platform_report=None, root_info=None):
    """对离线根目录样本执行跨发行版 GRUB + initramfs + 内核版本配对只读诊断。"""
    distro_id = normalize_distro_id(os_info)
    in_matrix = distro_id in MATRIX
    base_result = {
        "schema": SCHEMA_VERSION,
        "evidence_scope": "offline_target" if accessor is not None else "none",
        "source": accessor.get("source", "unknown") if accessor is not None else "none",
        "distro_id": distro_id,
        "in_matrix": in_matrix,
        "executed_target_programs": False,
        "executed_host_commands": False,
        "auto_execute": False,
    }

    if accessor is None:
        gaps = ["未提供离线目标根目录只读访问器，无法诊断 GRUB、initramfs 与内核版本配对"]
        prerequisites, suggestions = _build_suggestions(
            distro_id,
            "unknown",
            {
                "missing_initramfs": [],
                "empty_media": [],
                "missing_grub_targets": [],
                "root_mismatches": [],
                "missing_modules": [],
                "orphan_initramfs": [],
            },
            {"config": None},
            gaps,
            platform_report,
        )
        base_result.update({
            "status": "unknown",
            "summary": "证据不足：未提供离线目标根目录访问器",
            "grub": {"variant": "unknown", "config": None, "entries": [], "unresolved": [], "bls": None},
            "kernels": [],
            "initramfs": [],
            "pairing": {
                "status": "unknown",
                "paired_kernels": [],
                "missing_initramfs": [],
                "empty_media": [],
                "orphan_initramfs": [],
                "missing_grub_targets": [],
                "root_mismatches": [],
                "missing_modules": [],
            },
            "findings": [],
            "gaps": gaps,
            "prerequisites": prerequisites,
            "suggestions": suggestions,
        })
        return base_result

    gaps = []
    findings = []

    extlinux = _scan_extlinux(accessor)
    if extlinux:
        base_result["extlinux"] = extlinux
        gaps.append({
            "review": "extlinux.conf 存在空文件或版本名冲突，请按 LABEL 行号复核",
            "same_version": "extlinux.conf 版本名一致，尚未确认所选启动项和设备树",
            "unconfirmed": "extlinux.conf 引用未核实，请确认启动分区与实际启动项",
        }[extlinux["status"]])

    armbian = _armbian_files(accessor) if distro_id in ("ubuntu", "debian") else None
    if armbian:
        base_result["armbian_files"] = armbian
        gaps.append("发现 Armbian 标识，请按原板核对启动介质、U-Boot、设备树与实际内核，未确认启动方式")

    if distro_id == "raspbian":
        # 固件可以更改默认文件名。只列举限定路径，不读取 cmdline 或解释 config.txt。
        firmware = {}
        for folder in ("boot", "boot/firmware"):
            files = {}
            for name in ("config.txt", "cmdline.txt", "kernel.img", "kernel7.img",
                         "kernel7l.img", "kernel8.img", "kernel_2712.img"):
                size = _safe_file_size(accessor, f"{folder}/{name}")
                if size is not None:
                    files[name] = "present" if size else "empty"
            if files:
                firmware[folder] = files
        base_result["raspberry_pi_files"] = firmware
        gaps.append("请确认原板固件与实际启动分区，固定文件名不能证明已选用的内核或 GRUB")

    boot_entries = _safe_list_dir(accessor, "boot")
    if boot_entries is None:
        boot_file_map = None
        gaps.append("未找到或无法安全列举目标 boot/ 目录（可能超出条目上限、为独立 /boot 分区、符号链接或缺失）")
        kernels, initramfs = [], []
    else:
        boot_file_map = {}
        for name in boot_entries:
            boot_file_map[name] = _safe_file_size(accessor, f"boot/{name}")
        # 文件头只在扫描目标时核验。离线报告重放仅核对命名和配对，不打开路径。
        inventory = {name: size for name, size in boot_file_map.items()
                     if not RISCV_KERNEL.fullmatch(name) or riscv_image(accessor, f"boot/{name}", size)}
        kernels, initramfs = _classify_boot_files(inventory, distro_id)
        if not kernels:
            gaps.append("目标 boot/ 目录内未发现可识别的内核文件")
        elif all(k["naming"] == "rescue" for k in kernels):
            gaps.append("仅发现救援内核，无法核对常规内核与启动镜像")


    module_dirs = _scan_module_dirs(accessor)
    if module_dirs is None:
        gaps.append("无法完整列举目标模块目录，请核对 lib/modules 或 usr/lib/modules")

    # 检查 GRUB 配置与可选 BLS 配置
    expected_variant, grub_candidates = _select_grub_candidates(distro_id)
    grub_cfg = None
    grub_text = None
    truncated = False
    for candidate in grub_candidates:
        text = _safe_read_text(accessor, candidate)
        if text is not None:
            grub_cfg = candidate
            grub_text = text
            size = _safe_file_size(accessor, candidate)
            if (size is not None and size > MAX_CONFIG_BYTES) or len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
                # 不把被读取上限截断的末行当作完整路径。
                truncated = True
                prefix = text.encode("utf-8")[:MAX_CONFIG_BYTES]
                grub_text = prefix.rpartition(b"\n")[0].decode("utf-8", errors="replace")
                gaps.append("GRUB 配置超过读取上限，仅核对已读取的完整行")
            break

    default_grub = _safe_read_text(accessor, "etc/default/grub", max_bytes=MAX_BLS_BYTES)
    bls_enabled = bool(
        default_grub and re.search(r"^\s*GRUB_ENABLE_BLSCFG\s*=\s*['\"]?true['\"]?", default_grub, re.M | re.I)
    )
    bls_info = _scan_bls_entries(accessor, boot_file_map, root_info)

    if grub_text is not None:
        parsed = _parse_grub_cfg(grub_text, boot_file_map, root_info=root_info)
        grub_variant = "grub2" if grub_cfg.startswith("boot/grub2/") else "grub"
    else:
        parsed = {
            "entries": [],
            "missing_targets": [],
            "empty_targets": [],
            "root_mismatches": [],
            "unresolved": [],
        }
        grub_variant = expected_variant
        gaps.append(f"未读取到 GRUB 主配置（已检查：{', '.join(grub_candidates)}）")

    # 单一静态引导项可引用无版本号的镜像。不能从文件名确认其内容或内核版本。
    uses_bls = bool(grub_text and re.search(r"^\s*blscfg(?:\s|$)", grub_text, re.M))
    unversioned = None
    refs = parsed["entries"]
    if (not truncated and not parsed["unresolved"] and not bls_info["present"]
            and not uses_bls
            and len(refs) == 2 and refs[0]["kind"] == "kernel" and refs[0]["bytes"]
            and refs[1]["kind"] == "initrd" and refs[1]["bytes"]
            and refs[1]["line"] == refs[0]["line"] + 1
            and refs[1]["name"] in ("initrd", "initrd.gz", "initrd.img", "initramfs.img")):
        unversioned = refs[0]["name"]

    if boot_file_map is not None and not initramfs and not unversioned:
        gaps.append("目标 boot/ 目录内未发现已知 initramfs/initrd 镜像")

    # 配对内核与 initramfs
    paired_kernels = []
    missing_initramfs = []
    empty_media = []
    missing_modules = []

    unverified = sum(item["bytes"] is None for item in kernels + initramfs)
    if unverified:
        gaps.append(f"有 {unverified} 个内核或镜像名称无法确认为常规文件，不计入已配对项")
    kernel_keys = {(k["key"], k["naming"]) for k in kernels}
    for k in kernels:
        if k["bytes"] is None:
            continue
        candidates = [img for img in initramfs if img["key"] == k["key"] and img["naming"] == k["naming"]]
        matches = [img for img in candidates if img["bytes"] is not None]
        k["matched_initramfs"] = [img["name"] for img in matches]
        if k["bytes"] == 0:
            empty_media.append({"kind": "kernel", "name": k["name"], "key": k["key"]})
            findings.append(f"内核文件为空：{k['path']}")
        if matches:
            paired_kernels.append({
                "kernel": k["name"],
                "key": k["key"],
                "initramfs": [img["name"] for img in matches],
            })
            for img in matches:
                img["matched_kernel"] = k["name"]
                if img["bytes"] == 0:
                    empty_media.append({"kind": "initrd", "name": img["name"], "key": img["key"]})
                    findings.append(f"initramfs 镜像为空：{img['path']}")
        elif not candidates and k["naming"] == "versioned" and k["name"] == unversioned:
            gaps.append(f"GRUB 引用无版本号的 {refs[1]['name']}，需人工核对与 {k['name']} 的对应关系")
        elif not candidates:
            missing_initramfs.append({"kernel": k["name"], "key": k["key"]})
            findings.append(f"内核 {k['name']} 缺少配对的 initramfs 镜像")

        if module_dirs is not None and k["naming"] == "versioned":
            present = k["key"] in module_dirs
            k["modules_present"] = present
            if not present:
                missing_modules.append(k["key"])
                findings.append(f"内核 {k['name']} 缺少模块目录 lib/modules/{k['key']}")

    orphan_initramfs = [
        {"name": img["name"], "key": img["key"], "fallback": img["fallback"]}
        for img in initramfs
        if img["bytes"] is not None and img["naming"] != "rescue"
        and (img["key"], img["naming"]) not in kernel_keys
    ]

    # 合并 BLS 发现的问题
    missing_grub_targets = list(parsed["missing_targets"]) + list(bls_info["missing_targets"])
    empty_grub_targets = list(parsed["empty_targets"]) + list(bls_info["empty_targets"])
    for item in missing_grub_targets:
        findings.append(f"引导配置引用了不存在的文件：{item['name']}")
    seen_empty = {(m["kind"], m["name"]) for m in empty_media}
    for item in empty_grub_targets:
        findings.append(f"引导配置引用了空文件：{item['name']}")
        if (item["kind"], item["name"]) not in seen_empty:
            seen_empty.add((item["kind"], item["name"]))
            empty_media.append({"kind": item["kind"], "name": item["name"], "key": item["name"]})
    for item in parsed["root_mismatches"]:
        findings.append(f"GRUB L{item['line']} root 引用失配：{item['reference']}（预期 {item['expected']}）")
    for item in bls_info["root_mismatches"]:
        findings.append(f"BLS {item['file']!r} L{item['line']} root 引用失配：{item['reference']!r}")
    if parsed["unresolved"]:
        gaps.append(f"GRUB 存在 {len(parsed['unresolved'])} 条动态或未核实引用，未将其判定为正常")
    if grub_text is not None and not uses_bls and not any(
            ref["kind"] == "kernel" for ref in parsed["entries"]):
        gaps.append("GRUB 配置中未核实到内核启动项，请检查转发配置或其他引导方式")
    if uses_bls and not bls_info["entries"]:
        gaps.append("GRUB 调用了 blscfg，但未读取到 BLS 启动条目")
    if bls_info["unresolved"]:
        gaps.append(f"BLS 有 {len(bls_info['unresolved'])} 个条目不可读、超限或含未核实引用")
    if bls_info["truncated"]:
        gaps.append(f"BLS 条目数超过上限 {MAX_BLS_FILES}，仅核对前 {MAX_BLS_FILES} 项")
    if orphan_initramfs:
        findings.append(
            f"发现 {len(orphan_initramfs)} 个无对应内核的 initramfs 镜像："
            + ", ".join(item["name"] for item in orphan_initramfs[:3])
        )

    pairing = {
        "status": "unknown",
        "paired_kernels": paired_kernels,
        "missing_initramfs": missing_initramfs,
        "empty_media": empty_media,
        "orphan_initramfs": orphan_initramfs,
        "missing_grub_targets": missing_grub_targets,
        "root_mismatches": parsed["root_mismatches"] + bls_info["root_mismatches"],
        "missing_modules": missing_modules,
    }

    gaps.extend(_entry_version_gaps(refs, bls_info, kernels, initramfs))
    status = pairing_status(pairing, gaps)
    if status == "risk":
        summary = "发现内核/initramfs/GRUB 配对风险：" + "；".join(findings[:2])
    elif status == "unknown":
        summary = "证据不足，无法确认引导配对健康：" + "；".join(gaps[:2])
    elif status == "clue":
        summary = f"发现 {len(orphan_initramfs)} 个孤立 initramfs 镜像，已配对内核 {len(paired_kernels)} 个"
    else:
        summary = (
            f"静态核对通过：{len(paired_kernels)} 对内核与 initramfs 匹配"
            + (f"，GRUB 引用 {len(parsed['entries'])} 条" if parsed["entries"] else "")
            + "（不代表已通过实际启动验证）"
        )
    pairing["status"] = status

    grub_info = {
        "variant": grub_variant,
        "expected_variant": expected_variant,
        "config": grub_cfg,
        "default_grub_present": default_grub is not None,
        "bls_enabled": bls_enabled or uses_bls,
        "entries": parsed["entries"],
        "unresolved": parsed["unresolved"],
        "bls": bls_info,
    }
    prerequisites, suggestions = _build_suggestions(
        distro_id, status, pairing, grub_info, gaps, platform_report, armbian=bool(armbian),
        extlinux=bool(extlinux)
    )

    base_result.update({
        "status": status,
        "summary": summary,
        "grub": grub_info,
        "kernels": kernels,
        "initramfs": initramfs,
        "pairing": pairing,
        "findings": findings,
        "gaps": gaps,
        "prerequisites": prerequisites,
        "suggestions": suggestions,
    })
    return base_result
