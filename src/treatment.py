"""为锁定的离线系统生成单项修复方案，执行确认、备份、复查及必要的恢复。"""
from dataclasses import dataclass
import os
import re
import subprocess

from offline import directory_text
from skills import REGISTRY
from skills.operations import RepairTarget
from remedies import INDEX, RULES, propose
from repair import (atomic, audit, candidate_rows, diagnose, digest, efi_candidates,
                    inspect_grub, mounted, plan, plan_efi, private_file, sync_directory)


@dataclass(frozen=True)
class Proposal:
    """同时保留目标身份和修改前后字节，确认后可重新计算并比对完整方案。"""
    key: str
    before: bytes
    after: bytes
    target: tuple


def target_id(root):
    return root["uuid"], root["partuuid"], root["path"]


def boot_change(data, rows, root, kernel):
    """仅当根分区匹配、启动/EFI 分区候选唯一且确有内核或 .efi 文件时，才提出修改。"""
    report = diagnose(data, rows, root)
    if not any(r["mount"] == "/" and r["status"] == "clear" for r in report.evidence):
        return None
    if any(r["mount"] == "/boot" and r["status"] == "risk" for r in report.evidence):
        options = candidate_rows(data, rows, root)
        if len(options) != 1:
            return None
        boot = options[0]
        if (boot.get("protected") or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", boot["uuid"])
                or not kernel(boot)):
            return None
        return plan(data, rows, root, boot["uuid"])[0]
    if any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in report.evidence):
        options = efi_candidates(data, rows, root)
        if len(options) != 1:
            return None
        efi = options[0]
        if (efi.get("protected") or not re.fullmatch(r"[a-fA-F0-9]{4}-[a-fA-F0-9]{4}", efi["uuid"])
                or not kernel(efi)):
            return None
        return plan_efi(data, rows, root, efi["uuid"])[0]
    return None


def evaluate(rule, path, rows, root, kernel):
    """返回可执行方案、无须修复的 False，或证据不足的 None。三者不能混用。"""
    try:
        data = rule.file(path).read_bytes()
        text = data.decode()
        if rule.key == "boot":
            report = diagnose(data, rows, root)
            if not any(i["mount"] in ("/boot", "/boot/efi") and i["status"] == "risk" for i in report.evidence):
                return False
            after = boot_change(data, rows, root, kernel)
        elif rule.key == "grub":
            status, _, after = inspect_grub(data, path, rows, root)
            if status == "clear":
                return False
            if status != "fix" or not after or after == data or len(after) > rule.max_bytes:
                return None
            return Proposal(rule.key, data, after, target_id(root))
        else:
            read = lambda name: directory_text(path, name)
            fixed = propose(rule.key, text, read)
            if fixed is False:
                return False
            # 修复后的内容必须明确通过同一规则。无法判断时也要放弃方案。
            if not fixed or propose(rule.key, fixed, read) is not False:
                return None
            after = fixed.encode()
        if not after or after == data or len(after) > 65536:
            return None
        return Proposal(rule.key, data, after, target_id(root))
    except (ValueError, OSError):
        return None


def persist(folder, item):
    """按原文摘要保存修改前的文件，复用已有备份时仍需逐字节验证。"""
    backup = folder / (digest(item.before) + ".before")
    if not backup.exists():
        with backup.open("xb") as out:
            out.write(item.before)
            out.flush()
            os.fsync(out.fileno())
        sync_directory(folder)
    if private_file(backup).read_bytes() != item.before:
        raise ValueError("修复前备份校验失败")
    return backup


def execute(folder, item, rows, root, access, kernel, approve, recheck):
    """只执行重新核对后与用户确认内容相同的单项方案。复查失败时尝试恢复并回读。"""
    rule = INDEX[item.key]
    if item.target != target_id(root):
        raise ValueError("修复目标已变化")
    if not approve(item):
        audit(folder, "repair-cancelled", item.before, item.before,
              skill="repair." + item.key, target=item.target)
        return False
    recheck()
    with access(False) as path:
        # 等待用户确认期间文件可能已变化，重新生成的方案必须与预览完全一致。
        if evaluate(rule, path, rows, root, kernel) != item:
            raise ValueError("证据已变化，请重新检测")
    backup = persist(folder, item)
    details = dict(skill="repair." + rule.key, target=item.target, backup=backup.name)
    audit(folder, "repair-begin", item.before, item.after, **details)
    with access(True) as path:
        atomic(rule.file(path), item.before, item.after)
    try:
        with access(False) as path:
            if rule.file(path).read_bytes() != item.after or evaluate(rule, path, rows, root, kernel) is not False:
                raise ValueError("复查未通过")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        recheck()
        with access(True) as path:
            # 仅当文件仍是本次写入的内容时才回退，避免覆盖并发修改。
            atomic(rule.file(path), item.after, item.before)
        with access(False) as path:
            if rule.file(path).read_bytes() != item.before:
                raise ValueError("恢复校验失败，请人工检查")
        audit(folder, "repair-restored", item.after, item.before, **details)
        raise ValueError("复查失败，已恢复修复前配置")
    audit(folder, "repair-verified", item.before, item.after, **details)
    return True


def confirm(item, guided, *, confirm_path=None):
    rule = INDEX[item.key]
    if guided:
        print("  " + rule.symptom)
        if item.key in ("keyboard", "logs", "hostname", "updates"):
            print("  " + rule.explanation)
    else:
        print("  " + rule.label + " · /" + rule.path)
        print("  建议 · " + rule.explanation)
    for a, b in zip(item.before.splitlines(), item.after.splitlines()):
        if a != b:
            # 原配置行可能含凭据，预览只展示允许公开的字段。
            if not guided and item.key != "clock":
                print("  修改后", ascii(b.decode().split("#")[0])[:160])
            break
    print("  将先保存文件级备份；如复查失败，将尝试撤销本次修改。")
    if confirm_path:
        return input(f"  输入 {confirm_path} 确认写入真机磁盘，回车取消 > ").strip() == confirm_path
    return input("  [1] 修复   [0] 取消 > ").strip() == "1"


def _boot_reason(path, rule, rows, root, kernel):
    """细分 boot/EFI 规则无法生成方案的具体原因，不改变 evaluate 的三态返回值。"""
    try:
        data = rule.file(path).read_bytes()
        data.decode()
    except (OSError, ValueError):
        return "read_error", "无法读取配置文件"
    try:
        report = diagnose(data, rows, root)
    except (OSError, ValueError):
        return "read_error", "无法解析挂载配置"
    boot_risk = any(r["mount"] == "/boot" and r["status"] == "risk" for r in report.evidence)
    efi_risk = any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in report.evidence)
    if not boot_risk and not efi_risk:
        if any(r["mount"] == "/" and r["status"] != "clear" for r in report.evidence):
            return "root_unverified", "根分区尚未核实"
        if any(r["status"] != "clear" for r in report.evidence):
            return "other_risk", "存在其他配置风险"
        return "clear", "未发现需要修复的配置风险"
    if not any(r["mount"] == "/" and r["status"] == "clear" for r in report.evidence):
        return "root_unverified", "根分区尚未核实"
    if boot_risk and efi_risk:
        return "ambiguous", "同时存在 /boot 与 /boot/efi 异常"
    other_risk = any(
        r["mount"] not in ("/", "/boot", "/boot/efi") and r["status"] != "clear"
        for r in report.evidence
    )
    if efi_risk:
        options = efi_candidates(data, rows, root)
        if len(options) > 1:
            return "ambiguous", "存在多个 /boot/efi vfat 候选"
        if len(options) == 0:
            if other_risk:
                return "other_risk", "存在其他配置风险"
            return "other_risk", "无唯一可用的 /boot/efi vfat 候选"
        efi = options[0]
        if efi.get("protected") or not re.fullmatch(r"[a-fA-F0-9]{4}-[a-fA-F0-9]{4}", efi["uuid"]):
            return "other_risk", "候选 /boot/efi 分区受保护或 UUID 无效"
        try:
            has_media = bool(kernel(efi))
        except (OSError, ValueError, subprocess.SubprocessError):
            return "read_error", "无法读取候选 /boot/efi 分区"
        if not has_media:
            return "missing_efi", "缺少有效的 .efi 引导文件"
        return "other_risk", "存在其他配置风险"
    options = candidate_rows(data, rows, root)
    if len(options) > 1:
        return "ambiguous", "存在多个 /boot 候选"
    if len(options) == 0:
        if other_risk:
            return "other_risk", "存在其他配置风险"
        return "other_risk", "无唯一可用的 /boot 候选"
    boot = options[0]
    if (boot.get("protected")
            or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", boot["uuid"])):
        return "other_risk", "候选 /boot 分区受保护或 UUID 无效"
    try:
        has_media = bool(kernel(boot))
    except (OSError, ValueError, subprocess.SubprocessError):
        return "read_error", "无法读取候选 /boot 分区"
    if not has_media:
        return "missing_kernel", "缺少有效的内核文件"
    return "other_risk", "存在其他配置风险"


def _rule_reason(rule, path, rows, root, kernel):
    """返回 (原因代码, 中文说明)，仅用于界面区分无方案的具体原因。"""
    if rule.key == "boot":
        return _boot_reason(path, rule, rows, root, kernel)
    if rule.key == "grub":
        try:
            data = rule.file(path).read_bytes()
        except (OSError, ValueError):
            return "read_error", "无法读取引导配置文件"
        status, detail, _ = inspect_grub(data, path, rows, root)
        return status, detail
    try:
        data = rule.file(path).read_bytes()
        data.decode()
    except (OSError, ValueError):
        return "read_error", "无法读取配置文件"
    return "other_risk", "存在其他配置风险"


def run(folder, rows, root, access, kernel, recheck, guided=False, preview=False,
        mode="registered", selected=None):
    """先只读列出候选，预览模式不写入。一次最多确认执行一项，避免后续方案依赖旧证据。"""
    available = []
    reasons = []
    with access(False) as path:
        for rule in RULES:
            if selected and selected != "repair." + rule.key:
                continue
            result = evaluate(rule, path, rows, root, kernel)
            if result:
                available.append(result)
            elif result is None:
                code, detail = _rule_reason(rule, path, rows, root, kernel)
                reasons.append((rule, code, detail))
                if not guided:
                    print(f"  无法自动判断 · {rule.label}：{detail}")
            elif rule.key == "boot":
                code, detail = _boot_reason(path, rule, rows, root, kernel)
                if code != "clear":
                    reasons.append((rule, code, detail))
                    if not guided:
                        print(f"  {rule.label}：{detail}")
    if not available:
        if not reasons:
            print("  当前未发现需要修复的问题，未做更改。" if guided else "  未发现需要修复的配置风险。")
            return None
        if guided:
            details = list(dict.fromkeys(detail for _, _, detail in reasons))
            print(f"  {'；'.join(details)}，暂无法安全生成修复方案，未做更改。")
        else:
            print("  没有可安全执行的修复方案。")
        return None
    for i, item in enumerate(available, 1):
        rule = INDEX[item.key]
        if not guided:
            print(f"  [{i}] {rule.label} · {rule.explanation}")
    if preview:
        return None
    if len(available) > 1 and not guided:
        key = input("  选择一项，0 返回 > ").strip()
        if key not in {str(i + 1) for i in range(len(available))}:
            print("  已取消，未做更改。")
            return "cancelled"
        item = available[int(key)-1]
    else:
        item = available[0]
    ctx = RepairTarget(mode, folder, rows, root, access, kernel, recheck, guided, item)
    if REGISTRY.invoke("repair." + item.key, mode, context=ctx):
        print("  配置已写入并回读复查通过；实际效果仍需启动验证。")
        return item.key
    print("  已取消，未做更改。")
    return "cancelled"


def has_kernel(path):
    """仅将具有名称后缀的非空常规文件作为内核候选。"""
    from stat import S_ISREG
    for entry in path.glob("vmlinuz-?*"):
        meta = entry.lstat()
        if S_ISREG(meta.st_mode) and meta.st_size > 0 and not getattr(meta, "st_file_attributes", 0) & 0x400:
            return True
    from boot_health import riscv_image
    from platform_matrix import make_dir_accessor
    access = make_dir_accessor(path, max_entries=1024)
    return any(riscv_image(access, name, access["file_size"](name))
               for name in access["list_dir"]("") or () if name.startswith("vmlinux-"))


def has_efi(path):
    """对只读挂载的候选分区做有限枚举，仅接受可核对的 EFI 应用头。"""
    from boot_inventory import efi_application
    from platform_matrix import make_dir_accessor

    access = make_dir_accessor(path, max_entries=1024)
    roots = [name for name in access["list_dir"]("") or () if name.lower() == "efi"]
    if len(roots) != 1:
        return False
    pending = [(roots[0], 1)]
    remaining = 4096
    while pending:
        parent, depth = pending.pop()
        names = access["list_dir"](parent)
        if names is None or len(names) > remaining:
            return False
        remaining -= len(names)
        for name in names:
            relative = parent + "/" + name
            if access["is_dir"](relative):
                if depth < 6:
                    pending.append((relative, depth + 1))
            elif name.lower().endswith(".efi"):
                size = access["file_size"](relative)
                if size and efi_application(access["read_prefix"](relative), size, name):
                    return True
    return False


def check_boot_media(row, path):
    """按分区文件系统选择核验项：vfat 核查 .efi 引导文件，ext4 核查 vmlinuz 内核。"""
    fs = row.get("fs") or "ext4"
    if fs == "vfat":
        return has_efi(path)
    if fs == "ext4":
        return has_kernel(path)
    return False


def on_copy(folder, disk, rows, root, preview=False, mode="copy", selected=None):
    """将副本挂载与分区复核封装为操作，复用登记盘相同的修复判断。"""
    from repair import layout
    def kernel(row):
        with mounted(disk, row) as path:
            return check_boot_media(row, path)

    def recheck():
        if layout(folder) != (disk, rows, root):
            raise ValueError("分区已变化")

    print("  工作副本 ·", folder.name)
    return run(folder, rows, root, lambda write: mounted(disk, root, write),
               kernel, recheck, preview=preview, mode=mode, selected=selected)


def evaluate_mount(rule, path, rows, root, kernel, *, evidence=()):
    """按独立绑定证据评估根、swap、数据、boot 与 efi 挂载引用最小修复方案。

    保持三态返回约定：可执行 Proposal、无须修复 False、证据不足或冲突 None。
    原有 evaluate / boot_change 的 boot/EFI 唯一性逻辑不被削弱。
    """
    from mount_plan import plan_single_mount
    if rule.key != "boot":
        return evaluate(rule, path, rows, root, kernel)
    try:
        data = rule.file(path).read_bytes()
        data.decode("utf-8")
        after, mp = plan_single_mount(data, rows, root, evidence=evidence, media_check=kernel)
        if mp.status == "clear":
            return False
        if not after or after == data or len(after) > 65536:
            return None
        return Proposal(rule.key, data, after, target_id(root))
    except (ValueError, OSError):
        return None


def execute_mount(folder, item, rows, root, access, kernel, approve, recheck, *, evidence=()):
    """执行挂载引用扩展方案，复用现有审批、重算比对、备份、原子替换、回退和审计。"""
    from mount_plan import apply_mount_plan
    if item.key != "boot":
        return execute(folder, item, rows, root, access, kernel, approve, recheck)
    if item.target != target_id(root):
        raise ValueError("修复目标已变化")
    return apply_mount_plan(
        folder,
        item.before,
        item.after,
        rows,
        root,
        access,
        approve,
        recheck,
        evidence=evidence,
        media_check=kernel,
        skill="repair." + item.key,
    )
