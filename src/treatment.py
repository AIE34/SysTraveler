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
                    mounted, plan, plan_efi, private_file, sync_directory)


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


def run(folder, rows, root, access, kernel, recheck, guided=False, preview=False,
        mode="registered", selected=None):
    """先只读列出候选，预览模式不写入。一次最多确认执行一项，避免后续方案依赖旧证据。"""
    available = []
    with access(False) as path:
        for rule in RULES:
            if selected and selected != "repair." + rule.key:
                continue
            result = evaluate(rule, path, rows, root, kernel)
            if result:
                available.append(result)
            elif result is None and not guided:
                print("  无法自动判断 ·", rule.label)
    if not available:
        if not guided:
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
            return None
        item = available[int(key)-1]
    else:
        item = available[0]
    ctx = RepairTarget(mode, folder, rows, root, access, kernel, recheck, guided, item)
    if REGISTRY.invoke("repair." + item.key, mode, context=ctx):
        print("  配置复查通过。实际效果仍需启动验证。")
        return item.key
    print("  未做更改。")
    return "cancelled"


def has_kernel(path):
    return any(not f.is_symlink() and f.is_file() and f.stat().st_size > 0
               for f in path.glob("vmlinuz-*"))


def has_efi(path):
    """检查 EFI 系统分区内是否存在非空 .efi 引导文件（兼容大小写目录与文件名）。"""
    for entry in path.iterdir():
        if entry.is_dir() and not entry.is_symlink() and entry.name.lower() == "efi":
            for item in entry.rglob("*"):
                if (not item.is_symlink() and item.is_file()
                        and item.suffix.lower() == ".efi" and item.stat().st_size > 0):
                    return True
    return False


def check_boot_media(row, path):
    """按分区文件系统选择核验项：vfat 核查 .efi 引导文件，ext4 核查 vmlinuz 内核。"""
    return has_efi(path) if row.get("fs") == "vfat" else has_kernel(path)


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
