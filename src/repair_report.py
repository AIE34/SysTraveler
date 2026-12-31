"""Compare one disposable fstab experiment without opening images or exposing log text."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from fstab_cycle import FILES, STAGES, check_config, check_stage, expected_uuids
from i18n import get_mode, raw_output
from platform_matrix import make_dir_accessor

MANIFEST = "evidence.sha256"
CONFIGS = ("bootroot/etc/fstab", "fixed.fstab", "restored.fstab", "original.bak")
PROFILES = ("ext4", "riscv64", "riscv64-uboot", "riscv64-debian", "efi", "arm64", "arm64-efi", "arm64-uboot") + tuple(
    arch + "debian" + mode for arch in ("", "arm64-")
    for mode in ("", "-efi", "-split-efi", "-parent-efi"))


def _read(root):
    if ".." in root.parts:
        raise ValueError
    root = root.absolute()
    for part in (root, *root.parents):
        if part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError
    if not root.is_dir():
        raise ValueError
    before = root.lstat()
    access = make_dir_accessor(root)
    files = {}
    for name in (*FILES, MANIFEST):
        data = access["read_evidence"](name)
        if data is not None:
            files[name] = data
    if not os.path.samestat(before, root.lstat()):
        raise ValueError
    return files


def _binding(files, requested):
    """Never resolve a name from the manifest or reveal a case token."""
    tags = set()
    tagged = 0
    for stage in STAGES:
        lines = files.get(stage + ".log", b"").splitlines()
        marks = [line for line in lines if line.startswith(b"SYSTCASE ")]
        if marks:
            if len(marks) != 1 or marks[0] != lines[0]:
                raise ValueError
            _, token, profile, name = marks[0].split()
            if name != stage.encode():
                raise ValueError
            tags.add((token, profile))
            tagged += 1
    for name in CONFIGS:
        marks = [line for line in files.get(name, b"").splitlines() if line.startswith(b"# syst-case ")]
        if marks:
            if len(marks) != 1:
                raise ValueError
            _, _, token, profile = marks[0].split()
            tags.add((token, profile))
            tagged += 1
    if len(tags) > 1:
        raise ValueError
    if tags:
        token, profile = tags.pop()
        profile = profile.decode("ascii")
        if (not re.fullmatch(rb"[0-9a-f]{32}", token) or profile not in PROFILES
                or requested and profile != requested):
            raise ValueError
    else:
        profile = requested
    complete = False
    if MANIFEST in files:
        entries = {}
        for line in files[MANIFEST].decode("ascii").splitlines():
            digest, name = line.split("  ")
            if name not in FILES or name in entries or not re.fullmatch("[0-9a-f]{64}", digest):
                raise ValueError
            if name in files and hashlib.sha256(files[name]).hexdigest() != digest:
                raise ValueError
            entries[name] = digest
        complete = set(entries) == set(FILES) == files.keys() - {MANIFEST}
    return profile, complete and tagged == len(CONFIGS) + len(STAGES)


def _stage(stage, data, profile):
    if not data or not profile:
        return "unknown"
    lines = data.decode("utf-8", "replace").splitlines()
    if stage in ("fix", "back"):
        choices = [(stage, "preview_and_apply")]
    else:
        choices = [("baseline", "mount_failed"), ("fixed", "mounted")]
    for expected, result in choices:
        try:
            check_stage(expected, lines, profile)
        except ValueError:
            continue
        return result
    # A transient parent timeout can mask the fault injected into the ESP reference.
    if profile.endswith("-split-efi") and stage not in ("fix", "back"):
        from uefi_lab import _strip_ansi
        if "[DEPEND] Dependency failed for boot.mount - /boot." in _strip_ansi("\n".join(lines)).splitlines():
            return "parent_dependency_seen"
    return "unknown"


def compare(root, requested=None):
    result = dict(schema="syst.repair_compare/1", scope="qemu_fstab", read_only=True,
                  authorized=False, status="inconclusive", recovered=None, rollback_consistent=None)
    try:
        files = _read(root)
        profile, bound = _binding(files, requested)
    except (ValueError, OSError):
        return dict(result, status="rejected", reason="case_or_integrity")
    stages = {key: _stage(key, files.get(key + ".log"), profile) for key in STAGES}
    result.update(profile=profile, stages=stages, bound=bound)
    if profile:
        arch = "aarch64" if profile.startswith("arm64") else "x86_64"
        result.update(architecture="riscv64" if profile.startswith("riscv64") else arch,
                      mount="/boot/efi" if expected_uuids(profile)[1] == b"C707-7420" else "/boot")
    if "bootroot/etc/fstab" in files and any(
            name in files and files[name] != files["bootroot/etc/fstab"] for name in ("original.bak", "restored.fstab")):
        return dict(result, status="rejected", reason="configuration_or_audit")
    if not bound:
        return dict(result, reason="missing_or_unbound")
    try:
        check_config(files, profile)
    except (ValueError, TypeError, KeyError, RecursionError):
        return dict(result, status="rejected", reason="configuration_or_audit")
    result["configuration"] = "reference_corrected_and_original_restored"
    if stages["baseline"] != "mount_failed" or stages["fix"] != "preview_and_apply":
        return dict(result, reason="insufficient_boot_evidence")
    if stages["fixed"] in ("mounted", "mount_failed"):
        result["recovered"] = stages["fixed"] == "mounted"
    if stages["back"] == "preview_and_apply" and stages["restored"] in ("mounted", "mount_failed"):
        result["rollback_consistent"] = stages["restored"] == stages["baseline"]
    if None in (result["recovered"], result["rollback_consistent"]):
        return dict(result, reason="insufficient_boot_evidence")
    result["status"] = "verified" if result["recovered"] and result["rollback_consistent"] else "failed"
    return result


def render(report):
    zh = get_mode() == "zh"
    labels = {
        "verified": "修复后挂载成功，回滚后复现原故障",
        "failed": "修复或回滚结果与预期不符",
        "inconclusive": "证据不足，无法确认",
        "rejected": "拒绝对比",
        "case_or_integrity": "请核对案例编号、文件摘要和目录归属",
        "configuration_or_audit": "配置、备份或审计记录不一致",
        "missing_or_unbound": "缺少完整记录或同案标识",
        "insufficient_boot_evidence": "启动或救援证据不足",
        "parent_dependency_seen": "日志出现 /boot 依赖失败，不能单独确认 EFI 故障",
        "mount_failed": "挂载失败", "mounted": "挂载成功", "unknown": "未确认",
        "preview_and_apply": "预览未改动，已确认执行",
    }

    def label(key):
        return labels[key] if zh else key.replace("_", " ")

    lines = [label(report["status"])]
    if report.get("profile"):
        lines.append(report["architecture"] + "  " + report["mount"])
        if report["profile"].endswith("-uboot"):
            lines.append("实验场景  U-Boot / extlinux" if zh else "Lab profile  U-Boot / extlinux")
    if "reason" in report:
        lines.append(label(report["reason"]))
    if "stages" in report:
        names = ("修复前", "修复操作", "修复后", "回滚操作", "回滚后") if zh else STAGES
        for name, state in zip(names, report["stages"].values()):
            lines.append(f"  {name}  {label(state)}")
    lines.append("仅核对 QEMU 实验记录，未验证实体机或登录认证。" if zh else
                 "QEMU records only. Hardware and authentication unverified.")
    return "\n".join(lines)


def main(argv):
    zh = get_mode() == "zh"
    summary = "只读对比一次 QEMU 挂载实验的修复与回滚证据" if zh else "Compare one QEMU fstab run (read-only)."
    parser = argparse.ArgumentParser(prog="syst repair-report", allow_abbrev=False, description=summary)
    sub = parser.add_subparsers(required=True)
    cmd = sub.add_parser("compare", allow_abbrev=False, description=summary)
    cmd.add_argument("directory", type=Path, help="单个实验目录" if zh else "One experiment directory")
    cmd.add_argument("--profile", metavar="PROFILE", choices=PROFILES,
                     help="旧记录的原实验名称，无法确认同案" if zh else "Original profile for legacy records")
    cmd.add_argument("--json", action="store_true", help="脱敏 JSON" if zh else "Redacted JSON")
    args = parser.parse_args(argv)
    result = compare(args.directory, args.profile)
    with raw_output():
        print(json.dumps(result, indent=2) if args.json else render(result))
    return 0 if result["status"] == "verified" else 1
