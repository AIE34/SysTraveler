"""Shared, read-only checks for the five QEMU fstab stages."""
import hashlib
import json
import re

from card_io import unique

STAGES = ("baseline", "fix", "fixed", "back", "restored")
FILES = tuple(stage + ".log" for stage in STAGES) + (
    "audit.jsonl", "bootroot/etc/fstab", "fixed.fstab", "restored.fstab", "original.bak")


def check_debian(stage, lines, uuid, missing, serial, efi, split=False, parent=False):
    from uefi_lab import classify_boot_log, _strip_ansi
    text = _strip_ansi("\n".join(lines))
    if efi:
        evidence = classify_boot_log(text, expected_esp_uuid="C707-7420" if parent else uuid, firmware="uefi",
                                     expected_boot_uuid="22222222-2222-4222-8222-222222222222" if split else None)
        dependency = "boot.mount - /boot." if parent else "boot-efi.mount - /boot/efi."
    else:
        evidence = classify_boot_log(text, expected_boot_uuid=uuid)
        dependency = "boot.mount - /boot."
    # systemd shortens the long ext4 UUID to fit the serial console.
    device = "/dev/disk/by-uuid/" + missing if efi and not parent else missing[-22:]
    if "Debian GNU/Linux 13" not in text:
        raise ValueError(stage + ": missing Debian boot")
    if split and stage != "fixed":
        mounted = "[  OK  ] Mounted boot.mount - /boot." in text.splitlines()
        if parent:
            if mounted or "Dependency failed for boot-efi.mount - /boot/efi." not in text:
                raise ValueError(stage + ": missing downstream ESP failure or contradictory parent mount")
        elif not mounted or "Dependency failed for boot.mount - /boot." in text:
            raise ValueError(stage + ": missing successful parent mount")
    if stage == "fixed":
        if f"Debian GNU/Linux 13 syst-lab {serial}" not in lines:
            raise ValueError(stage + ": wrong serial console")
        if "FAILED" in text:
            raise ValueError(stage + ": failed systemd unit")
        if not evidence.passed or not any(line.strip() == "syst-lab login:" for line in lines):
            raise ValueError(stage + ": missing mount or getty")
    elif (not evidence.emergency_seen or evidence.boot_mounted or evidence.esp_mounted or evidence.login_seen
          or "Dependency failed for " + dependency not in text
          or not any("Timed out waiting for device" in line and line.endswith(device + ".")
                     for line in text.splitlines())):
        raise ValueError(stage + ": expected boot mount dependency failure")


def _variant(profile):
    if profile == "riscv64-debian":
        return "debian"
    return profile.removeprefix("arm64-")


def expected_uuids(profile):
    bad = b"33333333-3333-4333-8333-333333333333"
    good = b"22222222-2222-4222-8222-222222222222"
    variant = _variant(profile)
    if variant in ("efi", "debian-efi", "debian-split-efi"):
        bad, good = b"C707-7421", b"C707-7420"
    elif profile not in ("ext4", "riscv64", "riscv64-uboot", "arm64", "arm64-uboot") and variant not in ("debian", "debian-parent-efi"):
        raise ValueError("unknown profile")
    return bad, good


def check_config(files, profile):
    bad, good = expected_uuids(profile)
    variant = _variant(profile)
    original = files["bootroot/etc/fstab"]
    fixed = files["fixed.fstab"]
    parent = variant == "debian-parent-efi"
    mount, fs = (b"/boot/efi", b"vfat") if profile.endswith("efi") and not parent else (b"/boot", b"ext4")
    entries = [line.split() for line in original.splitlines() if not line.lstrip().startswith(b"#")]
    split = parent or profile.endswith("-split-efi")
    if parent:
        esps = [row[:3] for row in entries if len(row) > 1 and row[1] == b"/boot/efi"]
        if esps != [[b"UUID=C707-7420", b"/boot/efi", b"vfat"]]:
            raise ValueError("unexpected ESP")
    elif split:
        boots = [row[:3] for row in entries if len(row) > 1 and row[1] == b"/boot"]
        if boots != [[b"UUID=22222222-2222-4222-8222-222222222222", b"/boot", b"ext4"]]:
            raise ValueError("unexpected separate /boot")
    targets = [row for row in entries if len(row) > 1 and row[1] == mount]
    if (len(targets) != 1 or len(targets[0]) != 6 or targets[0][:3] != [b"UUID=" + bad, mount, fs]
            or original.count(bad) != 1 or fixed != original.replace(bad, good)):
        raise ValueError("unexpected fstab diff")
    for name in ("original.bak", "restored.fstab"):
        if files[name] != original:
            raise ValueError(name)
    old, new = (hashlib.sha256(data).hexdigest() for data in (original, fixed))
    audit = [json.loads(line, object_pairs_hook=unique) for line in files["audit.jsonl"].splitlines()]
    if [(a["action"], a["before"], a["after"]) for a in audit] != [
        ("repair-begin", old, new), ("repair", old, new),
        ("rollback-begin", new, old), ("rollback", new, old),
    ]:
        raise ValueError("inconsistent audit")


def _check_uboot(lines, profile):
    """仅确认实验配置下 U-Boot 从第二分区取到同版本内核和 initrd。"""
    riscv = profile == "riscv64-uboot"
    if riscv:
        boot = (r"OpenSBI v[0-9]+\.[0-9]+.*", r"U-Boot [0-9]{4}\.[0-9]{2}.*",
                r"Scanning virtio 0:2\.\.\.", r"Found /extlinux/extlinux\.conf",
                r"Retrieving file: /extlinux/extlinux\.conf")
        prefix, arch, serial = "vmlinux", "riscv64", "ttyS0"
    else:
        boot = (r"U-Boot [0-9]{4}\.[0-9]{2}.*",
                r"\s*[0-9a-f]+\s+extlinux\s+ready\s+virtio\s+2\s+[^ ]+\s+/extlinux/extlinux\.conf",
                r"\*\* Booting bootflow 'virtio-blk#\d+\.bootdev\.part_2' with extlinux")
        prefix, arch, serial = "vmlinuz", "arm64", "ttyAMA0"
    patterns = boot + (
        rf"Retrieving file: /{prefix}-([A-Za-z0-9_.+-]+-{arch})",
        rf"Retrieving file: /initrd\.img-([A-Za-z0-9_.+-]+-{arch})",
        rf"append: console={serial} panic=-1 quiet stage=boot syst_extlinux",
        r"Starting kernel \.\.\.",
        r"SYST-INIT",
    )
    matches = []
    for pattern in patterns:
        found = [(i, match) for i, line in enumerate(lines) if (match := re.fullmatch(pattern, line))]
        if len(found) != 1 or (matches and found[0][0] <= matches[-1][0]):
            raise ValueError("incomplete or conflicting U-Boot evidence")
        matches.append(found[0])
    kernel, initrd = matches[len(boot):len(boot) + 2]
    if (kernel[1][1] != initrd[1][1]
            or sum(s.startswith("Retrieving file:") for s in lines) != (3 if riscv else 2)):
        raise ValueError("unexpected U-Boot kernel or initrd")


def check_stage(stage, lines, profile):
    bad, good = expected_uuids(profile)
    variant = _variant(profile)
    parent = variant == "debian-parent-efi"
    split = parent or variant == "debian-split-efi"
    mount = b"/boot/efi" if profile.endswith("efi") and not parent else b"/boot"
    if stage in ("fix", "back"):
        expected = ["SYST-PREVIEW-UNCHANGED", "SYST-APPLIED", "SYST-CLEAN"]
    elif variant in ("debian-parent-efi", "debian", "debian-efi", "debian-split-efi"):
        serial = "ttyAMA0" if profile.startswith("arm64-") else "ttyS0"
        efi = profile.endswith("-efi")
        check_debian(stage, lines, good.decode(), bad.decode(), serial, efi, split, parent)
        expected = ["SYST-UEFI"] if efi else []
    else:
        mounted = stage == "fixed"
        expected = ["SYST-TARGET-INIT", "SYST-TARGET-MOUNTED" if mounted else "SYST-TARGET-FAILED"]
        if profile.endswith("-uboot"):
            _check_uboot(lines, profile)
            expected.insert(0, "SYST-EXTLINUX")
        if profile in ("efi", "arm64-efi"):
            expected.insert(1, "SYST-UEFI")
        failures = [line for line in lines if line.startswith("mount: ") and "can't find UUID=" in line]
        message = f"mount: {mount.decode()}: can't find UUID={bad.decode()}."
        if failures != ([] if mounted else [message]):
            raise ValueError(stage + ": inconsistent missing UUID or mount point")
    if profile.startswith("arm64"):
        expected.insert(0, "SYST-ARM64")
    elif profile.startswith("riscv64"):
        expected.insert(0, "SYST-RISCV64")
    if [s for s in lines if s.startswith("SYST-")] != ["SYST-INIT", *expected]:
        raise ValueError(stage + ": inconsistent guest markers")
    if not lines or not lines[-1].endswith("reboot: Power down"):
        raise ValueError(stage + ": unclean shutdown")
