"""Validate local evidence from qemu-fstab.sh in its private working directory."""
import hashlib
import json
import sys
from pathlib import Path


def check_debian(stage, lines, uuid, missing, serial, efi, split=False, parent=False):
    # Use the checked-out classifier, never import code from a log directory.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    try:
        from uefi_lab import classify_boot_log, _strip_ansi
    finally:
        sys.path.pop(0)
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
        elif not mounted:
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


def check(root, profile="ext4"):
    bad = b"33333333-3333-4333-8333-333333333333"
    good = b"22222222-2222-4222-8222-222222222222"
    variant = profile.removeprefix("arm64-")
    if variant in ("efi", "debian-efi", "debian-split-efi"):
        bad, good = b"C707-7421", b"C707-7420"
    elif profile not in ("ext4", "arm64") and variant not in ("debian", "debian-parent-efi"):
        raise ValueError("unknown profile")
    original = (root / "bootroot/etc/fstab").read_bytes()
    fixed = (root / "fixed.fstab").read_bytes()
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
        if (root / name).read_bytes() != original:
            raise ValueError(name)
    old, new = (hashlib.sha256(data).hexdigest() for data in (original, fixed))
    audit = [json.loads(line) for line in (root / "audit.jsonl").read_bytes().splitlines()]
    if [(a["action"], a["before"], a["after"]) for a in audit] != [
        ("repair-begin", old, new), ("repair", old, new),
        ("rollback-begin", new, old), ("rollback", new, old),
    ]:
        raise ValueError("inconsistent audit")
    for stage in ("baseline", "fix", "fixed", "back", "restored"):
        lines = (root / (stage + ".log")).read_text().splitlines()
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
            if profile in ("efi", "arm64-efi"):
                expected.insert(1, "SYST-UEFI")
            failures = [line for line in lines if line.startswith("mount: ") and "can't find UUID=" in line]
            message = f"mount: {mount.decode()}: can't find UUID={bad.decode()}."
            if failures != ([] if mounted else [message]):
                raise ValueError(stage + ": inconsistent missing UUID or mount point")
        if profile.startswith("arm64"):
            expected.insert(0, "SYST-ARM64")
        if [s for s in lines if s.startswith("SYST-")] != ["SYST-INIT", *expected]:
            raise ValueError(stage + ": inconsistent guest markers")
        if not lines[-1].endswith("reboot: Power down"):
            raise ValueError(stage + ": unclean shutdown")


if __name__ == "__main__":
    check(Path.cwd(), *sys.argv[1:])
    print("PASS: boot failure, repair, boot mount, rollback, original failure")
