"""Validate local evidence from qemu-fstab.sh in its private working directory."""
import hashlib
import json
import sys
from pathlib import Path


def check(root, profile="ext4"):
    bad = b"33333333-3333-4333-8333-333333333333"
    good = b"22222222-2222-4222-8222-222222222222"
    if profile in ("efi", "arm64-efi"):
        bad, good = b"C707-7421", b"C707-7420"
    elif profile not in ("ext4", "arm64"):
        raise ValueError("unknown profile")
    original = (root / "bootroot/etc/fstab").read_bytes()
    fixed = (root / "fixed.fstab").read_bytes()
    if original.count(bad) != 1 or fixed != original.replace(bad, good):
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
        else:
            mounted = stage == "fixed"
            expected = ["SYST-TARGET-INIT", "SYST-TARGET-MOUNTED" if mounted else "SYST-TARGET-FAILED"]
            if profile in ("efi", "arm64-efi"):
                expected.insert(1, "SYST-UEFI")
            if not mounted and not any("can't find UUID=" + bad.decode() in line for line in lines):
                raise ValueError(stage + ": expected missing UUID")
        if profile in ("arm64", "arm64-efi"):
            expected.insert(0, "SYST-ARM64")
        if [s for s in lines if s.startswith("SYST-")] != ["SYST-INIT", *expected]:
            raise ValueError(stage + ": inconsistent guest markers")
        if not lines[-1].endswith("reboot: Power down"):
            raise ValueError(stage + ": unclean shutdown")


if __name__ == "__main__":
    check(Path.cwd(), *sys.argv[1:])
    print("PASS: boot failure, repair, boot mount, rollback, original failure")
