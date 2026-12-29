"""Validate local evidence from qemu-fstab.sh in its private working directory."""
import hashlib
import json
from pathlib import Path


def check(root):
    bad = b"33333333-3333-4333-8333-333333333333"
    good = b"22222222-2222-4222-8222-222222222222"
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
            if not mounted and not any("can't find UUID=" + bad.decode() in line for line in lines):
                raise ValueError(stage + ": expected missing UUID")
        if [s for s in lines if s.startswith("SYST-")] != ["SYST-INIT", *expected]:
            raise ValueError(stage + ": inconsistent guest markers")
        if not lines[-1].endswith("reboot: Power down"):
            raise ValueError(stage + ": unclean shutdown")


if __name__ == "__main__":
    check(Path.cwd())
    print("PASS: boot failure, repair, boot mount, rollback, original failure")
