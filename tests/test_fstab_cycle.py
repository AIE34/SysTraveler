"""Negative controls for the optional VM lab, without launching a VM."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
from check_fstab_cycle import check


class CycleEvidence(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.evidence()

    def evidence(self, efi=False):
        root = self.root
        (root / "bootroot/etc").mkdir(parents=True, exist_ok=True)
        bad = "C707-7421" if efi else "33333333-3333-4333-8333-333333333333"
        mount = "/boot/efi vfat" if efi else "/boot ext4"
        raw = f"UUID={bad} {mount} ro 0 2\n".encode()
        fixed = raw.replace(b"7421", b"7420") if efi else raw.replace(b"3", b"2")
        for name in ("bootroot/etc/fstab", "restored.fstab", "original.bak"):
            (root / name).write_bytes(raw)
        (root / "fixed.fstab").write_bytes(fixed)
        old, new = (hashlib.sha256(data).hexdigest() for data in (raw, fixed))
        with (root / "audit.jsonl").open("w") as audit:
            for action, before, after in (("repair", old, new), ("rollback", new, old)):
                for suffix in ("-begin", ""):
                    print(json.dumps(dict(action=action + suffix, before=before, after=after)), file=audit)
        for stage in ("baseline", "fix", "fixed", "back", "restored"):
            if stage in ("fix", "back"):
                body = "SYST-PREVIEW-UNCHANGED\nSYST-APPLIED\nSYST-CLEAN"
            elif stage == "fixed":
                body = "SYST-TARGET-INIT\nSYST-TARGET-MOUNTED"
            else:
                body = f"SYST-TARGET-INIT\nmount: can't find UUID={bad}.\nSYST-TARGET-FAILED"
            if efi:
                body = body.replace("SYST-TARGET-INIT", "SYST-TARGET-INIT\nSYST-UEFI")
            (root / (stage + ".log")).write_text(f"SYST-INIT\n{body}\nreboot: Power down\n")

    def test_cycle(self):
        check(self.root)

    def test_efi_requires_firmware_for_all_boots(self):
        self.evidence(efi=True)
        check(self.root, "efi")
        with self.assertRaises(ValueError):
            check(self.root, "ext4")
        for stage in ("baseline", "fixed", "restored"):
            with self.subTest(stage=stage):
                path = self.root / (stage + ".log")
                original = path.read_bytes()
                path.write_bytes(original.replace(b"SYST-UEFI", b""))
                with self.assertRaises(ValueError):
                    check(self.root, "efi")
                path.write_bytes(original)

    def test_missing_or_corrupt_evidence(self):
        for name, token in (("back.log", b"SYST-PREVIEW-UNCHANGED"), ("fixed.log", b"SYST-TARGET-MOUNTED"),
                            ("restored.log", b"can't find"), ("baseline.log", b"Power down"),
                            ("audit.jsonl", b"rollback"), ("fixed.fstab", b"ro"),
                            ("original.bak", b"ro"), ("restored.fstab", b"ro")):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original.replace(token, b"INVALID"))
                with self.assertRaises(ValueError):
                    check(self.root)
                path.write_bytes(original)
