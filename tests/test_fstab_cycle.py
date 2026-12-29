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
        self.root = root = Path(work.name)
        (root / "bootroot/etc").mkdir(parents=True)
        bad = "33333333-3333-4333-8333-333333333333"
        raw = f"UUID={bad} /boot ext4 ro 0 2\n".encode()
        fixed = raw.replace(b"3", b"2")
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
            (root / (stage + ".log")).write_text(f"SYST-INIT\n{body}\nreboot: Power down\n")

    def test_cycle(self):
        check(self.root)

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
