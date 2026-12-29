import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from reports import export
from repair import audit


class ReportTests(unittest.TestCase):
    def test_export(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            audit(root, "repair-verified", b"private", b"changed", skill="repair.logs", extra="private")
            text = (root / "report.md").read_text(encoding="utf8")
            self.assertIn("配置复查通过", text)
            self.assertNotIn("private", text)
            self.assertNotIn("private", (root / "report.json").read_text(encoding="utf8"))

    def test_firmware_scope_is_explicit_and_never_guessed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for action in ("verified", "boot-failed"):
                audit(root, action, b"a", b"a", firmware="bios")
            audit(root, "verified", b"a", b"a")
            audit(root, "verified", b"a", b"a", firmware="untrusted-value")
            rows = export(root)["events"]
            for row in rows[:2]:
                self.assertEqual(row["firmware"], "bios")
                self.assertIn("未验证 UEFI", row["result"])
            for row in rows[2:]:
                self.assertNotIn("firmware", row)
                self.assertEqual(row["result"], "启动验证通过")
            text = (root / "report.md").read_text(encoding="utf8")
            self.assertEqual(text.count("传统 BIOS"), 2)
            self.assertNotIn("untrusted-value", text)

    def test_limit_and_invalid(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "audit.jsonl").write_text((json.dumps(dict(time=0, action="test"))+"\n")*110+"bad")
            rows = export(root)["events"]
            self.assertEqual(len(rows), 100)
            self.assertEqual(rows[-1]["action"], "invalid")
