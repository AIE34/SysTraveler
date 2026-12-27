"""仅在临时目录中生成样本，不访问真实系统盘。"""
import io
import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import boot_lab as lab
import test_boot_inventory as inventory


class BootLabTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "broken").mkdir()
        (self.root / "reference").mkdir()
        self.bcd = inventory.BcdHeaderTests.header().ljust(8192, b"X")
        self.plist = plistlib.dumps(dict(ProductVersion="15.0", Secret="PRIVATE"))

    def samples(self, kind, original, good):
        self.source, self.reference = (self.root / folder / lab.FILES[kind] for folder in ("broken", "reference"))
        self.source.write_bytes(original)
        self.reference.write_bytes(good)
        return [kind, str(self.root), "--reference-sha256", lab.sha(good), "--json"]

    def cli(self, args):
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(lab.main(args), 0)
        self.assertNotIn("PRIVATE", output.getvalue())
        return json.loads(output.getvalue())

    def test_confirm_replace_verify_rollback_and_unchanged_files(self):
        for kind, original, good in (("bcd", b"regf", self.bcd),
                                     ("macos-version", b"", self.plist)):
            args = self.samples(kind, original, good)
            with patch.object(lab, "simulate", side_effect=AssertionError):
                preview = self.cli(args)
            self.assertFalse(preview["simulated"])
            result = self.cli(args + ["--confirm", preview["confirmation"]])
            self.assertTrue(result["rolled_back"])
            self.assertFalse(result["authorized"])
            self.assertEqual(result["restored_sha256"], lab.sha(original))
            self.assertEqual(result["backup_sha256"], result["source_sha256"])
            self.assertEqual(self.source.read_bytes(), original)
            self.assertEqual(self.reference.read_bytes(), good)

    def test_stale_confirmation_and_untrusted_reference(self):
        args = self.samples("bcd", b"regf", self.bcd)
        token = self.cli(args)["confirmation"]
        self.source.write_bytes(b"regfX")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd), token)
        self.reference.write_bytes(self.bcd + b"X")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
        self.reference.write_bytes(b"regf")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(b"regf"))

    def test_ambiguous_or_healthy_targets_are_refused(self):
        dirty = inventory.BcdHeaderTests.header(second=2)
        for original in (self.bcd, b"not-bcd", dirty, dirty.ljust(8192), b"x" * (4 * 1024 * 1024 + 1)):
            self.samples("bcd", original, self.bcd)
            with self.assertRaises(ValueError):
                lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
        self.samples("macos-version", b"bplist00", self.plist)
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "macos-version", lab.sha(self.plist))

    def test_rollback_even_when_validation_raises(self):
        with patch.object(lab, "state", side_effect=ValueError("injected")) as check:
            with self.assertRaisesRegex(ValueError, "injected"):
                lab.simulate("bcd", b"regf", self.bcd, "consistent_header")
            self.assertEqual(check.call_args.args[1], b"regf")

    def test_hardlinks_and_linked_directories_refused(self):
        self.samples("bcd", b"regf", self.bcd)
        try:
            os.link(self.reference, self.root / "alias")
        except OSError:
            self.skipTest("hard links unavailable")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
        (self.root / "alias").unlink()
        self.reference.parent.rename(self.root / "other")
        try:
            self.reference.parent.symlink_to(self.root / "other", target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
