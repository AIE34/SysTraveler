from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import installer


class InstallerTests(unittest.TestCase):
    def test_reject_other_media(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "other.iso"
            iso.write_bytes(b"unknown")
            with self.assertRaisesRegex(ValueError, "校验失败"):
                installer.install(iso, Path(tmp), "unused")
            self.assertFalse((Path(tmp) / "disk.raw").exists())

    def test_never_replace_without_flag(self):
        with tempfile.TemporaryDirectory() as tmp, patch("repair.sync_directory"):
            stage, case = Path(tmp) / "stage", Path(tmp) / "target"
            stage.mkdir()
            case.mkdir()
            with self.assertRaisesRegex(ValueError, "占用"):
                installer.activate(stage, case, None)
            self.assertTrue(stage.exists())

    def test_disk_changed(self):
        from contextlib import nullcontext
        from snapshots import stamp
        with (tempfile.TemporaryDirectory() as tmp, patch("repair.sync_directory"),
              patch("repair.private_file", side_effect=lambda p: p),
              patch("repair.locked_case", return_value=nullcontext()),
              patch("installer.exchange") as swap):
            file = Path(tmp) / "disk.raw"
            file.write_bytes(b"test")
            original = stamp(file)
            file.write_bytes(b"test changed")
            with self.assertRaisesRegex(ValueError, "变化"):
                installer.activate(Path(tmp), Path(tmp), original)
            swap.assert_not_called()

    def test_launch_constraints(self):
        self.assertIn("partman-auto/disk string /dev/vda", installer.PRESEED)
        self.assertIn("netcfg/enable boolean false", installer.PRESEED)
        self.assertIn("passwd/root-login boolean false", installer.PRESEED)
        self.assertEqual(len(installer.SHA512), 128)
