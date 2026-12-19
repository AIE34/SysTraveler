"""Restore-point safety invariants on small disposable files."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import snapshots as snap


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = dict(uuid="root", partuuid="part")
        self.disk = self.folder / "disk.raw"
        self.disk.write_bytes(b"healthy" + bytes(1024**2))
        self.enterContext(patch.object(snap, "private_file", side_effect=lambda p: p))
        self.enterContext(patch.object(snap, "sync_directory"))
        self.enterContext(patch.object(snap, "audit"))

    def save(self):
        return snap.save_point(self.folder, self.root)

    def test_round_trip_and_undo(self):
        good = self.disk.read_bytes()
        point = self.save()
        bad = b"failure" + bytes(1024**2)
        self.disk.write_bytes(bad)
        undo = snap.restore(self.folder, self.root, point)
        self.assertEqual(self.disk.read_bytes(), good)
        self.assertEqual(undo.read_bytes(), bad)
        self.assertEqual(len(snap.points(self.folder, self.root)), 2)
        snap.restore(self.folder, self.root, undo)
        self.assertEqual(self.disk.read_bytes(), bad)

    def test_wrong_partition(self):
        point = self.save()
        other = dict(self.root, partuuid="other")
        self.assertEqual(snap.points(self.folder, other), [])
        with self.assertRaises(ValueError):
            snap.restore(self.folder, other, point)

    def test_corrupt_point(self):
        point = self.save()
        original = self.disk.read_bytes()
        point.chmod(0o600)
        point.write_bytes(b"X" * len(original))
        with self.assertRaises(ValueError):
            snap.restore(self.folder, self.root, point)
        self.assertEqual(self.disk.read_bytes(), original)

    def test_failed_pre_restore_backup(self):
        point = self.save()
        original = self.disk.read_bytes()
        with patch.object(snap, "save_point", side_effect=OSError), self.assertRaises(OSError):
            snap.restore(self.folder, self.root, point)
        self.assertEqual(self.disk.read_bytes(), original)

    def test_cancel(self):
        self.save()
        with (patch("builtins.input", side_effect=["1", "0"]), patch("sys.stdout"),
              patch.object(snap, "restore") as restore):
            snap.manage(self.folder, self.root, "7")
            restore.assert_not_called()

    def test_full_disk(self):
        with patch.object(snap.shutil, "disk_usage") as usage:
            usage.return_value.free = 0
            with self.assertRaises(ValueError):
                self.save()
        self.assertEqual(snap.points(self.folder, self.root), [])
