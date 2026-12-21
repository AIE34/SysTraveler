"""模拟副本与临时工作盘的隔离、归档及删除边界。"""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import saved_systems as saved


class SavedTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = self.home / "simulation"
        self.work.mkdir()
        for name in ("checked", "private_file"):
            self.enterContext(patch.object(saved, name, side_effect=lambda path: path))
        self.enterContext(patch.object(saved, "sync_directory"))
        self.enterContext(patch("subprocess.run", side_effect=lambda args, **kw: shutil.copyfile(*args[-2:])))
        self.enterContext(patch("sys.stdout"))
        self.store = saved.library(self.home)
        (self.work/"disk.raw").write_bytes(b"original")
        (self.work/"root.uuid").write_text("root")
        self.point = "a"*64 + ".20261220-120000-123456.manual." + "b"*64 + ".raw"
        (self.work/self.point).write_bytes(b"snapshot")
        (self.work/"original-safe.raw").write_bytes(b"backup")
        self.dest = self.store/"实验一"

    def test_read_is_independent_and_snapshot_is_local(self):
        saved.copy_system(self.work, self.dest)
        self.assertFalse((self.dest/self.point).exists())
        self.assertFalse((self.dest/"original-safe.raw").exists())
        saved.discard(self.work)
        self.assertFalse((self.work/self.point).exists())
        self.assertTrue((self.work/"original-safe.raw").exists())
        loaded = self.home/"new"
        saved.copy_system(self.dest, loaded, loading=True)
        (loaded/"disk.raw").write_bytes(b"change")
        self.assertEqual((self.dest/"disk.raw").read_bytes(), b"original")

    def test_migrate_and_rename_delete(self):
        saved.library(self.home)
        old, = self.store.iterdir()
        self.assertTrue((old/self.point).exists())
        with patch("builtins.input", return_value=self.dest.name):
            saved.manage(self.store, Mock(side_effect=[old, "rename"]))
        with patch("builtins.input", return_value=""):
            saved.manage(self.store, Mock(side_effect=[self.dest, "delete"]))
        self.assertTrue(self.dest.exists())
        with patch("builtins.input", return_value=self.dest.name):
            saved.manage(self.store, Mock(side_effect=[self.dest, "delete"]))
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.home.rglob("disk.raw")))
        self.assertEqual(len(list(self.home.rglob("original-safe.raw"))), 1)

    def test_invalid_or_duplicate(self):
        self.dest.mkdir()
        for name in ("", ".", "..", "../escape", "/root", "a/b", "a\\b", self.dest.name):
            with self.assertRaises(ValueError):
                saved.destination(self.store, name)

    def test_bad_copy_never_visible(self):
        with patch.object(saved, "fingerprint", side_effect=["first", "changed"]):
            with self.assertRaises(ValueError):
                saved.copy_system(self.work, self.dest)
        self.assertFalse(self.dest.exists())
        self.assertTrue((self.work/"disk.raw").exists())

    def test_interrupted_session_not_promoted(self):
        (self.work/".temporary").touch()
        saved.library(self.home)
        self.assertFalse((self.work/"disk.raw").exists())
        self.assertFalse(list(self.store.iterdir()))
