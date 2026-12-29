"""Case audit and lock outputs must stay in private regular files."""
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import repair


class CaseRecords(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "audit.jsonl"
        self.other = self.root / "other"
        self.other.write_bytes(b"keep")

    def append(self):
        repair.audit(self.root, "repair-begin", b"original", b"changed")

    def test_regular_append_preserves_previous_records(self):
        self.append()
        self.append()
        events = [json.loads(line) for line in self.log.read_bytes().splitlines()]
        self.assertEqual([e["action"] for e in events], ["repair-begin"] * 2)
        if os.name == "posix":
            self.assertEqual(self.log.stat().st_mode & 0o077, 0)

    @unittest.skipUnless(os.name == "posix", "POSIX case files")
    def test_unsafe_audit_paths_leave_target_untouched(self):
        for kind in ("link", "hardlink", "fifo", "writable", "dangling"):
            with self.subTest(kind=kind):
                if kind == "link":
                    self.log.symlink_to(self.other)
                elif kind == "hardlink":
                    os.link(self.other, self.log)
                elif kind == "fifo":
                    os.mkfifo(self.log)
                elif kind == "writable":
                    self.log.touch()
                    self.log.chmod(0o620)
                else:
                    self.log.symlink_to(self.root / "missing")
                with self.assertRaises(ValueError):
                    self.append()
                self.assertEqual(self.other.read_bytes(), b"keep")
                self.assertFalse((self.root / "missing").exists())
                self.log.unlink()

        self.log.touch()
        with patch.object(os, "geteuid", return_value=self.log.stat().st_uid + 1):
            with self.assertRaises(ValueError):
                self.append()
        self.assertEqual(self.log.read_bytes(), b"")

    @unittest.skipUnless(sys.platform == "linux", "Linux repair entry")
    def test_lock_refuses_symlink_before_mount_namespace(self):
        (self.root / ".case.lock").symlink_to(self.other)
        with (patch("ctypes.CDLL") as libc, patch("repair.os.geteuid", return_value=0),
              patch("repair.os.umask"), patch("repair.case_path", return_value=self.root),
              patch("repair.run") as run, self.assertRaisesRegex(ValueError, "案例记录")):
            repair.main(["--case", "demo", "--rollback", "--apply"])
        libc.assert_not_called()
        run.assert_not_called()

    def test_replaced_log_is_not_appended(self):
        self.log.touch()
        original_open = os.open

        def swap(path, flags, mode):
            self.other.replace(path)
            return original_open(path, flags, mode)

        with patch.object(os, "open", side_effect=swap), self.assertRaises(ValueError):
            self.append()
        self.assertEqual(self.log.read_bytes(), b"keep")
