from contextlib import nullcontext
from pathlib import Path
import io
import os
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
import blank
import storage
import workspace

cli = runpy.run_path(str(SRC / "__main__.py"))


class BlankTests(unittest.TestCase):
    def setUp(self):
        self.system = {"type": "disk", "path": "/dev/sda", "maj:min": "8:0",
                       "size": 10 * 2**30, "mountpoints": ["/"]}
        self.target = {"type": "disk", "path": "/dev/sdb", "maj:min": "8:16",
                       "size": 8 * 2**30, "ro": False, "pttype": None,
                       "log-sec": 512, "disk-seq": 8, "mountpoints": [None]}
        self.enterContext(patch("storage.system_release", return_value=None))
        self.stdout = self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.row = storage.discover([self.system, self.target])[1]

    def test_candidate_is_not_a_system(self):
        self.assertTrue(self.row["install_candidate"])
        self.assertFalse(self.row["selectable"])
        self.assertFalse(self.row["systems"])
        cli["show_disks"](dict(devices=[dict(self.row, number=2)], locations=[], notes=[]))
        self.assertIn("待验空盘", self.stdout.getvalue())

    def test_exclusions(self):
        for key, value in [("type", "loop"), ("type", "part"), ("ro", True),
                           ("path", "/dev/zram0"), ("path", "/dev/nbd0"),
                           ("mountpoints", ["/data"]), ("mountpoints", ["/boot"]),
                           ("mountpoints", ["[SWAP]"]), ("log-sec", 4096),
                           ("disk-seq", None), ("size", 8 * 2**30 - 512),
                           ("pttype", "gpt"), ("uuid", "old"), ("fstype", "crypto_LUKS"),
                           ("label", "backup"), ("children", [dict(self.target, type="part")])]:
            with self.subTest(key=key, value=value):
                row = storage.discover([self.system, dict(self.target, **{key: value})])[1]
                self.assertFalse(row.get("install_candidate"))
        self.assertFalse(storage.discover([self.target])[0].get("install_candidate"))

    def test_replacement_at_same_path_rejected(self):
        token = blank.identity(self.row)
        for key, value in [("disk-seq", 9), ("size", 9 * 2**30), ("ro", True),
                           ("maj:min", "8:17"), ("pttype", "dos"), ("model", "other")]:
            tree = [self.system, dict(self.target, **{key: value})]
            with patch.object(storage, "inventory", return_value=tree), self.assertRaises(ValueError):
                blank.resolve(token)

    def test_entire_device_checked(self):
        size = 8 * 2**20 + 512
        with tempfile.TemporaryFile() as disk:
            disk.truncate(size)
            blank.check_zero(disk.fileno(), size)
            for off in (0, size // 2, size - 1):
                disk.seek(off)
                disk.write(b"X")
                disk.flush()
                with self.assertRaises(ValueError):
                    blank.check_zero(disk.fileno(), size)
                disk.seek(off)
                disk.write(b"\0")
                disk.flush()
            with self.assertRaises(ValueError):
                blank.check_zero(disk.fileno(), size + 512)

    def test_cancel_never_opens_target(self):
        with (patch.object(sys, "platform", "linux"), patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(os, "geteuid", create=True, return_value=0),
              patch("blank.platform.machine", return_value="x86_64"),
              patch("blank.resolve", return_value=self.row), patch("blank.exclusive") as opening,
              patch("builtins.input", return_value="0")):
            self.assertEqual(blank.run("token", None), 0)
            opening.assert_not_called()

    def test_unattended_input_cannot_start(self):
        with (patch.object(sys, "platform", "linux"),
              patch("blank.platform.machine", return_value="x86_64"),
              patch.object(os, "geteuid", create=True, return_value=0),
              patch.object(sys.stdin, "isatty", return_value=False),
              patch("blank.exclusive") as opening):
            with self.assertRaises(ValueError):
                blank.run("token", None)
            opening.assert_not_called()

    def test_abort_after_readonly_check(self):
        with (patch.object(sys, "platform", "linux"), patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(os, "geteuid", create=True, return_value=0),
              patch("blank.platform.machine", return_value="x86_64"),
              patch("blank.resolve", return_value=self.row),
              patch("blank.exclusive", return_value=nullcontext(3)) as opening,
              patch("blank.check_device"), patch("blank.check_zero") as check,
              patch("blank.build_system") as build, patch("builtins.input", side_effect=["1", "0"])):
            self.assertEqual(blank.run("token", None), 0)
            opening.assert_called_once_with(self.row)
            check.assert_called_once_with(3, self.row["size"])
            build.assert_not_called()

    def test_unbootable_image_never_reaches_writer(self):
        with (tempfile.TemporaryDirectory() as tmp, patch.object(sys, "platform", "linux"),
              patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(os, "geteuid", create=True, return_value=0),
              patch("blank.platform.machine", return_value="x86_64"),
              patch("blank.CASES", Path(tmp) / "cases"), patch("blank.resolve", return_value=self.row),
              patch("blank.exclusive", return_value=nullcontext(3)), patch("blank.check_device"),
              patch("blank.check_zero"), patch("blank.private_file"), patch("blank.installer.media"),
              patch("blank.getpass.getpass", return_value="random-password"), patch("blank.migrate.check_dir"),
              patch("blank.locked_case", return_value=nullcontext()), patch("blank.installer.install"),
              patch("blank.installer.check_boot", side_effect=ValueError("failed boot")),
              patch("blank.write_verified") as write, patch("builtins.input", side_effect=["1", "1"])):
            with self.assertRaisesRegex(ValueError, "failed boot"):
                blank.run("token", None)
            write.assert_not_called()

    def test_confirm_requires_exact_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.raw"
            disk.write_bytes(b"abc")
            with (patch("blank.private_file", return_value=disk),
                  patch("blank.exclusive") as opening,
                  patch("builtins.input", side_effect=["", "1", "安装 /dev/sda", "重装 /dev/sdb"])):
                for _ in range(4):
                    self.assertEqual(blank.write_verified(Path(tmp), disk, dict(self.row, size=3)), 0)
                opening.assert_not_called()

    def test_nonzero_after_install_stops_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.raw"
            disk.write_bytes(b"abc")
            with (tempfile.TemporaryFile() as target, patch("blank.private_file", return_value=disk),
                  patch("blank.resolve", return_value=self.row),
                  patch("blank.exclusive", return_value=nullcontext(target.fileno())),
                  patch("builtins.input", return_value="安装 /dev/sdb"),
                  patch("blank.replace_bytes") as write):
                target.write(b"old")
                target.flush()
                with self.assertRaises(ValueError):
                    blank.write_verified(Path(tmp), disk, dict(self.row, size=3))
                write.assert_not_called()

    def test_sparse_write_and_full_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.raw"
            content = b"x" * workspace.BLOCK + bytes(workspace.BLOCK) + b"end"
            disk.write_bytes(content)
            with tempfile.TemporaryFile() as target:
                target.truncate(len(content))
                workspace.replace_bytes(target.fileno(), disk, len(content), blank.fingerprint(disk), empty=True)
                target.seek(0)
                self.assertEqual(target.read(), content)
                target.seek(workspace.BLOCK)
                target.write(b"!")
                target.flush()
                with self.assertRaises(ValueError):
                    workspace.replace_bytes(target.fileno(), disk, len(content), blank.fingerprint(disk), empty=True)

    def test_interactive_select_by_number(self):
        report = dict(devices=[dict(self.row, number=9)], locations=[], notes=[])
        with (patch.dict(cli["interactive"].__globals__, {"scan": lambda search: report}),
              patch("blank.start", return_value=0) as start,
              patch("builtins.input", side_effect=["9", "q"])):
            cli["interactive"](None)
            self.assertEqual(start.call_args.args[0]["path"], "/dev/sdb")
