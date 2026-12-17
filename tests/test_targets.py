import contextlib
import io
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from targets import extras, identify, path_row, vm_text
from storage import discover

cli = runpy.run_path(str(SRC / "__main__.py"))


class TestTargets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_win(self):
        system = self.root / "Windows/System32"
        system.mkdir(parents=True)
        (system / "ntoskrnl.exe").touch()
        self.assertIsNone(identify(self.root))
        (system / "winload.efi").touch()
        self.assertEqual(path_row(self.root, [])["os"]["id"], "windows")

    def test_ntfs_not_windows_by_default(self):
        tree = [{"path": "/dev/a", "maj:min": "8:0", "type": "disk", "size": 1024,
                 "mountpoints": ["/"]},
                {"path": "/dev/b", "maj:min": "8:16", "type": "disk", "size": 1024,
                 "fstype": "ntfs", "uuid": "disk"}]
        rows = discover(tree, lambda r: None)
        self.assertFalse(rows[1]["selectable"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli["show_disks"]({"devices": [dict(r, number=i) for i, r in enumerate(rows, 1)],
                               "locations": [], "notes": []})
        for tag in ("[1]", "[2]"):
            self.assertIn(tag, out.getvalue())

    def test_vmx_and_image(self):
        (self.root / "a.vmx").write_text('guestOS = "rhel9-64"', encoding="utf8")
        (self.root / "b.qcow2").write_bytes(b"QFI\xfb" + bytes(1024))
        (self.root / "c.vmdk").write_bytes(b"unrelated")
        rows, notes = extras([], [self.root, self.root])
        self.assertEqual([r["type"] for r in rows], ["vm", "image"])
        self.assertTrue(notes)
        self.assertTrue(all(r["os"] is None for r in rows))

    def test_gbk(self):
        text = '.encoding = "GBK"\n' + 'displayName = "实验机"'
        self.assertEqual(vm_text(text.encode("gbk")), text)

    def test_disk_summary_multiple_os(self):
        def node(path, mount=None, fs="ext4"):
            return {"path": path, "maj:min": path, "type": "part", "size": 2**30,
                    "mountpoints": [mount], "fstype": fs, "uuid": path}
        tree = [dict(node("/dev/a"), type="disk", children=[node("/dev/a1", "/")]),
                dict(node("/dev/b"), type="disk", children=[
                    node("/dev/b1"), node("/dev/b2", fs="ntfs"), node("/dev/b3", fs="vfat")]),
                dict(node("/dev/c", "/boot"), type="disk")]
        with patch("storage.system_release", return_value={"name": "openEuler"}):
            rows = discover(tree, lambda r: {"id": "windows", "name": "Windows"}
                            if r["fs"] == "ntfs" else {"id": "ubuntu", "name": "Ubuntu"})
        self.assertEqual(rows[0]["disk_role"], "current")
        self.assertEqual(rows[2]["disk_role"], "target")
        self.assertEqual(rows[-1]["disk_role"], "protected")
        self.assertFalse(rows[2]["selectable"])
        self.assertEqual([s["root"] for s in rows[2]["systems"]], ["/dev/b1", "/dev/b2"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli["show_disks"]({"devices": [dict(r, number=i) for i, r in enumerate(rows, 1)],
                               "locations": [], "notes": []})
        self.assertIn("Ubuntu / Windows", out.getvalue())
        self.assertIn("openEuler", out.getvalue())

    def test_missing_os_and_unknown_disk(self):
        tree = [{"path": "/dev/a", "maj:min": "8:0", "type": "disk", "size": 1024,
                 "mountpoints": ["/"]},
                {"path": "/dev/b", "maj:min": "8:16", "type": "disk", "size": 1024}]
        with patch("storage.system_release", return_value=None):
            current, blank = discover(tree)
        self.assertEqual(cli["system_label"](current["systems"][0]), "OS 未知")
        self.assertFalse(current["selectable"])
        self.assertEqual(blank["disk_role"], "unknown")
        self.assertFalse(blank["systems"])

    def test_manual_and_change(self):
        path = self.root / "test vm.vmx"
        path.write_text('config.version = "8"')
        report = {"devices": [], "locations": [], "notes": []}
        row = cli["choose"](str(path), report)
        with patch.dict(cli["confirm"].__globals__, {"client_devices": lambda: []}):
            self.assertEqual(cli["confirm"](row)["type"], "vm")
            path.write_text('config.version = "12"')
            with self.assertRaises(ValueError):
                cli["confirm"](row)

    def test_manual_linux(self):
        (self.root / "etc").mkdir()
        (self.root / "etc/os-release").write_text("ID=test\nNAME=Example")
        self.assertEqual(path_row(self.root, [])["os"]["name"], "Example")
