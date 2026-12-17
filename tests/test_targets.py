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

    def test_manual_and_change(self):
        path = self.root / "test vm.vmx"
        path.write_text('config.version = "8"')
        report = {"devices": [], "locations": [], "notes": []}
        row = cli["choose"](str(path), report)
        with patch.dict(cli["confirm"].__globals__, {"inventory": lambda: []}):
            self.assertEqual(cli["confirm"](row)["type"], "vm")
            path.write_text('config.version = "12"')
            with self.assertRaises(ValueError):
                cli["confirm"](row)

    def test_manual_linux(self):
        (self.root / "etc").mkdir()
        (self.root / "etc/os-release").write_text("ID=test\nNAME=Example")
        self.assertEqual(path_row(self.root, [])["os"]["name"], "Example")
