import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import boot_inventory as boot


class BootInventory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def put(self, relative, content=b"sample"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def test_windows_and_separate_efi(self):
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][1])
        self.put("esp/" + boot.EFI["bcd"][0], b"")
        self.assertIsNone(boot.inspect_root(self.root)["windows_efi"])
        out = io.StringIO()
        with patch("sys.stdout", out):
            boot.main([str(self.root), "--efi", str(self.root / "esp"), "--json"])
        report = json.loads(out.getvalue())
        self.assertEqual(report["system"], "windows")
        self.assertEqual(report["windows_efi"], {"bcd": "empty", "boot_manager": "unconfirmed"})
        self.assertFalse(report["authorized"])

    def test_macos_and_mixed_markers(self):
        self.put(boot.MACOS["version_plist"][0])
        self.assertEqual(boot.inspect_root(self.root)["system"], "unknown")
        self.put(boot.MACOS["kernel"][1])
        self.assertEqual(boot.inspect_root(self.root)["system"], "macos")
        self.put(boot.WINDOWS["kernel"][0])
        self.assertEqual(boot.inspect_root(self.root)["system"], "ambiguous")

    def test_empty_kernel_and_no_marker(self):
        self.assertEqual(boot.inspect_root(self.root)["candidates"], {})
        self.put(boot.WINDOWS["kernel"][0], b"")
        self.put(boot.WINDOWS["loader"][0])
        report = boot.inspect_root(self.root)
        self.assertEqual(report["system"], "unknown")
        self.assertEqual(report["candidates"]["windows"]["kernel"], "empty")
