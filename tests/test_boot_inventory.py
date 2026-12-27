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

    def test_mixed_case_windows_and_efi_paths(self):
        self.put("WINDOWS/system32/WinLoad.EFI")
        partial = boot.inspect_root(self.root)
        self.assertEqual(partial["system"], "unknown")
        self.assertEqual(partial["candidates"]["windows"]["loader"], "present")
        self.put("WINDOWS/system32/NTOSKRNL.EXE")
        self.put("esp/efi/MICROSOFT/Boot/bcd")
        report = boot.inspect_root(self.root, self.root / "esp")
        self.assertEqual(report["system"], "windows")
        self.assertEqual(report["windows_efi"]["bcd"], "present")

    def test_ambiguous_case_fallback(self):
        self.put("WINDOWS/system32/ntoskrnl.exe")
        if (self.root / "Windows").exists():
            return  # 不区分大小写的卷上无法同时创建两种拼写
        self.put("windows/system32/winload.efi")
        self.assertEqual(boot.inspect_root(self.root)["system"], "unknown")

    def test_alternative_file_does_not_hide_empty_sibling(self):
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][0], b"")
        self.put(boot.WINDOWS["loader"][1])
        self.put(boot.MACOS["version_plist"][0])
        self.put(boot.MACOS["kernel"][0])
        self.put(boot.MACOS["kernel"][1], b"")
        candidates = boot.inspect_root(self.root)["candidates"]
        win, mac = candidates["windows"], candidates["macos"]
        self.assertEqual(win["loader"], "present")
        self.assertEqual(win["winload_efi"], "empty")
        self.assertEqual(win["winload_exe"], "present")
        self.assertNotIn("kernel_collection", win)
        self.assertEqual(mac["kernel"], "present")
        self.assertEqual(mac["kernel_file"], "present")
        self.assertEqual(mac["kernel_collection"], "empty")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            boot.main([str(self.root)])
        self.assertIn("winload_efi 空文件", out.getvalue())
        self.assertIn("kernel_collection 空文件", out.getvalue())

    def test_partial_macos_without_version_plist(self):
        self.put(boot.MACOS["kernel"][1])
        self.put(boot.MACOS["launchd"][0], b"")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(boot.main([str(self.root), "--json"]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["system"], "unknown")
        self.assertTrue(report["read_only"])
        self.assertFalse(report["authorized"])
        mac = report["candidates"]["macos"]
        self.assertEqual(mac["version_plist"], "unconfirmed")
        self.assertEqual(mac["kernel_collection"], "present")
        self.assertEqual(mac["launchd"], "empty")
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][0])
        self.assertEqual(boot.inspect_root(self.root)["system"], "ambiguous")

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
