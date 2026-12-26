"""发行版标识优先级和跨目录隔离，用临时目录与模拟设备读取器验证。"""
import errno
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import capabilities
import linuxfs
import remedies
import storage
import targets

DEBIAN = 'NAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n'
UBUNTU = 'NAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\nID=ubuntu\n'
FEDORA = 'NAME="Fedora Linux"\nID=fedora\nVERSION_ID=42\n'


class ReleasePriority(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.base / "target"
        self.primary = self.root / "etc/os-release"
        self.vendor = self.root / "usr/lib/os-release"
        self.primary.parent.mkdir(parents=True)
        self.vendor.parent.mkdir(parents=True)
        self.vendor.write_text(FEDORA)

    def test_local_id_wins_without_merging_vendor_fields(self):
        self.primary.write_text("ID=debian\nNAME=Debian\n")
        for read in (targets.identify, linuxfs._read_os_release):
            self.assertEqual(read(self.root), dict(id="debian", name="Debian", version=""))
        report = capabilities.inspect_capabilities(target_path=str(self.root), devices=[],
                                                  host_info={}, host_tools={}, rescue_root=self.base)
        self.assertEqual(report["platform"]["distro_id"], "debian")
        self.assertFalse(report["authorized"])

    def test_external_marker_link_does_not_override_vendor(self):
        external = self.base / "outside"
        external.write_text(UBUNTU)
        try:
            self.primary.symlink_to(external)
        except OSError as exc:
            self.skipTest(str(exc))
        self.assertEqual(targets.identify(self.root)["id"], "fedora")
        if hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
            self.assertEqual(linuxfs._read_os_release(self.root)["id"], "fedora")
        self.vendor.unlink()
        self.assertIsNone(targets.identify(self.root))

    def test_cross_device_failure_does_not_trigger_fallback(self):
        with patch.object(linuxfs, "read_regular_file", side_effect=OSError(errno.EXDEV, "device")):
            with self.assertRaises(OSError):
                linuxfs._read_os_release(self.root)

    def test_ext_reader_prefers_local_marker(self):
        def debug_read(device, cmd):
            return {"stat /etc": "Type: directory", "stat /etc/os-release": "Type: regular",
                    "cat /etc/os-release": DEBIAN}[cmd]
        with patch.object(storage.os, "access", return_value=True), patch.object(storage, "debug_read", debug_read):
            self.assertEqual(storage.ext_release("sample")["id"], "debian")

    def test_no_ubuntu_archive_for_debian_override(self):
        stanza = ("URIs: https://invalid.example/\nSuites: noble\n"
                  "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
        files = {"etc/os-release": DEBIAN, "usr/lib/os-release": UBUNTU}
        self.assertIsNone(remedies.archive(stanza, 0, files.get))
