"""仅在临时目录中生成样本，不访问真实系统盘。"""
import io
import json
import os
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import boot_lab as lab
import test_boot_inventory as inventory


class BootLabTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "broken").mkdir()
        (self.root / "reference").mkdir()
        self.bcd = self.hive()
        self.plist = plistlib.dumps(dict(ProductVersion="15.0", Secret="PRIVATE"))

    @staticmethod
    def hive(root=32, bins=4096):
        data = bytearray(inventory.BcdHeaderTests.header(root=root, bins=bins).ljust(4096 + bins, b"\0"))
        for start in range(4096, len(data), 4096):
            struct.pack_into("<4sII", data, start, b"hbin", start - 4096, 4096)
            flags = 0x24 if start + 32 == 4096 + root else 0x20
            struct.pack_into("<i2sH", data, start + 32, -88, b"nk", flags)
            struct.pack_into("<H", data, start + 108, 3)
            data[start + 112:start + 115] = b"BCD"
            struct.pack_into("<i", data, start + 120, 4096 - 120)
        return bytes(data)

    def test_reference_rejects_bytes_outside_declared_bins_even_with_matching_digest(self):
        for tail in (b"X", bytes(4096), self.hive(bins=8192)[8192:]):
            data = self.bcd + tail
            with self.subTest(length=len(tail)):
                self.samples("bcd", b"regf", data)
                self.assertEqual(lab.state("bcd", data), "unexpected_layout")
                with self.assertRaisesRegex(ValueError, "参考样本"):
                    lab.rehearse(self.root, "bcd", lab.sha(data))
                self.assertEqual(self.reference.read_bytes(), data)
                self.assertEqual(self.source.read_bytes(), b"regf")

    def test_reference_requires_complete_bins_and_allocated_root_cell(self):
        valid = self.hive(root=4128, bins=8192)
        self.assertEqual(lab.state("bcd", valid), "consistent_header")
        bad = [self.hive(root=40), self.hive(root=120), self.hive(root=4096, bins=8192),
               inventory.BcdHeaderTests.header().ljust(8192, b"X")]
        for offset, fmt, value in ((4096, "4s", b"bad!"), (4100, "I", 8), (4104, "I", 0),
                                   (4104, "I", 4097), (4104, "I", 8192), (4128, "i", 88),
                                   (4128, "i", -8), (4132, "2s", b"vk"), (4204, "H", 9),
                                   (4134, "H", 0x20), (4134, "H", 4), (4204, "H", 0),
                                   (4216, "i", 0), (4216, "i", 9), (4216, "i", -4096)):
            data = bytearray(self.bcd)
            struct.pack_into("<" + fmt, data, offset, value)
            bad.append(bytes(data))
        for data in bad:
            with self.subTest(digest=lab.sha(data)):
                self.samples("bcd", b"regf", data)
                self.assertEqual(lab.state("bcd", data), "unexpected_layout")
                with self.assertRaises(ValueError):
                    lab.rehearse(self.root, "bcd", lab.sha(data))

    def test_invalid_root_name_stops_before_confirmation(self):
        for flags, name in ((0x24, b"B\0D"), (4, b"B\0\0\0D\0"), (4, b"\x00\xd8"), (4, b"\x00\xdc")):
            with self.subTest(name=name):
                data = bytearray(self.bcd)
                struct.pack_into("<H", data, 4134, flags)
                struct.pack_into("<H", data, 4204, len(name))
                data[4208:4208+len(name)] = name
                args = self.samples("bcd", b"regf", data)
                with (patch("sys.stderr", new_callable=io.StringIO),
                      patch("sys.stdout", new_callable=io.StringIO) as output,
                      patch.object(lab, "simulate", side_effect=AssertionError)):
                    self.assertEqual(lab.main(args), 1)
                self.assertEqual(output.getvalue(), "")
                self.assertEqual(self.reference.read_bytes(), data)
                self.assertEqual(self.source.read_bytes(), b"regf")

    def test_utf16_root_name_in_reference(self):
        data = bytearray(self.bcd)
        struct.pack_into("<H", data, 4134, 4)
        struct.pack_into("<H", data, 4204, 6)
        data[4208:4214] = "BCD".encode("utf-16-le")
        args = self.samples("bcd", b"regf", data)
        self.assertFalse(self.cli(args)["simulated"])

    def samples(self, kind, original, good):
        self.source, self.reference = (self.root / folder / lab.FILES[kind] for folder in ("broken", "reference"))
        self.source.write_bytes(original)
        self.reference.write_bytes(good)
        return [kind, str(self.root), "--reference-sha256", lab.sha(good), "--json"]

    def cli(self, args):
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(lab.main(args), 0)
        self.assertNotIn("PRIVATE", output.getvalue())
        return json.loads(output.getvalue())

    def test_confirm_replace_verify_rollback_and_unchanged_files(self):
        for kind, original, good in (("bcd", b"regf", self.bcd),
                                     ("macos-version", b"", self.plist),
                                     ("macos-version", b"", plistlib.dumps(dict(ProductVersion="15.0"),
                                                                           fmt=plistlib.FMT_BINARY))):
            args = self.samples(kind, original, good)
            with patch.object(lab, "simulate", side_effect=AssertionError):
                preview = self.cli(args)
            self.assertFalse(preview["simulated"])
            result = self.cli(args + ["--confirm", preview["confirmation"]])
            self.assertTrue(result["rolled_back"])
            self.assertFalse(result["authorized"])
            self.assertEqual(result["restored_sha256"], lab.sha(original))
            self.assertEqual(result["backup_sha256"], result["source_sha256"])
            self.assertEqual(self.source.read_bytes(), original)
            self.assertEqual(self.reference.read_bytes(), good)

    def test_unknown_plist_version_not_accepted_as_a_reference(self):
        unsupported = self.plist.replace(b'<plist version="1.0">', b'<plist version="2.0">')
        self.assertNotEqual(unsupported, self.plist)
        args = self.samples("macos-version", b"", unsupported)
        with patch("sys.stderr"), patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(lab.main(args), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(self.source.read_bytes(), b"")
        self.assertEqual(self.reference.read_bytes(), unsupported)

    def test_stale_confirmation_and_untrusted_reference(self):
        args = self.samples("bcd", b"regf", self.bcd)
        token = self.cli(args)["confirmation"]
        self.source.write_bytes(b"regfX")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd), token)
        self.reference.write_bytes(self.bcd + b"X")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
        self.reference.write_bytes(b"regf")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(b"regf"))

    def test_ambiguous_or_healthy_targets_are_refused(self):
        dirty = inventory.BcdHeaderTests.header(second=2)
        for original in (self.bcd, b"not-bcd", dirty, dirty.ljust(8192), b"x" * (4 * 1024 * 1024 + 1)):
            self.samples("bcd", original, self.bcd)
            with self.assertRaises(ValueError):
                lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
        self.samples("macos-version", b"bplist00", self.plist)
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "macos-version", lab.sha(self.plist))

    def test_rollback_even_when_validation_raises(self):
        with patch.object(lab, "state", side_effect=ValueError("injected")) as check:
            with self.assertRaisesRegex(ValueError, "injected"):
                lab.simulate("bcd", b"regf", self.bcd, "consistent_header")
            self.assertEqual(check.call_args.args[1], b"regf")

    def test_hardlinks_and_linked_directories_refused(self):
        self.samples("bcd", b"regf", self.bcd)
        try:
            os.link(self.reference, self.root / "alias")
        except OSError:
            self.skipTest("hard links unavailable")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
        (self.root / "alias").unlink()
        self.reference.parent.rename(self.root / "other")
        try:
            self.reference.parent.symlink_to(self.root / "other", target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            lab.rehearse(self.root, "bcd", lab.sha(self.bcd))
