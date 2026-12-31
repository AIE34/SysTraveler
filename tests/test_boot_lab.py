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


def lab_volume(bcd):
    """FAT32 directory fixture with the same names as mtools, no OS volumes."""
    raw = bytearray(64 * 1024 * 1024)
    raw[:3] = b"\xeb\x58\x90"
    struct.pack_into("<HBHBHHBH", raw, 11, 512, 1, 32, 2, 0, 0, 248, 0)
    struct.pack_into("<IIIHHIHH", raw, 28, 0, len(raw) // 512, 1009, 0, 0, 2, 1, 6)
    raw[71:90] = b"SYSTLAB    FAT32   "
    raw[510:512] = b"\x55\xaa"
    raw[3072:3584] = raw[:512]
    for start in (32 * 512, 1041 * 512):
        for index in range(6 + len(bcd) // 512):
            value = 0x0FFFFFF8 if index == 0 else 0x0FFFFFFF
            if 6 <= index < 5 + len(bcd) // 512:
                value = index + 1
            struct.pack_into("<I", raw, start + 4 * index, value)
    base = 2050 * 512

    def entry(name, kind, cluster, size=0):
        return struct.pack("<11sB14xHI", name.ljust(11, b" "), kind, cluster, size)

    def long_name(name, checksum):
        data = (name + "\0").encode("utf-16le").ljust(26, b"\xff")
        return struct.pack("<B10sBxB12s2x4s", 65, data[:10], 15, checksum, data[10:22], data[22:])

    for i, children in enumerate((
        entry(b"SYSTLAB", 8, 0) + entry(b"EFI", 16, 3),
        long_name("Microsoft", 216) + entry(b"MICROS~1", 16, 4),
        long_name("Boot", 221) + entry(b"BOOT", 16, 5),
        entry(b"BCD", 32, 6, len(bcd)),
    )):
        if i:
            children = entry(b".", 16, i + 2) + entry(b"..", 16, 0 if i == 1 else i + 1) + children
        start = base + 512 * i
        raw[start:start + len(children)] = children
    raw[base + 2048:base + 2048 + len(bcd)] = bcd
    return raw


class VolumeTests(unittest.TestCase):
    def test_fat32_rollback_and_scope(self):
        import esp_lab
        ref = BootLabTests.hive()
        img = lab_volume(ref)
        pos = esp_lab.locate(img, len(ref))
        expected = lab.sha(img)
        img[pos + 508] ^= 1
        original = lab.sha(img)
        result = esp_lab.simulate(img, ref, lab.state, lab.sha)
        self.assertEqual(result["after_image_sha256"], expected)
        self.assertEqual(result["restored_sha256"], original)
        self.assertEqual(lab.sha(img), original)
        seen = []

        def fail(kind, data):
            seen.append(bytes(data))
            raise ValueError("interrupted")

        with self.assertRaisesRegex(ValueError, "interrupted"):
            esp_lab.simulate(img, ref, fail, lab.sha)
        self.assertEqual(seen, [ref])
        self.assertEqual(lab.sha(img), original)

    def test_reject_ambiguous_or_inconsistent_layout(self):
        import esp_lab
        ref = BootLabTests.hive()
        img = lab_volume(ref)
        base = 2050 * 512
        for offset in (11, 3072, 32 * 512 + 24, base + 64, base + 512 + 65,
                       base + 1024 + 26, base + 1536 + 90, base + 1536 + 92):
            img[offset] ^= 1
            with self.assertRaises(ValueError):
                esp_lab.locate(img, len(ref))
            img[offset] ^= 1
        for sector in (32, 1041):
            struct.pack_into("<I", img, sector * 512 + 24, 6)
        with self.assertRaises(ValueError):
            esp_lab.locate(img, len(ref))

    def test_preview_binds_entire_volume_and_rejects_other_content(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (root / "broken").mkdir()
        (root / "reference").mkdir()
        ref = BootLabTests.hive()
        (root / "reference/BCD").write_bytes(ref)
        path = root / "broken/esp.img"
        image = lab_volume(ref)
        args = (root, "bcd-esp", lab.sha(ref))
        path.write_bytes(image)
        with self.assertRaises(ValueError):
            lab.rehearse(*args)
        image[2054 * 512 + 508] ^= 1
        path.write_bytes(image)
        plan = lab.rehearse(*args)
        self.assertFalse(plan["simulated"] or plan["authorized"])
        image[-1] ^= 1
        path.write_bytes(image)
        with self.assertRaisesRegex(ValueError, "确认码"):
            lab.rehearse(*args, plan["confirmation"])
        image[2054 * 512 + 4096] ^= 1
        path.write_bytes(image)
        with self.assertRaisesRegex(ValueError, "校验字段"):
            lab.rehearse(*args)


def hfs_fixture(length):
    """Minimal catalog fixture, built in memory without disk devices."""
    raw = bytearray(20480)
    def put(offset, fmt, *values):
        struct.pack_into(">" + fmt, raw, offset, *values)

    put(1024, "2sHI4s", b"H+", 4, 0x8100, b"liso")
    put(1056, "5I", 1, 3, 2048, 10, 0)
    put(1136, "QIIII", 2, 2048, 1, 8, 1)
    put(1216, "QIIII", 2048, 2048, 1, 5, 1)
    put(1296, "QIIII", 8192, 4096, 4, 1, 4)
    raw[-1024:-512] = raw[1024:1536]
    put(16384, "H", 0xffc0)
    put(2048, "IIbBHHHIIIIH", 0, 0, 1, 0, 3, 0, 1, 1, 10, 1, 1, 4096)
    put(10240, "IIbBHHHIIIIH", 0, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, 2048)
    put(6144, "IIbBHH", 0, 0, -1, 1, 10, 0)
    names = ("SYSTLAB", "System", "Library", "CoreServices", "SystemVersion.plist")
    offset = 14
    parent = 1
    offsets = []
    for node, name in zip((2, 16, 17, 18, 19), names):
        offsets.append(offset)
        data = name.encode("utf-16be")
        put(6144 + offset, "HIH", len(data) + 6, parent, len(name))
        put(6144 + offset + 8, f"{len(data)}s", data)
        offset += 8 + len(data)
        kind = 2 if node == 19 else 1
        put(6144 + offset, "HHII", kind, 0, 2 - kind, node)
        put(6144 + offset + 42, "H", 0x81a4 if kind == 2 else 0x41ed)
        if kind == 2:
            put(6144 + offset + 88, "QIIII", length, 2048, 1, 7, 1)
        offset += 248 if kind == 2 else 88
        offsets.append(offset)
        put(6144 + offset, "HIHHHIH", 6, node, 0, kind + 2, 0, parent, len(name))
        put(6144 + offset + 18, f"{len(data)}s", data)
        offset += 18 + len(data)
        parent = node
    offsets.append(offset)
    put(10240 - 22, "11H", *reversed(offsets))
    return raw


class HfsVolumeTests(unittest.TestCase):
    def test_memory_roundtrip_and_no_leaks(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (root / "broken").mkdir()
        (root / "reference").mkdir()
        path = root / "broken/version.hfs"
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            ref = plistlib.dumps(dict(ProductVersion="15.2", Test="PRIVATE"), fmt=fmt)
            (root / "reference/SystemVersion.plist").write_bytes(ref)
            image = hfs_fixture(len(ref))
            path.write_bytes(image)
            args = root, "macos-hfs", lab.sha(ref)
            plan = lab.rehearse(*args)
            self.assertFalse(plan["simulated"])
            result = lab.rehearse(*args, plan["confirmation"])
            self.assertNotIn("PRIVATE", str(result))
            self.assertFalse(result["authorized"])
            self.assertEqual(result["restored_sha256"], lab.sha(image))
            self.assertEqual(path.read_bytes(), image)
            image[14336:14336 + len(ref)] = ref
            self.assertEqual(result["after_image_sha256"], lab.sha(image))
            path.write_bytes(image)
            with self.assertRaises(ValueError):
                lab.rehearse(*args)

    def test_reject_changed_catalog_extents_and_backup(self):
        import hfs_lab
        image = hfs_fixture(200)
        for pos in (1024, 19456, 2048 + 19, 6144 + 14, 6144 + 598 + 10, 10239, 6788 + 105,
                    6788 + 120, 6788 + 170, 16384):
            image[pos] ^= 1
            with self.assertRaises(ValueError):
                hfs_lab.locate(image, 200)
            image[pos] ^= 1
        with self.assertRaises(ValueError):
            hfs_lab.locate(image, 201)


def gpt_fixture(esp, *, count=1, type_id=None, backup_id=None, start=2048):
    import zlib
    disk = bytearray(66 * 1024 * 1024)
    disk[446:462] = bytes.fromhex("00000200eeffffff01000000ff0f0200")
    disk[510:512] = bytes.fromhex("55aa")
    disk[1048576:65 * 1048576] = esp
    part = struct.pack("<16s16sQQQ72s", type_id or bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b"),
                       b"P" * 16, start, 133119, 0, "SYSTLAB".encode("utf-16le"))
    rows = (part * count).ljust(16384, bytes(1))
    for current, other, base in ((1, 135167, 2), (135167, 1, 135135)):
        guid = backup_id if backup_id and current != 1 else b"D" * 16
        header = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 65536, 92, 0, 0, current,
                                       other, 2048, 135134, guid, base, 128, 128, zlib.crc32(rows)))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        disk[512 * current:512 * current + len(header)] = header
        disk[512 * base:512 * base + len(rows)] = rows
    return disk


class GptLabTests(unittest.TestCase):
    def test_primary_backup_and_reserved_space(self):
        import gpt_lab
        ref = BootLabTests.hive()
        esp = lab_volume(ref)
        disk = gpt_fixture(esp)
        offset = gpt_lab.locate(disk, len(ref))
        self.assertEqual(offset, 2100224)
        expected = lab.sha(disk)
        disk[offset + 508] ^= 1
        before = lab.sha(disk)
        result = gpt_lab.simulate(disk, ref, lab.state, lab.sha)
        self.assertEqual(result["after_image_sha256"], expected)
        self.assertEqual(result["restored_sha256"], before)
        self.assertEqual(lab.sha(disk), before)
        for i in (0, 450, 462, 510, 512 + 16, 1024 + 48, 40000, 1048576 + 510, -513, -512 + 16, -20000):
            disk[i] ^= 1
            with self.assertRaises(ValueError, msg=str(i)):
                gpt_lab.locate(disk, len(ref))
            disk[i] ^= 1
        del disk
        for kwargs in (dict(start=2047), dict(count=2), dict(type_id=b"T"*16), dict(backup_id=b"X"*16)):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                gpt_lab.locate(gpt_fixture(esp, **kwargs), len(ref))


def hybrid_fixture(length):
    """Fixed lab structures. This is not a mountable ISO generator."""
    data = bytearray(192 * 2048)

    def write(offset, value):
        data[offset:offset+len(value)] = value

    def number(value):
        return value.to_bytes(4, "little") + value.to_bytes(4, "big")

    write(0, bytes.fromhex("45520200eb02ffff"))
    for n, start, blocks, label, kind, flags in (
            (1, 1, 4, b"Apple", b"Apple_partition_map", 3),
            (2, 64, 64, b"Gap0", b"ISO9660_data", 19),
            (3, 128, 40, b"HFSPLUS_Hybrid", b"Apple_HFS", 0x40000013),
            (4, 168, 600, b"Gap1", b"ISO9660_data", 19)):
        write(n * 512, struct.pack(">HHIII32s32sIII", 0x504d, 0, 4, start, blocks, label, kind, 0, blocks, flags))
    write(32768, b"\1CD001\1")
    write(32808, b"SYSTLAB".ljust(32))
    write(32848, number(192))
    write(32896, bytes.fromhex("00080800") + number(56) + bytes.fromhex("17000000000000000000001800000000"))
    write(34816, b"\xffCD001\1")
    write(23*2048, bytes.fromhex("01001200000001000000060014000000010053595354454d07001500000002004c494252415259000800160000000300434f524553455256"))
    write(24*2048, bytes.fromhex("01000000001200010000060000000014000153595354454d07000000001500024c494252415259000800000000160003434f524553455256"))

    def record(block, name, rr=None):
        file = block == 39
        row = bytearray(2) + number(block) + number(length if file else 2048) + bytearray(7)
        row += bytes([0 if file else 2, 0, 0, 1, 0, 0, 1, len(name)]) + name
        row += bytes(len(row) % 2)
        if rr:
            row += b"PX$\1" + number(0x81a4 if file else 0x41ed) + bytes(24) + b"TF\x1a\1" + bytes(22)
            row += b"NM" + bytes([len(rr)+5, 1, 0]) + rr
            row += bytes(len(row) % 2)
        row[0] = len(row)
        return row
    write(32768 + 156, record(18, b"\0"))
    for current, parent, child, name, rr in ((18, 18, 20, b"SYSTEM", b"System"),
                                             (20, 18, 21, b"LIBRARY", b"Library"),
                                             (21, 20, 22, b"CORESERV", b"CoreServices"),
                                             (22, 21, 39, b"SYSTEMVE.PLI;1", b"SystemVersion.plist")):
        write(current * 2048, record(current, b"\0") + record(parent, b"\1") + record(child, name, rr))
    write(65536, hfs_fixture(length))
    return data


class HybridTests(unittest.TestCase):
    def test_both_catalogs_required(self):
        import hybrid_lab
        ref = plistlib.dumps(dict(ProductVersion="15.2", Secret="PRIVATE"), fmt=plistlib.FMT_BINARY)
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (root / "broken").mkdir()
        (root / "reference").mkdir()
        (root / "reference/SystemVersion.plist").write_bytes(ref)
        path = root / "broken/lab.iso"
        disk = hybrid_fixture(len(ref))
        path.write_bytes(disk)
        args = root, "macos-hybrid", lab.sha(ref)
        plan = lab.rehearse(*args)
        result = lab.rehearse(*args, plan["confirmation"])
        self.assertEqual(result["restored_sha256"], lab.sha(disk))
        self.assertNotIn("PRIVATE", str(result))
        self.assertEqual(path.read_bytes(), disk)
        offset = 39 * 2048
        disk[offset:offset+len(ref)] = ref
        self.assertEqual(result["after_image_sha256"], lab.sha(disk))
        path.write_bytes(disk)
        with self.assertRaises(ValueError):
            lab.rehearse(*args)
        for index in (0, 512, 1536+11, 1536+48, 2048+15, 32848, 34816, 18*2048, 22*2048+70,
                      22*2048+74, 22*2048+78, 22*2048+230, 24*2048, 65536+1024, 65536+6144,
                      disk.index(b"SystemVersion.plist")):
            disk[index] ^= 1
            with self.assertRaises(ValueError, msg=str(index)):
                hybrid_lab.locate(disk, len(ref))
            disk[index] ^= 1
