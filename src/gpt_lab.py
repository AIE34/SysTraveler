"""Validate one fixed GPT lab disk before considering the FAT32 partition inside."""
import struct
import zlib

import esp_lab

SECTOR = 512
LAST = 135167
START = 2048
END = START + esp_lab.SIZE // SECTOR
ESP = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")


def require(ok):
    if not ok:
        raise ValueError("需要符合实验布局且主备一致的 GPT 镜像")


def _header(image, current, backup, table):
    sector = image[current * SECTOR:(current + 1) * SECTOR]
    magic, version, size, checksum, reserved, this, other, first, last, disk, base, count, width, crc = (
        struct.unpack_from("<8sIIIIQQQQ16sQIII", sector))
    require((magic, version, size, reserved) == (b"EFI PART", 65536, 92, 0))
    require((this, other, first, last, base, count, width) ==
            (current, backup, START, LAST - 33, table, 128, 128))
    require(any(disk) and not any(sector[size:]))
    require(zlib.crc32(sector[:16] + bytes(4) + sector[20:size]) == checksum)
    rows = image[table * SECTOR:(table + 32) * SECTOR]
    require(zlib.crc32(rows) == crc)
    return disk, rows


def locate(image, length):
    """Offsets come from this profile, never from untrusted on-disk addresses."""
    require(len(image) == (LAST + 1) * SECTOR)
    protective = bytes.fromhex("00000200eeffffff01000000") + struct.pack("<I", LAST)
    require(image[:512] == bytes(446) + protective + bytes(48) + bytes.fromhex("55aa"))
    disk, rows = _header(image, 1, LAST, 2)
    require((disk, rows) == _header(image, LAST, 1, LAST - 32))
    kind, unique, start, end, flags, label = struct.unpack_from("<16s16sQQQ72s", rows)
    require(kind == ESP and any(unique) and unique != disk)
    require((start, end, flags) == (START, END - 1, 0))
    require(label == "SYSTLAB".encode("utf-16le").ljust(72, bytes(1)) and not any(rows[128:]))
    view = memoryview(image)
    require(not any(view[34 * SECTOR:START * SECTOR]) and not any(view[END * SECTOR:(LAST - 32) * SECTOR]))
    return START * SECTOR + esp_lab.locate(view[START * SECTOR:END * SECTOR], length)


def simulate(image, reference, state, sha):
    return esp_lab.simulate(image, reference, state, sha, locator=locate)
