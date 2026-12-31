"""One xorriso SYSTLAB image. Require the ISO and Apple catalogs to agree."""
import struct

import hfs_lab

BLOCK = 2048
FILE_BLOCK = 39
PART = 32
DIRECTORIES = (18, 20, 21, 22)
NAMES = (b"SYSTEM", b"LIBRARY", b"CORESERV", b"SYSTEMVE.PLI;1")
ROCK = (b"System", b"Library", b"CoreServices", b"SystemVersion.plist")


def require(ok):
    if not ok:
        raise ValueError("请核对实验镜像的 Apple 分区表及 ISO 与 HFS+ 文件位置")


def _apple(image):
    require(image[:8] == bytes.fromhex("45520200eb02ffff") and not any(image[8:512]))
    rows = ((1, 4, b"Apple", b"Apple_partition_map", 3),
            (64, 64, b"Gap0", b"ISO9660_data", 19),
            (128, 40, b"HFSPLUS_Hybrid", b"Apple_HFS", 0x40000013),
            (168, 600, b"Gap1", b"ISO9660_data", 19))
    for n, (start, size, name, kind, flags) in enumerate(rows, 1):
        row = struct.pack(">4sIII32s32sIII", b"PM", 4, start, size, name, kind, 0, size, flags)
        require(image[n * 512:(n + 1) * 512] == row.ljust(512, b"\0"))
    require(not any(image[5 * 512:16 * BLOCK]))


def _both(value):
    return struct.pack("<I", value) + struct.pack(">I", value)


def _record(row, sector, size, flags, name):
    require(len(row) >= 34 and row[0] == len(row) and not row[1])
    require(row[2:18] == _both(sector) + _both(size))
    require(row[25:33] == bytes((flags, 0, 0, 1, 0, 0, 1, len(name))))
    require(row[33:33 + len(name)] == name)


def _iso(image, length):
    pvd = image[16 * BLOCK:17 * BLOCK]
    require(pvd[:8] == b"\1CD001\1\0" and pvd[40:72] == b"SYSTLAB".ljust(32))
    require(pvd[80:88] == _both(192) and pvd[128:132] == bytes.fromhex("00080800"))
    require(pvd[132:156] == _both(56) + struct.pack("<II", 23, 0) + struct.pack(">II", 24, 0))
    require(image[17 * BLOCK:17 * BLOCK + 7] == b"\xffCD001\1")
    _record(pvd[156:190], 18, BLOCK, 2, b"\0")
    for order, sector in (("<", 23), (">", 24)):
        table = bytearray()
        for i, block in enumerate(DIRECTORIES):
            name = NAMES[i - 1] if i else b"\0"
            table.extend(struct.pack(order + "BBIH", len(name), 0, block, max(1, i)))
            table.extend(name + bytes(len(name) % 2))
        require(image[sector * BLOCK:(sector + 1) * BLOCK] == table.ljust(BLOCK, b"\0"))
    for i, block in enumerate(DIRECTORIES):
        data = image[block * BLOCK:(block + 1) * BLOCK]
        is_file = i == 3
        child = FILE_BLOCK if is_file else DIRECTORIES[i + 1]
        records = ((block, BLOCK, 2, b"\0"), (DIRECTORIES[max(0, i - 1)], BLOCK, 2, b"\1"),
                   (child, length if is_file else BLOCK, 0 if is_file else 2, NAMES[i]))
        for sector, size, flags, name in records:
            row, data = data[:data[0]], data[data[0]:]
            _record(row, sector, size, flags, name)
        require(not any(data))
        start = 33 + len(name) + (1 - len(name) % 2)
        nm = b"NM" + bytes((len(ROCK[i]) + 5, 1, 0)) + ROCK[i]
        require(row[start:start + 4] == b"PX$\1" and row[start + 36:start + 40] == b"TF\x1a\1")
        mode = int.from_bytes(row[start + 4:start + 8], "little")
        require(row[start + 4:start + 12] == _both(mode) and mode & 0xf000 == (0x8000 if is_file else 0x4000))
        require(row[start + 62:] == nm + bytes(len(nm) % 2))


def locate(image, length):
    require(len(image) == 192 * BLOCK and 0 < length <= BLOCK)
    _apple(image)
    _iso(image, length)
    base = PART * BLOCK
    offset = hfs_lab.locate(image[base:base + hfs_lab.SIZE], length)
    require(base + offset == FILE_BLOCK * BLOCK)
    return base + offset


def simulate(image, reference, state, sha):
    return hfs_lab.simulate(image, reference, state, sha, locator=locate)
