"""核对 xorriso 实验用的单文件 HFS+ 分区。只处理内存，不接收设备。"""
import struct

BLOCK = 2048
SIZE = 10 * BLOCK
ERROR = "需要单文件 SYSTLAB HFS+ 实验分区和同长度的版本声明"


def require(condition):
    if not condition:
        raise ValueError(ERROR)


def _fork(data, offset, size, start, count, block=BLOCK):
    require(struct.unpack_from(">QIIII", data, offset) == (size, block, count, start, count))
    require(not any(data[offset + 24:offset + 80]))


def _check_catalog(image, length):
    # 这个布局只有一个叶节点。拒绝其他层级、额外记录、重叠或越界的偏移。
    require(struct.unpack_from(">IIbBHHHIIIIH", image, BLOCK) ==
            (0, 0, 1, 0, 3, 0, 1, 1, 10, 1, 1, 4096))
    leaf = image[3 * BLOCK:5 * BLOCK]
    require(struct.unpack_from(">IIbBHH", leaf) == (0, 0, -1, 1, 10, 0))
    offsets = struct.unpack_from(">11H", leaf, 4096 - 22)[::-1]
    require(offsets[0] == 14 and offsets[-1] <= 4096 - 22)
    require(all(a < b for a, b in zip(offsets, offsets[1:])))
    path = ("SYSTLAB", "System", "Library", "CoreServices", "SystemVersion.plist")
    ids = (1, 2, 16, 17, 18, 19)
    for i, name in enumerate(path):
        parent, node = ids[i:i + 2]
        start, middle, end = offsets[2 * i:2 * i + 3]
        encoded = name.encode("utf-16be")
        key = struct.pack(">HIH", 6 + len(encoded), parent, len(name)) + encoded
        record = leaf[start + len(key):middle]
        require(leaf[start:start + len(key)] == key)
        file = i == 4
        kind = 2 if file else 1
        require(len(record) == (248 if file else 88))
        require(struct.unpack_from(">H", record)[0] == kind)
        require(struct.unpack_from(">I", record, 8)[0] == node)
        require(struct.unpack_from(">H", record, 42)[0] & 0xf000 == (0x8000 if file else 0x4000))
        thread = struct.pack(">HIHHHIH", 6, node, 0, kind + 2, 0, parent, len(name)) + encoded
        require(leaf[middle:end] == thread)
        if file:
            _fork(record, 88, length, 7, 1)
            require(not any(record[168:]))
        else:
            require(struct.unpack_from(">I", record, 4)[0] == 1)


def locate(image, length):
    require(len(image) == SIZE and 0 < length <= BLOCK)
    header = image[1024:1536]
    require(header == image[-1024:-512])
    require(header[:16] == b"H+\x00\x04\x00\x00\x81\x00liso\x00\x00\x00\x00")
    require(struct.unpack_from(">5I", header, 32) == (1, 3, BLOCK, 10, 0))
    _fork(header, 112, 2, 8, 1)
    _fork(header, 192, BLOCK, 5, 1)
    _fork(header, 272, 4 * BLOCK, 1, 4, 4096)
    require(not any(header[352:]))
    require(image[8 * BLOCK:8 * BLOCK + 2] == b"\xff\xc0")
    require(struct.unpack_from(">IIbBHHHIIIIH", image, 5 * BLOCK) ==
            (0, 0, 1, 0, 3, 0, 0, 0, 0, 0, 0, BLOCK))
    _check_catalog(image, length)
    return 7 * BLOCK


def simulate(image, reference, state, sha, *, locator=locate):
    pos = locator(image, len(reference))
    work = bytearray(image)
    target = slice(pos, pos + len(reference))
    backup = bytes(work[target])
    require(not any(backup))
    original = sha(image)
    try:
        work[target] = reference
        after = work[target]
        if locator(work, len(reference)) != pos or after != reference or state("macos-version", after) != "reported":
            raise ValueError("替换后校验失败")
        repaired = sha(work)
    finally:
        work[target] = backup
        if work != image or sha(work) != original:
            raise ValueError("内存回滚校验失败")
    return dict(simulated=True, backup_sha256=original, after="reported",
                after_image_sha256=repaired, restored_sha256=original, rolled_back=True)
