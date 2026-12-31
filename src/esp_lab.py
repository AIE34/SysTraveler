"""只识别实验专用 FAT32 卷布局，不挂载、不查找任意文件、不写回。"""
import struct

SIZE = 64 * 1024 * 1024
SECTOR = 512
END = 0x0FFFFFF8
ERROR = "需要符合实验布局的独立 FAT32 镜像"


def require(ok):
    if not ok:
        raise ValueError(ERROR)


def locate(image, length):
    """只接受新建的 SYSTLAB 卷和单个 EFI/Microsoft/Boot/BCD 文件。"""
    require(len(image) == SIZE and 4096 < length <= 4194304 and length % 4096 == 0)
    require(image[510:512] == b"\x55\xaa" and image[:512] == image[3072:3584])
    require(struct.unpack_from("<HBHBHHBH", image, 11) == (512, 1, 32, 2, 0, 0, 248, 0))
    require(struct.unpack_from("<IIIHHIHH", image, 28) == (0, SIZE // 512, 1009, 0, 0, 2, 1, 6))
    require(image[71:90] == b"SYSTLAB    FAT32   ")
    start = SECTOR * 32
    fat_size = 1009 * SECTOR
    fat = image[start:start + fat_size]
    data = start + 2 * fat_size
    require(fat == image[start + fat_size:data])
    require(struct.unpack_from("<II", fat) == (END, END + 7))

    def offset(cluster):
        return data + (cluster - 2) * SECTOR

    def link(cluster):
        return struct.unpack_from("<I", fat, 4 * cluster)[0]

    def entry(row, name, flags, cluster, size=0):
        require(row[:11] == name.ljust(11, b" ") and row[11] == flags and row[12] == 0)
        require(row[20:22] == b"\0\0" and struct.unpack_from("<HI", row, 26) == (cluster, size))

    for cluster, short, long, checksum in (
        (2, b"EFI", None, None), (3, b"MICROS~1", "Microsoft", 0xD8),
        (4, b"BOOT", "Boot", 0xDD), (5, b"BCD", None, None),
    ):
        require(END <= link(cluster) <= END + 7)
        pos = offset(cluster)
        rows = [bytes(image[i:i + 32]) for i in range(pos, pos + SECTOR, 32)]
        if cluster == 2:
            entry(rows.pop(0), b"SYSTLAB", 8, 0)
        else:
            entry(rows.pop(0), b".", 16, cluster)
            entry(rows.pop(0), b"..", 16, 0 if cluster == 3 else cluster - 1)
        if long:
            row = rows.pop(0)
            require(row[0] == 0x41 and row[11:14] == bytes((15, 0, checksum)) and row[26:28] == b"\0\0")
            require(row[1:11] + row[14:26] + row[28:32] ==
                    (long + "\0").encode("utf-16le").ljust(26, b"\xff"))
        if cluster == 5:
            entry(rows.pop(0), short, 32, 6, length)
        else:
            entry(rows.pop(0), short, 16, cluster + 1)
        require(not any(b"".join(rows)))
    last = 5 + length // SECTOR
    require(all(link(n) == n + 1 for n in range(6, last)))
    require(END <= link(last) <= END + 7 and not any(fat[4 * (last + 1):]))
    return offset(6)


def simulate(image, reference, state, sha, *, locator=locate):
    """限制变化为一个 REGF 校验字段，异常时也要复核整卷回滚。"""
    pos = locator(image, len(reference))
    original = sha(image)
    work = bytearray(image)
    patch = slice(pos + 508, pos + 512)
    backup = bytes(work[patch])
    try:
        work[patch] = reference[508:512]
        after = work[pos:pos + len(reference)]
        if locator(work, len(reference)) != pos or after != reference or state("bcd", after) != "consistent_header":
            raise ValueError("替换后校验失败")
        repaired = sha(work)
    finally:
        work[patch] = backup
        if work != image or sha(work) != original:
            raise ValueError("内存回滚校验失败")
    return dict(simulated=True, backup_sha256=original, after="consistent_header",
                after_image_sha256=repaired, restored_sha256=original, rolled_back=True)
