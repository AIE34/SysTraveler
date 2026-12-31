"""启动文件恢复演练。只在内存中替换、验证和回滚，没有写入文件的接口。"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
import sys

from boot_inventory import bcd_header, parse_mac_version
from i18n import tr
from platform_matrix import make_dir_accessor


FILES = {"bcd": "BCD", "bcd-esp": "esp.img", "bcd-gpt": "disk.img", "macos-version": "SystemVersion.plist",
         "macos-hfs": "version.hfs", "macos-hybrid": "lab.iso"}
VOLUMES = {"bcd-esp": "bcd", "bcd-gpt": "bcd", "macos-hfs": "macos-version", "macos-hybrid": "macos-version"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _bcd_layout(data):
    """仅在通过基块检查的限长副本中沿 HBIN 与 cell 边界前进，不跟随记录指针。"""
    root, total = struct.unpack_from("<II", data, 36)
    # 演练会复制整个参考文件，不能把声明数据区之外的内容一起当作已核对数据。
    if len(data) != 4096 + total:
        return False
    offset = 0
    found = False
    while offset < total:
        start = 4096 + offset
        signature, relative, length = struct.unpack_from("<4sII", data, start)
        if (signature != b"hbin" or relative != offset or not length
                or length % 4096 or length > total - offset):
            return False
        pos = start + 32
        end = start + length
        while pos < end:
            signed, = struct.unpack_from("<i", data, pos)
            size = abs(signed)
            if size < 8 or size % 8 or size > end - pos:
                return False
            if pos == 4096 + root:
                # 必须是已分配的 NK 单元，固定字段和名字均须位于同一单元。
                if signed > 0 or size < 80 or data[pos + 4:pos + 6] != b"nk":
                    return False
                flags, = struct.unpack_from("<H", data, pos + 6)
                name_size, = struct.unpack_from("<H", data, pos + 76)
                # KEY_HIVE_ENTRY 表示根，未设 KEY_COMP_NAME 时名称按 UTF-16 计字节。
                if (not flags & 0x04 or not name_size or name_size > size - 80
                        or (not flags & 0x20 and name_size % 2)):
                    return False
                name = data[pos + 80:pos + 80 + name_size]
                if flags & 0x20:
                    if 0 in name:
                        return False
                else:
                    try:
                        if "\x00" in name.decode("utf-16-le"):
                            return False
                    except UnicodeDecodeError:
                        return False
                found = True
            pos += size
        offset += length
    return found


def state(kind, data):
    if not data:
        return "empty"
    if kind == "bcd":
        status = bcd_header(data[:512], len(data))
        if status == "consistent_header" and not _bcd_layout(data):
            return "unexpected_layout"
        return status
    return parse_mac_version(bytes(data))["status"]


def simulate(kind, broken, reference, expected):
    """在独立缓冲区中演练。验证异常也必须先还原并复核。"""
    work = bytearray(broken)
    backup = bytes(work)
    original = sha(backup)
    try:
        work[:] = reference
        checked = state(kind, work)
        if checked != expected or sha(work) != sha(reference):
            raise ValueError("替换后校验失败")
    finally:
        work[:] = backup
        if work != broken or sha(work) != original:
            raise ValueError("内存回滚校验失败")
    return dict(backup_sha256=original, after=checked, restored_sha256=sha(work), rolled_back=True)


def rehearse(folder, kind, expected_sha, confirm=None):
    if ".." in folder.parts:
        raise ValueError("样本目录不能包含上级跳转")
    folder = folder.absolute()
    for parent in reversed([folder, *folder.parents]):
        if parent.is_symlink() or getattr(parent.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("样本路径不能经过链接或重解析点")
    read = make_dir_accessor(folder)["read_boot_sample"]
    name = FILES[kind]
    sample = VOLUMES.get(kind, kind)
    volume = kind in VOLUMES
    reference = read("reference/" + FILES[sample])
    if reference is None:
        raise ValueError("需要两个独立、大小合规、无链接的普通样本文件")
    if sha(reference) != expected_sha:
        raise ValueError("参考样本与预先记录的 SHA-256 不符")
    broken = read("broken/" + name)
    if broken is None:
        raise ValueError("需要两个独立、大小合规、无链接的普通样本文件")
    if volume:
        if kind == "bcd-gpt":
            import gpt_lab as layout
        elif kind == "bcd-esp":
            import esp_lab as layout
        elif kind == "macos-hybrid":
            import hybrid_lab as layout
        else:
            import hfs_lab as layout
        image = broken
        offset = layout.locate(image, len(reference))
        broken = image[offset:offset + len(reference)]
        if kind in ("macos-hfs", "macos-hybrid"):
            layout.require(not any(broken))
        elif broken[:508] != reference[:508] or broken[512:] != reference[512:]:
            raise ValueError("只接受 BCD 校验字段损坏的实验卷")
    before = "zeroed" if kind in ("macos-hfs", "macos-hybrid") else state(sample, broken)
    expected = "consistent_header" if sample == "bcd" else "reported"
    if state(sample, reference) != expected:
        raise ValueError("参考样本未通过有限的格式核对")
    # 不对未知格式、序号不同、可能需要日志恢复或仍有效的文件提出替换建议。
    if kind == "bcd" and len(broken) >= 12 and broken[4:8] != broken[8:12]:
        raise ValueError("写入序号不同，请保留事务日志")
    if before not in ("empty", "zeroed") and not (sample == "bcd" and broken.startswith(b"regf")
                                  and before in ("truncated", "checksum_mismatch")):
        raise ValueError("缺少适合本演练的明确异常，请保留原始副本和日志")
    if kind in ("bcd-esp", "bcd-gpt") and before != "checksum_mismatch":
        raise ValueError("只接受 BCD 校验字段损坏的实验卷")
    source_sha = sha(image if volume else broken)
    token = "memory-" + sha(f"syst.boot_lab/1|{kind}|{source_sha}|{expected_sha}".encode())
    result = dict(schema="syst.boot_lab/1", kind=kind, scope="memory", read_only=True,
                  authorized=False, before=before, source_sha256=source_sha,
                  reference_sha256=expected_sha, simulated=False)
    if kind in ("macos-hfs", "macos-hybrid"):
        if kind == "macos-hybrid":
            result.update(partition_table="APM", shared_iso_block=39)
        result.update(filesystem="HFS+", change="zeroed_version_only", image_bytes=len(image))
    elif kind in ("bcd-esp", "bcd-gpt"):
        if kind == "bcd-gpt":
            result.update(partition_table="GPT", esp_start_lba=2048, esp_sectors=131072)
        result.update(filesystem="FAT32", change="regf_checksum_only", image_bytes=len(image))
    if confirm is None:
        return dict(result, confirmation=token)
    if confirm != token:
        raise ValueError("确认码不符，请重新预览两份样本")
    if volume:
        return dict(result, **layout.simulate(image, reference, state, sha))
    return dict(result, simulated=True, **simulate(kind, broken, reference, expected))


def main(argv):
    parser = argparse.ArgumentParser(prog="syst boot-lab", allow_abbrev=False,
                                     description=tr("仅在内存中演练启动文件恢复和回滚，不写回副本或系统卷"))
    parser.add_argument("kind", choices=FILES)
    parser.add_argument("folder", type=Path, help=tr("含 broken 和 reference 两个子目录的样本目录"))
    parser.add_argument("--reference-sha256", required=True, help=tr("独立保存的参考文件 SHA-256"))
    parser.add_argument("--confirm", help=tr("仅确认本次内存演练"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = rehearse(args.folder, args.kind, args.reference_sha256, args.confirm)
    except (OSError, ValueError) as exc:
        print(tr(str(exc)) if isinstance(exc, ValueError) else tr("无法读取演练样本"), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(tr("仅内存演练，未写入文件，不能证明系统可启动。"))
    if args.kind == "macos-hybrid":
        print(tr("混合实验镜像，仅核对 ISO 与 HFS+ 共用的版本声明"))
    if args.kind == "macos-hfs":
        print(tr("HFS+ 实验分区，仅核对清零的版本声明"))
    if args.kind == "bcd-gpt":
        print(tr("GPT 实验盘，仅核对单个 EFI 分区内的 BCD 校验字段"))
    if args.kind == "bcd-esp":
        print(tr("FAT32 实验卷，仅核对 BCD 校验字段"))
    print(FILES[args.kind], result["before"], result["source_sha256"])
    print(tr("参考摘要"), result["reference_sha256"])
    if result["simulated"]:
        print(tr("替换后"), result["after"], tr("已回滚并核对原始字节"), result["restored_sha256"])
    else:
        print(tr("仅预览。核对样本来源后追加 --confirm"), result["confirmation"])
    return 0
