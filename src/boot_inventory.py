"""只检查已提供的目录。引导文件存在不代表引导链完整或可启动。"""
import argparse
import json
import struct
from functools import lru_cache
from pathlib import Path

from i18n import tr
from platform_matrix import make_dir_accessor

WINDOWS = {
    "kernel": ("Windows/System32/ntoskrnl.exe",),
    "loader": ("Windows/System32/winload.efi", "Windows/System32/winload.exe"),
    "system_hive": ("Windows/System32/config/SYSTEM", "Windows/System32/Config/SYSTEM"),
}
MACOS = {
    "version_plist": ("System/Library/CoreServices/SystemVersion.plist",),
    "kernel": ("System/Library/Kernels/kernel", "System/Library/KernelCollections/BootKernelExtensions.kc"),
    "launchd": ("sbin/launchd",),
}
EFI = {
    "boot_manager": ("EFI/Microsoft/Boot/bootmgfw.efi",),
    "bcd": ("EFI/Microsoft/Boot/BCD",),
}


DETAILS = {
    "loader": ("winload_efi", "winload_exe"),
    "kernel": ("kernel_file", "kernel_collection"),
}


def _state(size):
    return "unconfirmed" if size is None else "empty" if size == 0 else "present"


# UEFI 2.10 表 3.5.1.1。按文件名逐项核对，不根据宿主 CPU 判断目标。
EFI_IMAGES = {
    "BOOTIA32": (0x014C, "x86"), "BOOTX64": (0x8664, "x86_64"),
    "BOOTIA64": (0x0200, "ia64"), "BOOTARM": (0x01C2, "arm"),
    "BOOTAA64": (0xAA64, "aarch64"), "BOOTRISCV32": (0x5032, "riscv32"),
    "BOOTRISCV64": (0x5064, "riscv64"), "BOOTRISCV128": (0x5128, "riscv128"),
    "BOOTLOONGARCH32": (0x6232, "loongarch32"), "BOOTLOONGARCH64": (0x6264, "loongarch64"),
}
PE_MACHINES = dict(EFI_IMAGES.values())
PE_MACHINES.update({0x01C4: "arm", 0xA641: "arm64ec", 0xA64E: "arm64x"})
REMOVABLE = {key.lower(): (f"EFI/BOOT/{key}.EFI",) for key in EFI_IMAGES}


def _pe_machine(data, size=None):
    """核对机器码与 PE 头部范围，不验证映像完整性或签名。"""
    if not data or len(data) < 64 or data[:2] != b"MZ":
        return None
    offset = int.from_bytes(data[60:64], "little")
    if offset < 64 or offset + 24 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        return None
    machine, sections = struct.unpack_from("<HH", data, offset + 4)
    optional, = struct.unpack_from("<H", data, offset + 20)
    start = offset + 24
    # 只读取已有前缀。节表可以延伸到前缀之外，但必须在文件内。
    file_size = len(data) if size is None else size
    if not sections or start + optional + sections * 40 > file_size:
        return None
    narrow = machine in (0x014C, 0x01C2, 0x01C4, 0x5032, 0x6232)
    fixed, expected = (96, 0x10B) if narrow else (112, 0x20B)
    if optional < fixed or start + fixed > len(data):
        return None
    magic, = struct.unpack_from("<H", data, start)
    directories, = struct.unpack_from("<I", data, start + fixed - 4)
    if magic != expected or directories * 8 > optional - fixed:
        return None
    return machine


def efi_application(data, size, filename):
    """仅核对 EFI 应用的 PE 头声明。不能证明签名、来源或实际可启动性。"""
    machine = _pe_machine(data, size)
    if machine not in PE_MACHINES:
        return False
    offset = int.from_bytes(data[60:64], "little")
    flags, = struct.unpack_from("<H", data, offset + 22)
    subsystem, = struct.unpack_from("<H", data, offset + 24 + 68)
    # 可执行映像，排除 DLL 和 EFI 驱动。标准文件名必须与机器码一致。
    if not flags & 0x02 or flags & 0x2000 or subsystem != 10:
        return False
    # 修复比仅报告架构需要更强证据。节表必须完整出现在限长前缀内。
    count, = struct.unpack_from("<H", data, offset + 6)
    optional, = struct.unpack_from("<H", data, offset + 20)
    table = offset + 24 + optional
    end = table + count * 40
    entry, = struct.unpack_from("<I", data, offset + 24 + 16)
    if not entry or end > len(data):
        return False
    mapped = False
    for section in range(table, end, 40):
        virtual, address, length, start = struct.unpack_from("<4I", data, section + 8)
        if length and (start < end or start + length > size):
            return False
        if address <= entry < address + virtual:
            attributes, = struct.unpack_from("<I", data, section + 36)
            if mapped or not attributes & 0x20000000 or entry - address >= length:
                return False
            mapped = True
    if not mapped:
        return False
    stem, _, suffix = filename.rpartition(".")
    expected = EFI_IMAGES.get(stem.upper())
    return bool(stem and suffix.lower() == "efi" and (not expected or expected[0] == machine))


def pe_architecture(data):
    return PE_MACHINES.get(_pe_machine(data), "unconfirmed")


MACH_CPUS = {7: "x86", 12: "arm", 0x01000007: "x86_64", 0x0100000C: "aarch64"}


def macho_architecture(data, size):
    """读取 Mach-O 或通用二进制的架构声明，切片内容不作验证。"""
    if not data or len(data) < 8:
        return "unconfirmed"
    for order in ("little", "big"):
        magic = int.from_bytes(data[:4], order)
        if magic in (0xFEEDFACE, 0xFEEDFACF):
            cpu = int.from_bytes(data[4:8], order)
            wide = magic == 0xFEEDFACF
            header = 32 if wide else 28
            if min(len(data), size) < header or wide != bool(cpu & 0x01000000):
                return "unconfirmed"
            # 加载命令至少含 cmd 和 cmdsize，表可超出读取前缀，但不能超出文件。
            count = int.from_bytes(data[16:20], order)
            length = int.from_bytes(data[20:24], order)
            if (bool(count) != bool(length) or length < count * 8
                    or length % (8 if wide else 4) or header + length > size):
                return "unconfirmed"
            return MACH_CPUS.get(cpu, "unconfirmed")

    # 通用二进制的切片表固定使用大端字节序。拒绝截断、越界及重叠区间。
    width = {0xCAFEBABE: 20, 0xCAFEBABF: 32}.get(int.from_bytes(data[:4], "big"))
    count = int.from_bytes(data[4:8], "big")
    if not width or not 1 <= count <= 32 or 8 + width * count > len(data):
        return "unconfirmed"
    names, intervals, slices = set(), [], set()
    for i in range(count):
        start = 8 + width * i
        fmt = ">IIIII" if width == 20 else ">IIQQI"
        cpu, subtype, offset, length, align = struct.unpack_from(fmt, data, start)
        if (cpu, subtype) in slices or (width == 32 and any(data[start + 28:start + 32])):
            return "unconfirmed"
        slices.add((cpu, subtype))
        if (cpu not in MACH_CPUS or align > 31 or offset % (1 << align)
                or offset < 8 + width * count or length < (32 if cpu & 0x01000000 else 28)
                or offset + length > size):
            return "unconfirmed"
        intervals.append((offset, offset + length))
        names.add(MACH_CPUS[cpu])
    intervals.sort()
    if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
        return "unconfirmed"
    return "+".join(sorted(names))


def bcd_header(data, size):
    """核对 REGF 基块的公开结构字段。只返回状态，不披露内嵌文件名。"""
    if data is None or size is None:
        return "unconfirmed"
    if size < 4096:
        return "truncated"
    if len(data) != 512:
        return "unconfirmed"
    if data[:4] != b"regf":
        return "unexpected_signature"
    words = struct.unpack("<128I", data)
    checksum = 0
    for value in words[:-1]:
        checksum ^= value
    checksum = {0: 1, 0xffffffff: 0xfffffffe}.get(checksum, checksum)
    if checksum != words[-1]:
        return "checksum_mismatch"
    if words[1] != words[2]:
        return "sequence_mismatch"
    if words[5] != 1 or words[7] != 0 or words[8] != 1:
        return "unconfirmed"
    root_offset, bins_size = words[9:11]
    # NK 单元含 4 字节长度、76 字节固定区与非空名称，按 8 字节对齐。
    if (not bins_size or bins_size % 4096 or root_offset < 32 or root_offset % 8
            or root_offset + 88 > bins_size):
        return "unexpected_layout"
    if 4096 + bins_size > size:
        return "truncated"
    return "consistent_header"


BCD_LABELS = {
    "unconfirmed": "未确认，请核对权限、文件类型与版本",
    "truncated": "文件短于基块或声明的数据范围",
    "unexpected_signature": "文件开头不是 REGF 标识",
    "checksum_mismatch": "头部校验不符",
    "sequence_mismatch": "写入序号不一致，请保留同目录事务日志",
    "unexpected_layout": "根单元偏移或数据区长度异常",
    "consistent_header": "已检查的头部字段一致，未验证启动项",
}


def inspect_files(root, spec, *, ignore_case=False, architectures=None, checks=None, header=None):
    access = make_dir_accessor(root)
    listing = lru_cache(maxsize=32)(access["list_dir"])

    def locate(path):
        direct = access["file_size"](path)
        if direct is not None or not ignore_case:
            return path, direct
        # 仅对固定的 Windows/EFI 路径逐级回退，避免递归扫描或猜测重名项。
        parent = ""
        for part in path.split("/"):
            candidate = f"{parent}/{part}" if parent else part
            if not access["exists"](candidate):
                names = listing(parent) or []
                matches = [n for n in names if n.isascii() and n.lower() == part.lower()]
                if len(matches) != 1:
                    return path, None
                candidate = f"{parent}/{matches[0]}" if parent else matches[0]
            parent = candidate
        return parent, access["file_size"](parent)

    result = {}
    for key, paths in spec.items():
        found = [locate(p) for p in paths]
        sizes = [value for _, value in found]
        if header is not None and key == "bcd" and spec is EFI:
            path, size = found[0]
            data = access["read_prefix"](path, 512) if size is not None else None
            header["bcd_header"] = bcd_header(data, size)
        if architectures is not None:
            for path, value in found:
                # 固定白名单，不读取注册表、BCD、配置或用户指定的任意文件。
                if checks is not None and value == 0:
                    expected, arch = EFI_IMAGES[key.upper()]
                    checks.append(dict(path=path, expected=arch, expected_machine=expected,
                                       machine=None, status="empty"))
                elif value and path.lower().endswith((".exe", ".efi")):
                    machine = _pe_machine(access["read_prefix"](path), value)
                    architectures[path] = PE_MACHINES.get(machine, "unconfirmed")
                    if checks is not None:
                        expected, arch = EFI_IMAGES[key.upper()]
                        state = ("unconfirmed" if machine not in PE_MACHINES else
                                 "match" if machine == expected else "mismatch")
                        checks.append(dict(path=path, expected=arch, expected_machine=expected,
                                           machine=machine, status=state))
                elif value and path in MACOS["kernel"] + MACOS["launchd"]:
                    architectures[path] = macho_architecture(access["read_prefix"](path), value)
        result[key] = _state(max((n for n in sizes if n is not None), default=None))
        # config/SYSTEM 等大小写别名表示同一个文件，不能拆成独立证据。
        if len(paths) > 1 and key in DETAILS:
            for label, value in zip(DETAILS[key], sizes, strict=True):
                result[label] = _state(value)
    return result


def mac_version(root):
    """只接受有界的扁平字符串字典，不处理自定义实体或导出其他字段。"""
    unknown = {"status": "unconfirmed"}
    accessor = make_dir_accessor(root)
    path = MACOS["version_plist"][0]
    size = accessor["file_size"](path)
    if not size or size >= 4096:
        return unknown
    data = accessor["read_prefix"](path, size + 1)
    if not data or len(data) != size:
        return unknown
    return parse_mac_version(data)


def _binary_plist_strings(data):
    """只解析 bplist00 的单层字符串字典，拒绝嵌套、重复键与越界引用。"""
    if len(data) < 41 or data[-32:-26] != bytes(6):
        raise ValueError
    width, ref, count, root, table = struct.unpack_from(">BBQQQ", data, len(data) - 26)
    if (width not in (1, 2, 4, 8) or ref not in (1, 2, 4, 8)
            or not 1 <= count <= 129 or root >= count
            or table < 9 or table + count * width != len(data) - 32):
        raise ValueError
    offsets = [int.from_bytes(data[i:i + width], "big")
               for i in range(table, len(data) - 32, width)]
    ordered = sorted(offsets)
    if ordered[0] != 8 or ordered[-1] >= table or len(set(offsets)) != count:
        raise ValueError
    ends = dict(zip(ordered, ordered[1:] + [table]))
    strings = {}
    for index, start in enumerate(offsets):
        obj = data[start:ends[start]]
        kind, size = divmod(obj[0], 16)
        pos = 1
        if size == 15:
            if len(obj) < 2 or obj[1] not in (0x10, 0x11, 0x12, 0x13):
                raise ValueError
            pos = 2 + (1 << (obj[1] & 15))
            size = int.from_bytes(obj[2:pos], "big")
        if index == root:
            if kind != 13 or not 1 <= size <= 64 or pos + 2 * size * ref != len(obj):
                raise ValueError
            refs = [int.from_bytes(obj[i:i + ref], "big") for i in range(pos, len(obj), ref)]
        else:
            if kind not in (5, 6) or pos + size * (kind - 4) != len(obj):
                raise ValueError
            strings[index] = obj[pos:].decode("ascii" if kind == 5 else "utf-16-be")
    if set(refs) != set(strings):
        raise ValueError
    half = len(refs) // 2
    fields = {}
    for key_ref, value_ref in zip(refs[:half], refs[half:]):
        key = strings[key_ref]
        if not key or key in fields:
            raise ValueError
        fields[key] = strings[value_ref]
    return fields


def _xml_plist_strings(data):
    from xml.etree import ElementTree

    try:
        text = data.decode("utf-8-sig")
        standard = '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        if "\x00" in text or "<!" in text.replace(standard, "", 1):
            return None
        plist = ElementTree.fromstring(text)
    except (UnicodeError, ElementTree.ParseError, ValueError):
        return None
    if (plist.tag != "plist" or plist.attrib not in ({}, {"version": "1.0"})
            or len(plist) != 1 or plist[0].tag != "dict" or plist[0].attrib
            or len(plist[0]) % 2 or (plist.text or "").strip()
            or (plist[0].text or "").strip() or (plist[0].tail or "").strip()):
        return None
    fields = {}
    pairs = iter(plist[0])
    for key, value in zip(pairs, pairs):
        if (key.tag != "key" or not key.text or key.text in fields or len(key) or len(value)
                or value.tag != "string" or key.attrib or value.attrib
                or (key.tail or "").strip() or (value.tail or "").strip()):
            return None
        fields[key.text] = value.text or ""
    return fields


def parse_mac_version(data):
    import re

    unknown = {"status": "unconfirmed"}
    if not data or len(data) >= 4096:
        return unknown
    try:
        fields = _binary_plist_strings(data) if data.startswith(b"bplist00") else _xml_plist_strings(data)
    except ValueError:
        return unknown
    if not fields:
        return unknown
    version = fields.get("ProductVersion", "")
    build = fields.get("ProductBuildVersion", "")
    if not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}", version):
        return unknown
    if "ProductBuildVersion" in fields and not re.fullmatch(r"[0-9]{1,3}[A-Z][0-9]{1,6}[a-z]?", build):
        return unknown
    return dict(status="reported", version=version, build=build or None)


def identify_system(candidates):
    """目录扫描和离线报告校验使用相同的系统标识门槛。"""
    if len(candidates) > 1:
        return "ambiguous"
    win = candidates.get("windows")
    mac = candidates.get("macos")
    if win and win["kernel"] == "present" and "present" in (win["loader"], win["system_hive"]):
        return "windows"
    if mac and mac["version_plist"] == "present" and "present" in (mac["kernel"], mac["launchd"]):
        return "macos"
    return "unknown"


def _architecture_conflicts(system, observed):
    """仅提示同一系统目录内无共同架构的已知组合，绝不根据宿主或另挂 ESP 推断。"""
    if system == "windows":
        files = {name.lower(): value for name, value in observed.items()}
        pairs = [(WINDOWS["kernel"][0], path) for path in WINDOWS["loader"]]
    elif system == "macos":
        files = observed
        pairs = [(path, MACOS["launchd"][0]) for path in MACOS["kernel"]]
    else:
        return []
    conflicts = []
    known = {"x86", "x86_64", "arm", "aarch64"}
    for kernel, loader in pairs:
        a, b = (files.get(path.lower() if system == "windows" else path, "unconfirmed")
                for path in (kernel, loader))
        left, right = set(a.split("+")), set(b.split("+"))
        if left <= known and right <= known and left.isdisjoint(right):
            conflicts.append(dict(kernel=kernel.rsplit("/", 1)[1], kernel_arch=a,
                                  component=loader.rsplit("/", 1)[1], component_arch=b))
    return conflicts


def _warnings(report):
    for row in report.get("architecture_conflicts", []):
        yield (tr("请核对文件架构") + "  " + row["kernel"] + " " + row["kernel_arch"]
               + " / " + row["component"] + " " + row["component_arch"])


def inspect_root(root, efi=None, *, architecture=False, bcd=False, version=False):
    details = {"system": {}, "efi": {}} if architecture else {}
    win = inspect_files(root, WINDOWS, ignore_case=True, architectures=details.get("system"))
    mac = inspect_files(root, MACOS, architectures=details.get("system"))
    candidates = {}
    if any(state != "unconfirmed" for state in win.values()):
        candidates["windows"] = win
    if any(state != "unconfirmed" for state in mac.values()):
        candidates["macos"] = mac
    system = identify_system(candidates)
    report = dict(schema="syst.boot_files/1", read_only=True, authorized=False,
                  system=system, candidates=candidates, windows_efi=None)
    if version:
        report["macos_version"] = mac_version(root)
    if efi is not None:
        report["windows_efi"] = inspect_files(
            efi, EFI, ignore_case=True, architectures=details.get("efi"), header=report if bcd else None)
        if architecture:
            report["removable_checks"] = []
            inspect_files(efi, REMOVABLE, ignore_case=True, architectures=details["efi"],
                          checks=report["removable_checks"])
    if architecture:
        report["architectures"] = details
        report["architecture_conflicts"] = _architecture_conflicts(system, details["system"])
    return report


def _manual_search(report):
    """仅使用已采集的枚举值，保持命令可直接复制，不拼接目标路径。"""
    system = report["system"]
    if system == "windows":
        header = report.get("bcd_header")
        if header == "sequence_mismatch":
            return "syst search --system windows sequence_mismatch"
        efi = report["windows_efi"] or {}
        if header in (None, "consistent_header", "unconfirmed") and "empty" not in efi.values():
            win = report["candidates"]["windows"]
            if report.get("architecture_conflicts") or any(
                    win.get(k) == "empty" for k in ("winload_efi", "winload_exe")):
                return "syst search --system windows --plan win.loader"
        return "syst search --system windows BCD"
    if system == "macos":
        mac = report["candidates"]["macos"]
        if report.get("architecture_conflicts") or any(
                mac.get(k) == "empty" for k in ("kernel_file", "kernel_collection", "launchd")):
            return "syst search --system macos --plan mac.kernel"
        return "syst search --system macos APFS"
    return None


def brief(report):
    """仅汇总既有报告，不为简报追加文件读取。"""
    import shutil
    from capabilities import wrap_brief

    system = report["system"]
    names = {"unknown": "证据不足", "ambiguous": "同时存在多种系统标识",
             "windows": "Windows", "macos": "macOS"}
    lines = [tr("系统标识") + "  " + tr(names[system])]
    if system in ("unknown", "ambiguous"):
        lines.append(tr("下一步  请先核对目录归属。"))
    groups = list(report["candidates"].items())
    if report["windows_efi"] is not None:
        groups.append(("EFI", report["windows_efi"]))
    empty = []
    pending = 0
    for name, rows in groups:
        for key, state in rows.items():
            if key in DETAILS and all(part in rows for part in DETAILS[key]):
                continue
            if state == "empty":
                empty.append(name + "/" + key)
            elif state == "unconfirmed":
                pending += 1
    empty.extend(row["path"] for row in report.get("removable_checks", []) if row["status"] == "empty")
    if empty:
        lines.append(tr("空文件，需核实") + "  " + ", ".join(empty))
    if "bcd_header" in report:
        lines.append(tr("BCD 文件头") + "  " + tr(BCD_LABELS[report["bcd_header"]]))
    for check in report.get("removable_checks", []):
        if check["status"] == "mismatch":
            lines.append(tr("文件名与架构不符") + "  " + check["path"] + "  " +
                         tr("应为") + " " + check["expected"] + "  " +
                         tr("实际") + " " + PE_MACHINES[check["machine"]])
    lines.extend(_warnings(report))
    if "architectures" in report:
        arches = {arch for files in report["architectures"].values() for arch in files.values()}
        labels = [tr("未确认") if a == "unconfirmed" else a for a in sorted(arches or {"unconfirmed"})]
        lines.append(tr("文件头架构") + "  " + ", ".join(labels))
    if "macos_version" in report:
        info = report["macos_version"]
        lines.append(tr("版本文件声明") + "  " + (info.get("version") or tr("未确认")))
    if pending:
        lines.append(tr("未确认的文件项") + "  " + str(pending))
    lines.append(tr("只读检查，未验证可启动性。去掉 --brief 查看逐项状态。"))
    command = _manual_search(report)
    if command:
        lines.extend([tr("下一步"), command])
    return wrap_brief("\n".join(lines), max(2, shutil.get_terminal_size().columns))


def main(argv):
    parser = argparse.ArgumentParser(prog="syst boot-files", allow_abbrev=False, description=tr("只读检查 Windows / macOS 目录中的系统文件标识"))
    parser.add_argument("root", type=Path, help=tr("已挂载的系统根目录或副本"))
    parser.add_argument("--efi", type=Path, help=tr("单独提供 Windows EFI 分区根目录"))
    parser.add_argument("--macos-version", action="store_true", help=tr("核对 SystemVersion.plist 的版本与构建号"))
    parser.add_argument("--bcd-header", action="store_true", help=tr("仅核对 EFI 分区 BCD 前 512 字节及文件大小"))
    parser.add_argument("--architecture", action="store_true", help=tr("只读核对 Windows、EFI 与 macOS 文件头架构"))
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true")
    output.add_argument("--brief", action="store_true", help=tr("仅显示系统标识、异常线索和下一步"))
    args = parser.parse_args(argv)
    if args.bcd_header and args.efi is None:
        parser.error(tr("--bcd-header 需要 --efi"))
    for path in (args.root, args.efi):
        if path is not None and (not path.is_dir() or path.is_symlink()
                                 or getattr(path.lstat(), "st_file_attributes", 0) & 0x400):
            parser.error(tr("需要可访问的真实目录，请勿使用链接或重解析点"))
    report = inspect_root(args.root, args.efi, architecture=args.architecture,
                          bcd=args.bcd_header, version=args.macos_version)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    if args.brief:
        from i18n import raw_output
        with raw_output():
            print(brief(report))
        return 0
    names = {"unknown": "证据不足", "ambiguous": "同时存在多种系统标识",
             "windows": "Windows", "macos": "macOS"}
    labels = {"present": "非空", "empty": "空文件，需核实", "unconfirmed": "未确认"}
    print(tr("系统标识"), tr(names[report["system"]]), sep="  ")
    groups = dict(report["candidates"])
    if report["windows_efi"] is not None:
        groups["Windows EFI"] = report["windows_efi"]
    for name, rows in groups.items():
        print(names.get(name, name))
        for key, state in rows.items():
            if key in DETAILS and all(part in rows for part in DETAILS[key]):
                continue
            print("  ", key, labels[state])
    if args.macos_version:
        info = report["macos_version"]
        print(tr("版本文件声明"), info.get("version", "未确认"), "构建号", info.get("build") or "未确认")
    if args.bcd_header:
        print(tr("BCD 文件头"), tr(BCD_LABELS[report["bcd_header"]]))
    if args.architecture:
        print("文件头架构  未验证签名或可启动性")
        for source, files in report["architectures"].items():
            for path, arch in files.items():
                print("  ", source, path, arch)
        for check in report.get("removable_checks", []):
            if check["status"] == "empty":
                print("  ", tr("空文件，需核实"), check["path"])
            elif check["status"] == "mismatch":
                print("  ", tr("文件名与架构不符"), check["path"], "应为", check["expected"],
                      f'(0x{check["expected_machine"]:04x})', tr("实际"), f'0x{check["machine"]:04x}')
        for warning in _warnings(report):
            print(warning)
        if not any(report["architectures"].values()):
            print("  ", tr("未找到可核对的非空文件"))
    print("未确认可能源于权限、路径或卷布局差异，不能据此判断系统可启动。")
    command = _manual_search(report)
    if command:
        print(tr("手动排查"), command, sep="  ")
    else:
        print(tr("下一步  请先核对目录归属。"))
    return 0


def _reported_conflicts(report, states):
    """Check fixed component names and recompute conflicts without opening reported paths."""
    if "architectures" not in report:
        if "architecture_conflicts" in report:
            raise ValueError
        return False
    system = report["system"]
    windows = system == "windows"
    paths = (WINDOWS["kernel"] + WINDOWS["loader"] if windows
             else MACOS["kernel"] + MACOS["launchd"])
    fields = (("kernel", *DETAILS["loader"]) if windows else (*DETAILS["kernel"], "launchd"))
    expected = {p.lower() if windows else p for p, k in zip(paths, fields) if states[k] == "present"}
    group = report["architectures"]
    if not isinstance(group, dict) or not isinstance(group.get("system"), dict):
        raise ValueError
    observed = {}
    for name, value in group["system"].items():
        key = name.lower() if windows else name
        if key not in expected or key in observed or not isinstance(value, str):
            raise ValueError
        if value != "unconfirmed":
            if windows:
                if not name.isascii() or value not in PE_MACHINES.values():
                    raise ValueError
            else:
                parts = value.split("+")
                if parts != sorted(set(parts)) or not set(parts) <= set(MACH_CPUS.values()):
                    raise ValueError
        observed[key] = value
    if set(observed) != expected:
        raise ValueError
    conflicts = _architecture_conflicts(system, observed)
    if report.get("architecture_conflicts") != conflicts:
        raise ValueError
    return bool(conflicts)


def report_cards(report, requested=None):
    """Only positive observations can select a manual card. Missing files stay unknown."""
    from script_checks import STATES, _project

    system = report["system"]
    if system not in ("windows", "macos") or requested not in (None, system):
        raise ValueError
    states = _project(report, system)
    conflicts = _reported_conflicts(report, states)
    refs = {}

    def add(key, reason):
        refs.setdefault(key, []).append(reason)

    efi = report["windows_efi"]
    if efi is not None and (not isinstance(efi, dict) or set(efi) != set(EFI)
                            or any(v not in STATES for v in efi.values())):
        raise ValueError
    if "bcd_header" in report:
        header = report["bcd_header"]
        if (not efi or header not in BCD_LABELS
                or efi["bcd"] == "unconfirmed" and header != "unconfirmed"
                or efi["bcd"] == "empty" and header not in ("truncated", "unconfirmed")):
            raise ValueError
        if system == "windows" and header not in ("unconfirmed", "consistent_header"):
            add("win.sequence" if header == "sequence_mismatch" else "win.bcd", "bcd." + header)
    if system == "windows":
        for key in EFI:
            if efi and efi[key] == "empty":
                add("win.bcd", key + ".empty")
        card, keys = "win.loader", DETAILS["loader"]
    else:
        card, keys = "mac.kernel", (*DETAILS["kernel"], "launchd")
    if conflicts:
        add(card, "architecture_conflict")
    for key in keys:
        if states[key] == "empty":
            add(card, key + ".empty")
    return refs
