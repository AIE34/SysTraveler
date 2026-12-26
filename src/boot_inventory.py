"""只检查已提供的目录。引导文件存在不代表引导链完整或可启动。"""
import argparse
import json
from functools import lru_cache
from pathlib import Path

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


def inspect_files(root, spec, *, ignore_case=False):
    access = make_dir_accessor(root)
    listing = lru_cache(maxsize=32)(access["list_dir"])

    def size(path):
        direct = access["file_size"](path)
        if direct is not None or not ignore_case:
            return direct
        # 仅对固定的 Windows/EFI 路径逐级回退，避免递归扫描或猜测重名项。
        parent = ""
        for part in path.split("/"):
            candidate = f"{parent}/{part}" if parent else part
            if not access["exists"](candidate):
                names = listing(parent) or []
                matches = [n for n in names if n.isascii() and n.lower() == part.lower()]
                if len(matches) != 1:
                    return None
                candidate = f"{parent}/{matches[0]}" if parent else matches[0]
            parent = candidate
        return access["file_size"](parent)

    result = {}
    for key, paths in spec.items():
        sizes = [size(p) for p in paths]
        result[key] = _state(max((n for n in sizes if n is not None), default=None))
        # config/SYSTEM 等大小写别名表示同一个文件，不能拆成独立证据。
        if len(paths) > 1 and key in DETAILS:
            for label, value in zip(DETAILS[key], sizes, strict=True):
                result[label] = _state(value)
    return result


def inspect_root(root, efi=None):
    win = inspect_files(root, WINDOWS, ignore_case=True)
    mac = inspect_files(root, MACOS)
    candidates = {}
    if any(state != "unconfirmed" for state in win.values()):
        candidates["windows"] = win
    if any(state != "unconfirmed" for state in mac.values()):
        candidates["macos"] = mac
    if len(candidates) > 1:
        system = "ambiguous"
    elif win["kernel"] == "present" and "present" in (win["loader"], win["system_hive"]):
        system = "windows"
    elif mac["version_plist"] == "present" and "present" in (mac["kernel"], mac["launchd"]):
        system = "macos"
    else:
        system = "unknown"
    return dict(schema="syst.boot_files/1", read_only=True, authorized=False,
                system=system, candidates=candidates,
                windows_efi=inspect_files(efi, EFI, ignore_case=True) if efi is not None else None)


def main(argv):
    parser = argparse.ArgumentParser(prog="syst boot-files", description="只读检查 Windows / macOS 目录中的系统文件标识")
    parser.add_argument("root", type=Path, help="已挂载的系统根目录或副本")
    parser.add_argument("--efi", type=Path, help="单独提供 Windows EFI 分区根目录")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    for path in (args.root, args.efi):
        if path is not None and (not path.is_dir() or path.is_symlink()
                                 or getattr(path.lstat(), "st_file_attributes", 0) & 0x400):
            parser.error("需要可访问的真实目录，请勿使用链接或重解析点")
    report = inspect_root(args.root, args.efi)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    names = {"unknown": "证据不足", "ambiguous": "同时存在多种系统标识",
             "windows": "Windows", "macos": "macOS"}
    labels = {"present": "非空", "empty": "空文件，需核实", "unconfirmed": "未确认"}
    print("系统标识  " + names[report["system"]])
    groups = dict(report["candidates"])
    if report["windows_efi"] is not None:
        groups["Windows EFI"] = report["windows_efi"]
    for name, rows in groups.items():
        print(names.get(name, name))
        for key, state in rows.items():
            if key in DETAILS and all(part in rows for part in DETAILS[key]):
                continue
            print("  ", key, labels[state])
    print("只读检查文件大小。未确认可能源于权限、路径或卷布局差异，不能据此判断系统可启动。")
    if report["system"] == "ambiguous":
        print("下一步  请先核对目录归属。")
    elif "windows" in groups or (not groups.get("macos") and report["windows_efi"] is not None):
        print("手动排查  syst search --system windows BCD")
    elif "macos" in groups:
        print("手动排查  syst search --system macos APFS")
    return 0
