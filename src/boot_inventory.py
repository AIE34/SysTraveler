"""只检查已提供的目录。引导文件存在不代表引导链完整或可启动。"""
import argparse
import json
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


def inspect_files(root, spec):
    size = make_dir_accessor(root)["file_size"]
    result = {}
    for key, paths in spec.items():
        sizes = [size(p) for p in paths]
        result[key] = ("present" if any(s for s in sizes) else
                       "empty" if 0 in sizes else "unconfirmed")
    return result


def inspect_root(root, efi=None):
    win = inspect_files(root, WINDOWS)
    mac = inspect_files(root, MACOS)
    candidates = {}
    if win["kernel"] != "unconfirmed" or win["system_hive"] != "unconfirmed":
        candidates["windows"] = win
    if mac["version_plist"] != "unconfirmed":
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
                windows_efi=inspect_files(efi, EFI) if efi is not None else None)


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
            print("  ", key, labels[state])
    print("只读检查文件大小。未确认可能源于权限、路径或卷布局差异，不能据此判断系统可启动。")
    return 0
