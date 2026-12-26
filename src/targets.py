"""只读定位系统目录、Windows 卷和虚拟机文件，不启动目标程序。"""
import os
import re
import stat
from pathlib import Path

from host import release
from storage import MARKERS, dev_id

IMAGES = {".vmdk", ".qcow2", ".vdi", ".vhd", ".vhdx", ".raw"}
CONFIGS = {".vmx", ".vbox"}
WIN = {"id": "windows", "name": "Windows", "version": ""}


def regular(root, relative):
    """检查目标文件路径的每一级，拒绝链接和跨挂载点访问。"""
    path = root
    device = root.stat().st_dev
    for part in relative.split("/"):
        path = path / part
        try:
            meta = path.lstat()
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            return False
        if stat.S_ISLNK(meta.st_mode) or meta.st_dev != device or getattr(
                meta, "st_file_attributes", 0) & 0x400:
            return False
    return stat.S_ISREG(meta.st_mode)


def identify(root):
    for prefix in ("Windows/System32", "WINDOWS/system32", "windows/system32"):
        if regular(root, prefix + "/ntoskrnl.exe") and any(
                regular(root, prefix + "/" + item) for item in (
                    "winload.efi", "winload.exe", "config/SYSTEM", "Config/SYSTEM", "config/system")):
            return WIN.copy()
    return _linux_identity(root)


def _linux_identity(root):
    for marker in MARKERS:
        try:
            if regular(root, marker):
                with (root / marker).open("rb") as stream:
                    info = release(stream.read(65536).decode(errors="replace"))
                if info:
                    return info
        except (FileNotFoundError, NotADirectoryError):
            continue
    return None


def vm_text(data):
    encoding = "gb18030" if re.search(
        br'(?im)^\.encoding\s*=\s*"(GBK|GB2312|GB18030|CP936)"', data[:128]) else "utf-8-sig"
    return data.decode(encoding, "replace")


def vm_info(path):
    """读取虚拟机配置中的定位线索，不据此判断客机能否启动。"""
    ext = path.suffix.lower()
    with path.open("rb") as stream:
        data = stream.read(65536 if ext in CONFIGS else 512)
    name = path.name
    if ext == ".vmx":
        text = vm_text(data)
        if not re.search(r"(?im)^\s*(config\.version|virtualHW\.version|guestOS)\s*=", text):
            raise ValueError("未识别 VMware 配置")
        label = re.search(r'(?im)^\s*displayName\s*=\s*"([^"]+)"', text)
        guest = re.search(r'(?im)^\s*guestOS\s*=\s*"([^"]+)"', text)
        name = "VMware · " + (label[1] if label else name)
        if guest:
            name += " · 配置声明 " + guest[1]
    elif ext == ".vbox":
        if b"<Machine " not in data:
            raise ValueError("未识别 VirtualBox 配置")
        name = "VirtualBox · " + name
    elif ext in IMAGES:
        signatures = {".qcow2": (b"QFI\xfb",), ".vmdk": (b"KDMV", b"COWD", b"# Disk DescriptorFile"),
                      ".vhdx": (b"vhdxfile",), ".vdi": (b"<<< ",)}
        if not data or (ext in signatures and not data.startswith(signatures[ext])):
            raise ValueError("镜像头无法确认，请选择主描述文件")
    else:
        raise ValueError("请选择系统根目录、虚拟机配置或虚拟磁盘")
    return name


def path_row(value, devices, *, boot_files=False):
    """为手选路径构造候选项。识别出镜像格式不代表已核实内部系统。"""
    inventory = None
    path = Path(value).expanduser().absolute()
    if path.is_symlink():
        raise ValueError("请指定真实路径，不使用链接")
    path = path.resolve(strict=True)
    meta = path.stat()
    if stat.S_ISDIR(meta.st_mode):
        kind = "root"
        if os.name != "nt" and path.samefile("/"):
            raise ValueError("当前救援根目录受保护")
        if boot_files:
            # 只为能力自检提供附加证据，不改变设备选择、修复或挂载的准入规则。
            from boot_inventory import inspect_root
            inventory = inspect_root(path)
            system = _linux_identity(path)
            if inventory["system"] == "ambiguous" or (system and inventory["candidates"]):
                raise ValueError("目录中有多种系统标识，请先核对卷归属")
            if inventory["system"] == "windows":
                system = WIN.copy()
            elif inventory["system"] == "macos":
                system = {"id": "macos", "name": "macOS", "version": ""}
            elif inventory["candidates"]:
                raise ValueError("启动文件证据不足，请运行 syst boot-files 核对目录")
            else:
                inventory = None
        else:
            system = identify(path)
        if not system:
            raise ValueError("目录没有可确认的系统标识")
        name = system["name"]
        status = "系统目录候选"
    elif stat.S_ISREG(meta.st_mode):
        kind = "vm" if path.suffix.lower() in CONFIGS else "image"
        name = vm_info(path)
        system = None
        status = "虚拟机配置" if kind == "vm" else "虚拟磁盘文件"
        if kind == "image" and re.search(r"-\d{6}\.vmdk$", path.name, re.I):
            status = "疑似快照差分盘"
        status += " · 内部系统未验证"
    else:
        raise ValueError("该路径不是普通文件或目录，请按编号查看设备")
    protected = False
    if kind == "root":
        if os.name == "nt":
            protected = path == Path(os.environ["SystemRoot"]).parent
        else:
            protected = any(d.get("protected") and d["device"] == dev_id(meta.st_dev)
                            and str(path) in d["mounts"] for d in devices)
    if protected:
        status = "保护 · 当前运行系统"
    elif inventory:
        protected = True
        status = "保护 · 仅核对启动文件"
    return {**({"boot_files": inventory} if inventory else {}), "path": str(path), "type": kind, "name": name, "os": system, "status": status,
            "protected": protected, "selectable": not protected, "size": meta.st_size if kind != "root" else 0,
            "identity": [meta.st_dev, meta.st_ino, meta.st_mtime_ns, meta.st_size]}


def windows_roots():
    import ctypes
    api = ctypes.windll.kernel32
    mask = api.GetLogicalDrives()
    for i in range(26):
        drive = f"{chr(65+i)}:\\"
        if mask & (1 << i) and api.GetDriveTypeW(drive) in (2, 3):
            yield Path(drive)


def known_paths(devices):
    if os.name == "nt":
        for root in windows_roots():
            yield root
            yield root / "SysTraveler/lab"
        catalog = Path(os.environ["APPDATA"]) / "VMware/inventory.vmls"
        if catalog.is_file():
            text = vm_text(catalog.read_bytes())
            for value in re.findall(r'(?im)^vmlist\d+\.config\s*=\s*"([^"]+\.vmx)"', text):
                if re.match(r"^[a-zA-Z]:[\\/]", value):
                    yield Path(value)
    else:
        for row in devices:
            if row["protected"]:
                continue
            for mount in row["mounts"]:
                if mount.startswith("/"):
                    yield Path(mount) / "Virtual Machines"
                    yield Path(mount) / "VirtualBox VMs"
                    yield Path(mount) / "var/lib/libvirt/images"
    home = Path.home()
    for base in (home / "Documents/Virtual Machines", home / "VirtualBox VMs",
                 home / "vmware", home / "VMs"):
        yield base
    if os.name != "nt":
        for base in (Path("/mnt"), Path("/media"), Path("/var/lib/libvirt/images")):
            yield base


def files_under(base, notes):
    if not base.is_dir():
        yield base
        return
    yield base
    budget = 3000
    for directory, dirs, files in os.walk(base, onerror=lambda e: notes.append(str(e))):
        here = Path(directory)
        budget -= len(dirs) + len(files) + 1
        if budget < 0:
            notes.append(f"{base} 扫描达到上限，请缩小目录")
            return
        if len(here.relative_to(base).parts) >= 5:
            dirs.clear()
        else:
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not d.endswith(".lck")
                             and not (here / d).is_symlink())
        for f in sorted(files):
            if Path(f).suffix.lower() in CONFIGS | IMAGES:
                yield here / f


def extras(devices, search):
    """合并默认搜索与指定路径的结果，和块设备清单分开返回。"""
    notes, results, seen = [], [], set()
    automatic = search is None
    bases = known_paths(devices) if automatic else [Path(s).expanduser() for s in search]
    for base in bases:
        try:
            if not base.exists() or base.is_symlink():
                if not automatic:
                    notes.append(f"目录不存在或是链接：{base}")
                continue
            paths = [base] if base == Path(base.anchor) else files_under(base, notes)
            for path in paths:
                if path in seen:
                    continue
                seen.add(path)
                try:
                    results.append(path_row(path, devices))
                except (OSError, ValueError) as error:
                    if not automatic and not path.is_dir():
                        notes.append(f"{path} · {error}")
        except OSError as exc:
            notes.append(str(exc))
    results.sort(key=lambda row: {"root": 0, "vm": 1, "image": 2}[row["type"]])
    return results, notes
