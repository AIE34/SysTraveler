"""提供 QEMU UEFI OVMF（独立变量副本）与 SeaBIOS 隔离启动封装，严格分级启动证据。"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

from simulation import IMAGE, LIMIT, QEMU, Monitor, accelerator, command

# 常见 Linux 发行版 OVMF 只读代码与变量模板路径
OVMF_CODE_CANDIDATES = (
    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/qemu/OVMF_CODE.fd",
)
OVMF_VARS_CANDIDATES = (
    "/usr/share/edk2/ovmf/OVMF_VARS.fd",
    "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS.fd",
    "/usr/share/qemu/OVMF_VARS.fd",
)

# 启动证据分级顺序（仅用于说明，不代表任意高级别自动满足目标挂载要求）
EVIDENCE_LEVELS = (
    "unavailable",
    "process_only",
    "kernel_only",
    "emergency",
    "login_only",
    "boot_mounted",
    "esp_mounted",
)


@dataclass(frozen=True)
class BootEvidence:
    """隔离启动验证结果，明确区分进程存活、登录提示与实际挂载证据。"""
    level: str
    passed: bool
    process_started: bool
    login_seen: bool
    esp_mounted: bool
    boot_mounted: bool
    emergency_seen: bool
    firmware: str
    summary: str
    details: tuple = ()

    def to_dict(self):
        data = asdict(self)
        data["details"] = list(self.details)
        return data


def _check_regular_no_symlink(path_value, label):
    """校验路径及每一级父目录均为非链接，且目标为单硬链接普通文件。"""
    text = str(path_value)
    if not text or "\x00" in text:
        raise ValueError(f"{label}路径无效")
    path = Path(text)
    if not path.is_absolute():
        path = path.absolute()
    if any(part == ".." for part in path.parts):
        raise ValueError(f"{label}路径不允许包含上级穿越组件")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"{label}路径包含符号链接或重解析点: {current}")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"{label}不是普通文件: {path}")
    if info.st_nlink != 1:
        raise ValueError(f"{label}拒绝多重硬链接文件: {path}")
    return path


def _check_dir_no_symlink(path_value, label):
    """校验目录及每一级父目录均为非链接，且目标为普通目录。"""
    text = str(path_value)
    if not text or "\x00" in text:
        raise ValueError(f"{label}路径无效")
    path = Path(text)
    if not path.is_absolute():
        path = path.absolute()
    if any(part == ".." for part in path.parts):
        raise ValueError(f"{label}路径不允许包含上级穿越组件")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"{label}路径包含符号链接或重解析点: {current}")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"{label}不是普通目录: {path}")
    return path


def _sha256_file(path):
    """流式只读计算文件 SHA-256。"""
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def find_ovmf(code_path=None, vars_path=None):
    """定位只读 OVMF 代码与变量模板；显式指定时强制执行非链接普通文件与非空校验。"""
    if code_path:
        code_str = str(code_path)
        if any(ch in code_str for ch in (",", "\x00", "\r", "\n")):
            raise ValueError("OVMF_CODE 路径包含非法控制字符或逗号")
        code = _check_regular_no_symlink(code_path, "OVMF_CODE")
        if code.stat().st_size <= 0:
            raise ValueError("OVMF_CODE 固件文件为空")
    else:
        code = None
        for candidate in OVMF_CODE_CANDIDATES:
            p = Path(candidate)
            if p.exists() and not p.is_symlink():
                try:
                    found = _check_regular_no_symlink(p, "OVMF_CODE")
                    if found.stat().st_size > 0:
                        code = found
                        break
                except (OSError, ValueError):
                    continue
        if code is None:
            raise FileNotFoundError("未找到可用的 OVMF_CODE 固件模板")

    if vars_path:
        vars_tpl = _check_regular_no_symlink(vars_path, "OVMF_VARS")
        if vars_tpl.stat().st_size <= 0:
            raise ValueError("OVMF_VARS 变量模板文件为空")
    else:
        vars_tpl = None
        for candidate in OVMF_VARS_CANDIDATES:
            p = Path(candidate)
            if p.exists() and not p.is_symlink():
                try:
                    found = _check_regular_no_symlink(p, "OVMF_VARS")
                    if found.stat().st_size > 0:
                        vars_tpl = found
                        break
                except (OSError, ValueError):
                    continue
        if vars_tpl is None:
            raise FileNotFoundError("未找到可用的 OVMF_VARS 变量模板")
    if code == vars_tpl:
        raise ValueError("OVMF_CODE 与 OVMF_VARS 不能指向同一文件")
    return {"code": code, "vars": vars_tpl}


@contextmanager
def prepare_vars_copy(vars_template, workdir):
    """从只读 OVMF 变量模板创建独立私有副本，绝不直接写入宿主机模板。"""
    tpl = _check_regular_no_symlink(vars_template, "OVMF_VARS")
    base = _check_dir_no_symlink(workdir, "变量副本工作目录")
    tpl_hash = _sha256_file(tpl)
    with tempfile.TemporaryDirectory(dir=base, prefix="ovmf-vars-") as tmp_dir:
        dest = Path(tmp_dir) / "OVMF_VARS.fd"
        with tpl.open("rb") as src, dest.open("wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        if _sha256_file(dest) != tpl_hash:
            raise ValueError("OVMF 变量副本摘要校验失败")
        yield dest


def _same_path(left, right):
    return os.path.normcase(str(Path(left).resolve(strict=False))) == os.path.normcase(str(Path(right).resolve(strict=False)))


def _parse_qcow2_header(disk_path):
    """解析 QCOW2 文件头中的版本、虚拟大小与 backing 路径，拒绝损坏或越界字段。"""
    path = _check_regular_no_symlink(disk_path, "QCOW2 镜像")
    info = path.lstat()
    if info.st_size < 72:
        raise ValueError("QCOW2 镜像文件过小或已损坏")
    with path.open("rb") as stream:
        header = stream.read(72)
    magic, version, backing_offset, backing_size, _cluster_bits, virtual_size = struct.unpack(">4sIQIIQ", header[:32])
    if magic != b"QFI\xfb" or version not in (2, 3):
        raise ValueError("基础镜像不是合法的 QCOW2 镜像")
    if virtual_size < 512:
        raise ValueError("QCOW2 虚拟大小异常，拒绝创建隔离上层")
    backing_text = None
    if backing_size > 0:
        if backing_size > 4096 or backing_offset < 72 or backing_offset + backing_size > info.st_size:
            raise ValueError("QCOW2 backing 头字段越界或损坏")
        with path.open("rb") as stream:
            stream.seek(backing_offset)
            raw_backing = stream.read(backing_size)
        try:
            backing_text = raw_backing.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("QCOW2 backing 路径编码非法") from exc
        if not backing_text or "\x00" in backing_text or "\r" in backing_text or "\n" in backing_text:
            raise ValueError("QCOW2 backing 路径包含非法控制字符")
    return {"version": version, "virtual_size": virtual_size, "backing": backing_text}


def inspect_image_for_boot(disk_path, base_format, *, backing_path=None):
    """核验待启动镜像的虚拟大小与 backing 绑定，禁止用 qcow2 文件 stat 大小创建上层。"""
    if base_format not in ("raw", "qcow2"):
        raise ValueError("不支持的基础镜像格式，仅支持 raw 或 qcow2")
    disk = _check_regular_no_symlink(disk_path, "镜像")
    if base_format == "raw":
        if backing_path is not None:
            raise ValueError("raw 基础镜像不允许额外绑定 backing 路径")
        size = disk.stat().st_size
        if size < 512:
            raise ValueError("raw 镜像过小或为空")
        return {"virtual_size": size, "backing": None}

    header = _parse_qcow2_header(disk)
    virtual_size = header["virtual_size"]
    resolved_backing = None
    if header["backing"] is not None:
        raw_backing = Path(header["backing"])
        if not raw_backing.is_absolute():
            raw_backing = disk.parent / raw_backing
        resolved_backing = _check_regular_no_symlink(raw_backing, "QCOW2 backing 源镜像")
        if backing_path is None:
            raise ValueError("QCOW2 镜像包含外部 backing，必须显式绑定已核验的只读 backing_path")
        expected_backing = _check_regular_no_symlink(backing_path, "期望 backing 源镜像")
        if not _same_path(resolved_backing, expected_backing):
            raise ValueError("QCOW2 backing 路径与期望源镜像不一致，禁止 QEMU 重开未知 backing")
    elif backing_path is not None:
        raise ValueError("QCOW2 镜像头部无 backing，拒绝强行绑定外部 backing")

    if Path(IMAGE).is_file():
        import json as _json
        res = subprocess.run(
            [IMAGE, "info", "--output=json", str(disk)],
            capture_output=True, timeout=15, check=False,
        )
        if res.returncode != 0:
            raise ValueError("qemu-img info 无法核验 QCOW2 镜像虚拟大小与 backing")
        try:
            meta = _json.loads(res.stdout.decode("utf-8"))
        except (UnicodeDecodeError, _json.JSONDecodeError) as exc:
            raise ValueError("qemu-img info 输出无法解析") from exc
        if meta.get("format") != "qcow2":
            raise ValueError("基础镜像实际格式不是 qcow2")
        info_vsize = meta.get("virtual-size")
        if not isinstance(info_vsize, int) or info_vsize < 512:
            raise ValueError("qemu-img info 返回的 virtual-size 无效")
        if info_vsize != virtual_size:
            raise ValueError("qemu-img info virtual-size 与 QCOW2 头部不一致")
        if resolved_backing is not None:
            if meta.get("backing-filename-format") not in (None, "raw"):
                raise ValueError("QCOW2 backing 格式必须为 raw")
            reported = meta.get("full-backing-filename") or meta.get("backing-filename")
            if not reported:
                raise ValueError("qemu-img info 未报告 backing 源镜像")
            rep_path = Path(reported)
            if not rep_path.is_absolute():
                rep_path = disk.parent / rep_path
            if not _same_path(_check_regular_no_symlink(rep_path, "QCOW2 backing 源镜像"), resolved_backing):
                raise ValueError("qemu-img info 报告的 backing 路径与绑定源镜像不一致")
    return {"virtual_size": virtual_size, "backing": resolved_backing}


def build_boot_command(base_fd, overlay_fd, accel, *, firmware="bios",
                       ovmf_code=None, ovmf_vars_fd=None, qemu_bin=None,
                       base_format="raw", backing_fd=None):
    """构造无网卡、只读基础盘（支持 raw/qcow2 及显式只读 backing fdset）、临时 QCOW2 写层的 QEMU 隔离启动命令。"""
    if firmware not in ("bios", "uefi"):
        raise ValueError("不支持的固件模式，仅支持 bios 或 uefi")
    if base_format not in ("raw", "qcow2"):
        raise ValueError("不支持的基础镜像格式，仅支持 raw 或 qcow2")
    if backing_fd is not None and base_format != "qcow2":
        raise ValueError("仅 qcow2 基础镜像支持绑定只读 backing 句柄")
    binary = qemu_bin or QEMU or "qemu-system-x86_64"
    if backing_fd is not None:
        base_node = "driver=qcow2,file=source,backing=raw_base,node-name=base,read-only=on"
    else:
        base_node = f"driver={base_format},file=source,node-name=base,read-only=on"
    if firmware == "bios":
        # 复用 simulation.command 并允许测试传入 qemu_bin、基础镜像格式与显式只读 backing fdset
        args = list(command(base_fd, overlay_fd, accel, block=False))
        args[0] = binary
        if backing_fd is not None:
            raw_node = "driver=raw,file=source,node-name=base,read-only=on"
            idx = args.index(raw_node)
            args[idx] = base_node
            fd_idx = args.index("-blockdev")
            args[fd_idx:fd_idx] = [
                "-add-fd", f"fd={backing_fd},set=4",
                "-blockdev", "driver=file,filename=/dev/fdset/4,node-name=raw_source,read-only=on",
                "-blockdev", "driver=raw,file=raw_source,node-name=raw_base,read-only=on",
            ]
        elif base_format != "raw":
            raw_node = "driver=raw,file=source,node-name=base,read-only=on"
            args = [base_node if item == raw_node else item for item in args]
        verify_isolation(args, firmware="bios", base_format=base_format,
                         require_backing=backing_fd is not None)
        return args

    if not ovmf_code:
        raise ValueError("UEFI 模式必须提供 OVMF_CODE 只读固件路径")
    ovmf_code_str = str(ovmf_code)
    if any(ch in ovmf_code_str for ch in (",", "\x00", "\r", "\n")):
        raise ValueError("OVMF_CODE 路径包含非法控制字符或逗号")
    if ".." in Path(ovmf_code_str).parts:
        raise ValueError("OVMF_CODE 路径不允许包含上级穿越组件")
    if ovmf_vars_fd is None:
        raise ValueError("UEFI 模式必须提供独立 OVMF_VARS 变量副本句柄")
    args = [
        binary, "-machine", "q35", "-accel", accel, "-m", "1024", "-smp", "1",
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
        "-nic", "none", "-monitor", "none", "-qmp", "stdio",
        "-chardev", "ringbuf,id=boot,size=65536", "-serial", "chardev:boot",
        "-add-fd", f"fd={base_fd},set=1",
        "-add-fd", f"fd={overlay_fd},set=2",
        "-add-fd", f"fd={ovmf_vars_fd},set=3",
    ]
    if backing_fd is not None:
        args.extend(["-add-fd", f"fd={backing_fd},set=4"])
    args.extend([
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code_str}",
        "-drive", "if=pflash,format=raw,file=/dev/fdset/3",
    ])
    if backing_fd is not None:
        args.extend([
            "-blockdev", "driver=file,filename=/dev/fdset/4,node-name=raw_source,read-only=on",
            "-blockdev", "driver=raw,file=raw_source,node-name=raw_base,read-only=on",
        ])
    args.extend([
        "-blockdev", "driver=file,filename=/dev/fdset/1,node-name=source,read-only=on",
        "-blockdev", base_node,
        "-blockdev", "driver=file,filename=/dev/fdset/2,node-name=delta",
        "-blockdev", "driver=qcow2,file=delta,backing=base,node-name=trial",
        "-device", "virtio-blk-pci,drive=trial,id=system,bootindex=1",
    ])
    verify_isolation(args, firmware="uefi", base_format=base_format,
                     require_backing=backing_fd is not None)
    return args


def verify_isolation(args, *, firmware="bios", base_format=None, require_backing=False):
    """静态核验 QEMU 启动参数，确保不暴露宿主盘与网络，并核对基础镜像格式与 backing 绑定。"""
    if not isinstance(args, (list, tuple)) or not args:
        raise ValueError("QEMU 启动参数为空")
    str_args = [str(x) for x in args]
    joined = " ".join(str_args)
    if "-nic none" not in joined:
        raise ValueError("隔离校验失败：缺少 -nic none")
    forbidden = ("-netdev", "virtio-net", "e1000", "rtl8139", "vhost-net",
                 "-smb", "hostfwd", "-device nvme", "-device usb-host", "-hdb", "-hda",
                 "-hdc", "-hdd", "-cdrom", "-fda", "-fdb")
    for token in forbidden:
        if token in joined:
            raise ValueError(f"隔离校验失败：检测到禁止参数 {token}")
    for arg in str_args:
        if arg == "-net" or (arg.startswith("-net") and arg != "-netdev"):
            raise ValueError(f"隔离校验失败：检测到禁止网络参数 {arg}")
    required_flags = ("-sandbox", "-nodefaults", "-no-user-config", "-no-reboot")
    for flag in required_flags:
        if flag not in str_args:
            raise ValueError(f"隔离校验失败：缺少 {flag}")
    if "-display none" not in joined:
        raise ValueError("隔离校验失败：缺少 -display none")
    if "-monitor none" not in joined:
        raise ValueError("隔离校验失败：缺少 -monitor none")
    if "driver=file,filename=/dev/fdset/1,node-name=source,read-only=on" not in str_args:
        raise ValueError("隔离校验失败：基础盘必须为只读 fdset")
    if "driver=file,filename=/dev/fdset/2,node-name=delta" not in str_args:
        raise ValueError("隔离校验失败：临时写层必须为 fdset 2")
    bound_base_node = "driver=qcow2,file=source,backing=raw_base,node-name=base,read-only=on"
    unbound_qcow2_node = "driver=qcow2,file=source,node-name=base,read-only=on"
    raw_base_node = "driver=raw,file=source,node-name=base,read-only=on"
    if base_format == "raw":
        allowed_base_nodes = (raw_base_node,)
    elif base_format == "qcow2":
        allowed_base_nodes = (bound_base_node,) if require_backing else (bound_base_node, unbound_qcow2_node)
    else:
        allowed_base_nodes = (raw_base_node, bound_base_node) if require_backing else (
            raw_base_node, bound_base_node, unbound_qcow2_node
        )
    if not any(node in str_args for node in allowed_base_nodes):
        raise ValueError("隔离校验失败：基础盘节点格式不匹配、未设置只读或缺少受控 backing 绑定")
    if bound_base_node in str_args or require_backing:
        if ("driver=file,filename=/dev/fdset/4,node-name=raw_source,read-only=on" not in str_args
                or "driver=raw,file=raw_source,node-name=raw_base,read-only=on" not in str_args):
            raise ValueError("隔离校验失败：QCOW2 backing 必须通过只读 fdset 4 显式绑定，禁止 QEMU 自行打开")
    if "driver=qcow2,file=delta,backing=base,node-name=trial" not in str_args:
        raise ValueError("隔离校验失败：临时写层必须基于只读 base 节点")
    # 核对机型参数：BIOS 为 pc，UEFI 为 q35
    machine_vals = [str_args[i + 1] for i, a in enumerate(str_args) if a == "-machine" and i + 1 < len(str_args)]
    expected_machine = "q35" if firmware == "uefi" else "pc"
    if machine_vals != [expected_machine]:
        raise ValueError(f"隔离校验失败：{firmware.upper()} 模式必须使用 -machine {expected_machine}")
    # 校验所有 -device 参数，仅允许预期的 virtio 系统盘
    for idx, arg in enumerate(str_args):
        if arg == "-device":
            if idx + 1 >= len(str_args) or str_args[idx + 1] != "virtio-blk-pci,drive=trial,id=system,bootindex=1":
                raise ValueError("隔离校验失败：检测到非预期的 -device 设备透传参数")
    # 校验所有 -drive 参数：BIOS 不应挂载额外 drive，UEFI 仅允许只读 OVMF_CODE 与独立 fdset OVMF_VARS
    drive_values = [str_args[i + 1] for i, a in enumerate(str_args) if a == "-drive" and i + 1 < len(str_args)]
    if firmware == "bios":
        if drive_values:
            raise ValueError("隔离校验失败：BIOS 模式不允许附加 -drive 参数")
    elif firmware == "uefi":
        if len(drive_values) != 2:
            raise ValueError("隔离校验失败：UEFI 模式仅允许一对只读 OVMF_CODE 与独立 OVMF_VARS pflash")
        code_drives = [d for d in drive_values if d.startswith("if=pflash,format=raw,readonly=on,file=")]
        vars_drives = [d for d in drive_values if d == "if=pflash,format=raw,file=/dev/fdset/3"]
        if len(code_drives) != 1 or len(vars_drives) != 1:
            raise ValueError("隔离校验失败：UEFI OVMF_CODE 必须只读挂载且 OVMF_VARS 必须使用独立副本 fdset")
        code_tail = code_drives[0].split("readonly=on,file=", 1)[1]
        if (not code_tail or any(ch in code_tail for ch in (",", "\x00", "\r", "\n"))
                or ".." in Path(code_tail).parts):
            raise ValueError("隔离校验失败：UEFI OVMF_CODE 参数异常")
    return True


def _strip_ansi(raw):
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw or "")
    return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", text)


def _match_mount_line(text, mount_point, expected_uuid, expected_fs):
    """核对串口日志中是否存在指定挂载点、文件系统与精确 UUID 的实际挂载证据。

    严格排除 /etc/fstab 配置回显、blkid 文本、注释行、失败行与子串 UUID 碰撞。
    """
    if not expected_uuid:
        return False
    mp = rf"(?<![/\w.-]){re.escape(mount_point)}(?![/\w.-])"
    uid = rf"(?<![A-Za-z0-9-]){re.escape(expected_uuid)}(?![A-Za-z0-9-])"
    fs = rf"\b{re.escape(expected_fs)}\b"
    negative = (
        "failed", "fail", "error", "dependency failed", "cannot", "can't",
        "not found", "timed out", "timeout", "unable", "refused", "denied",
        "skipped", "unmount", "umount", "not mounted", "could not",
        "fstab", "blkid",
    )
    # 仅认可两类真实挂载输出：
    # 1) 结构化 findmnt/挂载探针行：<mount_point> <uuid> <fs> ...
    # 2) systemd 挂载完成行：[OK] Mounted ... <mount_point> ... <uuid>
    patterns = (
        rf"^\s*{mp}\s+{uid}\s+{fs}(?:\s|$)",
        rf"^\s*(?:\[\s*OK\s*\]\s*)?(?:systemd\[\d+\]:\s*)?Mounted\s+.*{mp}.*{uid}",
    )
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # 直接排除 fstab 配置行（UUID=... / PARTUUID=... / LABEL=... 开头）
        if re.match(r"^(?:UUID|PARTUUID|LABEL)=", stripped, re.I):
            continue
        # 排除 shell 命令回显（cat/echo/grep）
        if re.match(r"^(?:cat|echo|grep|sed|awk)\b", stripped, re.I):
            continue
        low = stripped.lower()
        if any(marker in low for marker in negative):
            continue
        if any(re.search(pat, stripped, re.I) for pat in patterns):
            return True
    return False


def classify_boot_log(raw_log, *, process_started=True, expected_esp_uuid=None,
                      expected_boot_uuid=None, firmware="bios"):
    """严格区分仅启动进程、内核加载、紧急模式、仅登录提示与实际挂载证据。"""
    if not process_started:
        return BootEvidence(
            level="unavailable",
            passed=False,
            process_started=False,
            login_seen=False,
            esp_mounted=False,
            boot_mounted=False,
            emergency_seen=False,
            firmware=firmware,
            summary="未启动隔离验证进程",
        )
    text = _strip_ansi(raw_log)
    low_text = text.lower()
    emergency_markers = (
        "emergency mode",
        "dependency failed for /boot/efi",
        "dependency failed for /boot",
        "kernel panic",
    )
    emergency_seen = any(m in low_text for m in emergency_markers)
    kernel_seen = "Linux version " in text or "systemd[1]" in text
    login_seen = False
    for line in text.splitlines():
        if re.search(r"(?:^|\s)login:\s*$", line):
            low_line = line.lower()
            if any(bad in low_line for bad in ("failed", "failure", "incorrect", "invalid", "denied", "error")):
                continue
            login_seen = True
            break
    esp_mounted = _match_mount_line(text, "/boot/efi", expected_esp_uuid, "vfat")
    boot_mounted = _match_mount_line(text, "/boot", expected_boot_uuid, "ext4")
    details = []
    if kernel_seen:
        details.append("已见内核或 systemd 输出")
    if login_seen:
        details.append("已见串口登录提示")
    if esp_mounted:
        details.append(f"已见 ESP /boot/efi 挂载证据（{expected_esp_uuid}）")
    if boot_mounted:
        details.append(f"已见 /boot 挂载证据（{expected_boot_uuid}）")
    if emergency_seen:
        details.append("已见紧急模式或启动依赖失败")

    if emergency_seen:
        return BootEvidence("emergency", False, True, login_seen, esp_mounted, boot_mounted,
                            True, firmware, "进入紧急模式或挂载依赖失败", tuple(details))
    if expected_esp_uuid and expected_boot_uuid:
        if login_seen and esp_mounted and boot_mounted:
            return BootEvidence("esp_mounted", True, True, True, True, True,
                                False, firmware, "已确认登录提示且 ESP /boot/efi 与 /boot 均实际挂载", tuple(details))
        if login_seen:
            missing = []
            if not esp_mounted:
                missing.append("ESP /boot/efi")
            if not boot_mounted:
                missing.append("/boot")
            return BootEvidence("login_only", False, True, True, esp_mounted, boot_mounted,
                                False, firmware, f"仅确认登录提示，缺少实际挂载证据：{', '.join(missing)}", tuple(details))
    elif expected_esp_uuid:
        if login_seen and esp_mounted:
            return BootEvidence("esp_mounted", True, True, True, True, boot_mounted,
                                False, firmware, "已确认登录提示且 ESP /boot/efi 实际挂载", tuple(details))
        if login_seen:
            return BootEvidence("login_only", False, True, True, False, boot_mounted,
                                False, firmware, "仅确认登录提示，未取得 ESP /boot/efi 挂载证据", tuple(details))
    elif expected_boot_uuid:
        if login_seen and boot_mounted:
            return BootEvidence("boot_mounted", True, True, True, esp_mounted, True,
                                False, firmware, "已确认登录提示且 /boot 实际挂载", tuple(details))
        if login_seen:
            return BootEvidence("login_only", False, True, True, esp_mounted, False,
                                False, firmware, "仅确认登录提示，未取得 /boot 挂载证据", tuple(details))
    else:
        if login_seen:
            details.append("未指定目标 ESP/boot UUID，无法验证挂载")
            return BootEvidence("login_only", False, True, True, False, False,
                                False, firmware, "仅确认登录提示（缺少目标挂载 UUID，无法判定挂载通过）", tuple(details))

    if kernel_seen:
        return BootEvidence("kernel_only", False, True, False, esp_mounted, boot_mounted,
                            False, firmware, "仅加载内核或进入初始化，未见登录与挂载证据", tuple(details))
    return BootEvidence("process_only", False, True, False, False, False,
                        False, firmware, "仅启动 QEMU 进程，未取得登录或挂载证据", tuple(details))


def _check_runtime_env(firmware, *, ovmf_code=None, ovmf_vars=None):
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise RuntimeError("QEMU 隔离启动需要 x86_64 Linux 环境")
    if not Path("/usr/bin/setpriv").is_file():
        raise RuntimeError("缺少 /usr/bin/setpriv")
    if not QEMU or not Path(IMAGE).is_file():
        raise RuntimeError("缺少 QEMU 或 qemu-img")
    if firmware == "uefi":
        return find_ovmf(ovmf_code, ovmf_vars)
    return None


@contextmanager
def _temp_qcow2_overlay(workdir, size):
    """在指定临时目录创建 QCOW2 写层，退出后自动销毁。"""
    with tempfile.TemporaryDirectory(dir=workdir, prefix="syst-overlay-") as directory:
        path = Path(directory) / "trial.qcow2"
        subprocess.run([IMAGE, "create", "-q", "-f", "qcow2", str(path), str(size)],
                       timeout=10, check=True)
        with path.open("r+b") as stream:
            path.unlink()
            yield stream.fileno()


def run_isolated_boot(disk_path, *, firmware="bios", expected_esp_uuid=None,
                      expected_boot_uuid=None, ovmf_code=None, ovmf_vars=None,
                      workdir=None, timeout=180, base_format="raw", backing_path=None,
                      runner=None):
    """执行隔离启动验证。对 qcow2 使用核验后的虚拟大小并显式绑定只读 backing，严禁 QEMU 自行打开未知 backing。"""
    if firmware not in ("bios", "uefi"):
        raise ValueError("不支持的固件模式")
    if base_format not in ("raw", "qcow2"):
        raise ValueError("不支持的基础镜像格式，仅支持 raw 或 qcow2")
    disk = _check_regular_no_symlink(disk_path, "镜像")
    if workdir is not None:
        _check_dir_no_symlink(workdir, "启动工作目录")
    if runner is not None:
        return runner(
            disk=disk,
            base_format=base_format,
            backing_path=backing_path,
            firmware=firmware,
            expected_esp_uuid=expected_esp_uuid,
            expected_boot_uuid=expected_boot_uuid,
            ovmf_code=ovmf_code,
            ovmf_vars=ovmf_vars,
            workdir=workdir,
            timeout=timeout,
        )

    ovmf = _check_runtime_env(firmware, ovmf_code=ovmf_code, ovmf_vars=ovmf_vars)
    image_meta = inspect_image_for_boot(disk, base_format, backing_path=backing_path)
    accel = accelerator()
    import base64
    from contextlib import nullcontext
    import resource
    from pwd import getpwnam
    account = getpwnam("nobody")
    groups = []
    if accel == "kvm":
        from grp import getgrnam
        groups.append(getgrnam("kvm").gr_gid)

    base_dir = Path(workdir) if workdir else Path("/var/tmp")
    size = image_meta["virtual_size"]
    resolved_backing = image_meta["backing"]
    backing_ctx = resolved_backing.open("rb") if resolved_backing is not None else nullcontext(None)
    with disk.open("rb") as base_stream, backing_ctx as backing_stream, \
            _temp_qcow2_overlay(base_dir, size) as overlay_fd:
        backing_fd = backing_stream.fileno() if backing_stream is not None else None
        extra_fds = (backing_fd,) if backing_fd is not None else ()
        if firmware == "uefi":
            with prepare_vars_copy(ovmf["vars"], base_dir) as vars_copy, \
                    vars_copy.open("r+b") as vars_stream:
                cmd = build_boot_command(
                    base_stream.fileno(), overlay_fd, accel,
                    firmware="uefi", ovmf_code=str(ovmf["code"]),
                    ovmf_vars_fd=vars_stream.fileno(),
                    base_format=base_format,
                    backing_fd=backing_fd,
                )
                return _execute_qemu(
                    cmd, (base_stream.fileno(), overlay_fd, vars_stream.fileno(), *extra_fds),
                    account, groups, resource, timeout,
                    firmware, expected_esp_uuid, expected_boot_uuid, base64,
                )
        cmd = build_boot_command(
            base_stream.fileno(), overlay_fd, accel,
            firmware="bios", base_format=base_format,
            backing_fd=backing_fd,
        )
        return _execute_qemu(
            cmd, (base_stream.fileno(), overlay_fd, *extra_fds),
            account, groups, resource, timeout,
            firmware, expected_esp_uuid, expected_boot_uuid, base64,
        )


def _execute_qemu(cmd, pass_fds, account, groups, resource, timeout,
                  firmware, expected_esp_uuid, expected_boot_uuid, base64_mod):
    args = ["/usr/bin/setpriv", "--no-new-privs", "--pdeathsig", "KILL", *cmd]
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen(
            args, pass_fds=pass_fds, user=account.pw_uid, group=account.pw_gid,
            extra_groups=groups, cwd="/",
            env={"LANG": "C", "PATH": "/usr/bin:/bin"},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, bufsize=0,
        ) as proc:
            try:
                resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
                monitor = Monitor(proc)
                log = b""
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    data = monitor.query("ringbuf-read", device="boot", size=65536, format="base64")
                    log = (log + base64_mod.b64decode(data))[-262144:]
                    ev = classify_boot_log(
                        log, process_started=True,
                        expected_esp_uuid=expected_esp_uuid,
                        expected_boot_uuid=expected_boot_uuid,
                        firmware=firmware,
                    )
                    if ev.emergency_seen or ev.passed:
                        return ev
                    time.sleep(2)
                return classify_boot_log(
                    log, process_started=True,
                    expected_esp_uuid=expected_esp_uuid,
                    expected_boot_uuid=expected_boot_uuid,
                    firmware=firmware,
                )
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
