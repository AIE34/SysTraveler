"""采集救援机的硬件和运行环境，主动联网检查需要显式指定目标。"""
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
from pathlib import Path


# 只读目标与主机保持同样的优先级。各访问器独立拒绝链接，不拼接两份文件。
RELEASE_MARKERS = ("etc/os-release", "usr/lib/os-release")


def read(path):
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return ""


def release(data):
    """只解析发行版标识字段，不把 os-release 当作脚本执行。"""
    fields = {}
    for line in data.splitlines():
        key, _, value = line.partition("=")
        if key in ("ID", "NAME", "VERSION_ID", "PRETTY_NAME", "ARCHITECTURE"):
            try:
                fields[key] = " ".join(shlex.split(value, comments=False))[:160]
            except ValueError:
                continue
    if not re.fullmatch(r"[a-zA-Z0-9._-]+", fields.get("ID", "")):
        return None
    name = fields.get("PRETTY_NAME") or fields.get("NAME")
    if not name:
        return None
    info = {"id": fields["ID"], "name": name, "version": fields.get("VERSION_ID", "")}
    if fields.get("ARCHITECTURE"):
        info["arch"] = fields["ARCHITECTURE"]
    return info


def network():
    interfaces = []
    for dev in sorted(Path("/sys/class/net").glob("*")):
        if dev.name != "lo" and read(dev / "operstate") == "up":
            interfaces.append(dev.name)
    routes = []
    for line in read("/proc/net/route").splitlines()[1:]:
        row = line.split()
        if len(row) >= 8 and row[1] == row[7] == "00000000" and int(row[3], 16) & 1:
            routes.append(row[0])
    for line in read("/proc/net/ipv6_route").splitlines():
        row = line.split()
        if len(row) >= 10 and row[:2] == ["0" * 32, "00"] and int(row[8], 16) & 1:
            routes.append(row[-1])
    return {"up": interfaces, "default_routes": sorted(set(routes)), "internet": "untested"}


def check_tls(host,port=443):
    """对指定主机进行一次 TLS 握手，结果仅代表此目标的连通情况。"""
    import socket
    import ssl
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
        raise ValueError("请输入主机名，不含协议、路径和端口")
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=4) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return host + " · TLS 握手成功"
    except OSError as exc:
        return host + " · TLS 未通过 · " + str(exc)


def windows_graphics():
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
        "$ErrorActionPreference='Stop';"
        "$cards=@(Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion);"
        "ConvertTo-Json -InputObject $cards -Compress"
    )
    result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                            check=True, capture_output=True, timeout=10)
    return [{"name": card["Name"], "driver": card["DriverVersion"]}
            for card in json.loads(result.stdout)]


def nvidia_vram():
    """仅在存在 NVIDIA 设备且驱动已提供工具时读取只读显存信息。"""
    exe = shutil.which("nvidia-smi")
    if not exe or os.name == "nt":
        return []
    try:
        result = subprocess.run(
            [exe, "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=3, check=True,
        )
        rows = []
        for line in result.stdout.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) == 3 and parts[1].isdecimal():
                rows.append({"name": parts[0], "vram_mib": int(parts[1]), "driver": parts[2]})
        return rows
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def graphics():
    """区分当前系统可见的显示设备与实际驱动，虚拟显卡不能代表宿主机算力。"""
    devices = []
    has_nvidia = False
    for dev in sorted(Path("/sys/bus/pci/devices").glob("*")):
        if not read(dev / "class").startswith("0x03"):
            continue
        vendor = read(dev / "vendor")
        brand = {"0x10de": "NVIDIA", "0x1002": "AMD", "0x8086": "Intel",
                 "0x15ad": "VMware"}.get(vendor, vendor)
        if vendor == "0x10de":
            has_nvidia = True
        driver = dev / "driver"
        device = read(dev / "device")
        name = "VMware SVGA II（虚拟显卡）" if (vendor, device) == ("0x15ad", "0x0405") else ""
        item = {"vendor": brand, "device": device, "name": name,
                "driver": driver.resolve().name if driver.exists() else "",
                "virtual": (vendor, device) == ("0x15ad", "0x0405")}
        vram = read(dev / "mem_info_vram_total")
        if vram.isdecimal() and int(vram) > 0:
            item["vram_mib"] = int(vram) // (1024 * 1024)
        devices.append(item)
    if has_nvidia:
        nv_rows = nvidia_vram()
        nv_idx = 0
        for item in devices:
            if item["vendor"] == "NVIDIA" and nv_idx < len(nv_rows):
                item["name"] = nv_rows[nv_idx]["name"]
                item["vram_mib"] = nv_rows[nv_idx]["vram_mib"]
                item["driver"] = item["driver"] or nv_rows[nv_idx]["driver"]
                nv_idx += 1
    return devices


def system_release():
    return release(read("/etc/os-release")) or release(read("/usr/lib/os-release"))


def local_identity():
    """仅在本机采集时绑定平台。离线目标必须使用目标自身标识。"""
    info = system_release() or {}
    return dict(info, arch=platform.machine(), id=info.get("id") or platform.system().lower())


def sense():
    cpu = read("/proc/cpuinfo").split("\n\n")[0]
    info = {k.strip(): v.strip() for k, _, v in (s.partition(":") for s in cpu.splitlines())}
    mem = {k: int(v) * 1024 for k, v in re.findall(
        r"^(MemTotal|MemAvailable):\s+(\d+)", read("/proc/meminfo"), re.M)}
    dmi = Path("/sys/class/dmi/id")
    flags = info.get("flags", "").split()
    return {
        "os": system_release(),
        "kernel": platform.release(), "architecture": platform.machine(),
        "board": " ".join(filter(None, [read(dmi / "board_vendor") or read(dmi / "sys_vendor"),
                                         read(dmi / "board_name") or read(dmi / "product_name")])),
        "product": read(dmi / "product_name"),
        "firmware": "UEFI" if Path("/sys/firmware/efi").exists() else "未检测到 EFI",
        "cpu": info.get("model name", platform.processor()),
        "threads": os.cpu_count(), "features": [f for f in ("avx", "avx2", "avx512f") if f in flags],
        "memory": mem, "gpu": graphics(), "network": network(),
    }
