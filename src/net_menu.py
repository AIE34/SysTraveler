"""只管理救援机的 NetworkManager 设备，不修改离线系统或重置活动连接。"""
import socket
from ipaddress import ip_interface
import os
from pathlib import Path
import re
import subprocess


from host import network, read, check_tls
from preferences import load

NM = "/usr/bin/nmcli"


def query(*args):
    """机器可读字段固定英文，SSID 放在最后以保留冒号。"""
    result = subprocess.run([NM, "-t", "--escape", "no", *args], timeout=18,
                            capture_output=True, encoding="utf8", errors="replace",
                            env=dict(os.environ, LC_ALL="C.UTF-8"), check=True)
    return result.stdout.splitlines()


def devices():
    rows = []
    for line in query("-f", "DEVICE,TYPE,STATE", "device", "status"):
        parts = line.split(":")
        if len(parts) == 3 and parts[1] in ("ethernet", "wifi") and re.fullmatch(
                r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", parts[0]):
            rows.append(tuple(parts))
    return rows


def change(*args, guard=None):
    """仅在明确批准后对选中的网卡操作。由 nmcli 交互询问密码。"""
    if input("  [1] 允许修改救援机网络   [0] 取消 > ").strip() != "1":
        return
    if guard and not guard():
        print("  网络状态已变化，请刷新后再试。")
        return
    command = [NM, "--ask", "--wait", "40", *args]
    if os.geteuid():
        command = ["/usr/bin/sudo", "--"] + command
    if subprocess.call(command):
        print("  连接未完成，请检查网线、无线开关、密码和授权。")
        return
    return True


def candidates():
    """有线须有载波，无线只尝试当前可见且允许自动连接的已保存配置。"""
    wired, wireless = [], []
    for name, kind, state in devices():
        if state not in ("disconnected", "failed"):
            continue
        if kind == "ethernet":
            if read(f"/sys/class/net/{name}/carrier").strip() == "1":
                wired.append((name, ("device", "connect", name)))
            continue
        saved = query("-f", "UUID,TYPE,AUTOCONNECT", "connection", "show")
        permitted = {row.split(":")[0] for row in saved
                     if re.fullmatch(r"[0-9a-f-]{36}:(wifi|802-11-wireless):yes", row)}
        available = query("-g", "CONNECTIONS.AVAILABLE-CONNECTIONS", "device", "show", name)
        for uuid in " | ".join(available).split(" | ")[::2]:
            if uuid in permitted:
                wireless.append((name + " · 已保存 Wi-Fi " + uuid[:8],
                                 ("connection", "up", "uuid", uuid, "ifname", name)))
    return wired or wireless


def automatic(select, startup=False):
    """现有路由优先。多条可行路径交给用户选择，不猜测网关或覆盖静态配置。"""
    if network()["default_routes"]:
        if not startup:
            print("  已有默认出口，保留当前连接。可检查向量服务网络。")
        return
    plans = candidates()
    if not plans:
        if not startup:
            print("  请检查网线或手动选择 Wi-Fi。")
        elif any(kind == "wifi" for _, kind, _ in devices()):
            if select("未联网", [("选择 Wi-Fi", True)]):
                connect(select, True)
        return
    plan = plans[0] if len(plans) == 1 else select("选择网络", [(label, p) for label, p in plans])
    if not plan:
        return
    label, args = plan
    print("  未发现默认出口，尝试自动连接 " + label)
    if change(*args, guard=lambda: not network()["default_routes"] and plan in candidates()):
        if network()["default_routes"]:
            print("  已获得默认出口，外网可用性请通过连接测试确认。")
        else:
            print("  尚无默认出口，请检查地址分配或选择其他网络。")


def offer_network(select):
    """只有配置在线优先且无默认路由时才在入口建议连接，失败不阻断救援。"""
    if not Path(NM).is_file() or load()["mode"] != "online":
        return
    try:
        automatic(select, startup=True)
    except (OSError, subprocess.SubprocessError, ValueError):
        print("  暂时无法自动联网，可继续本地检查。")


def connect(select, wifi):
    kind = "wifi" if wifi else "ethernet"
    choices = [(name, name) for name, t, state in devices()
               if t == kind and state in ("disconnected", "failed", "unavailable")]
    if not choices:
        print("  无可用的空闲网卡。虚拟机通常使用宿主机的网络。")
        return
    name = choices[0][1] if len(choices) == 1 else select("选择网卡", choices)
    if not name:
        return
    if wifi:
        if query("radio", "wifi") == ["disabled"]:
            print("  无线已关闭。开启后可能自动连接已保存的网络。")
            change("radio", "wifi", "on")
            return
        networks = []
        for line in query("-f", "SIGNAL,SECURITY,SSID", "device", "wifi", "list",
                          "ifname", name, "--rescan", "yes"):
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[2].isprintable() and parts[2] and not parts[2].startswith("-"):
                signal, security, ssid = parts
                networks.append((f"{ssid} · {signal}% · {security or '开放'}", ssid))
        ssid = select("选择 Wi-Fi", networks)
        if not ssid:
            return
        args = ("device", "wifi", "connect", ssid, "ifname", name)
    else:
        args = ("device", "connect", name)
    # 选择期间可能已自动连上；不主动断开用户正在使用的连接。
    def idle():
        return any(n == name and t == kind and state in ("disconnected", "failed")
                   for n, t, state in devices())
    if not idle():
        print("  网卡已连接或尚未就绪，请检查网线或无线开关。")
        return
    change(*args, guard=idle)


def check_internet():
    """用户主动检查时分开验证解析与外网 TLS，单个站点不可达不判全网故障。"""
    for domain in ("www.openeuler.org", "www.baidu.com"):
        try:
            socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        except OSError:
            print(f"  {domain} · 域名解析失败")
            continue
        print("  域名解析正常 · " + check_tls(domain))


def addresses(name):
    """从 NetworkManager 获取接口地址，未分配时仍显示硬件与驱动。"""
    values = []
    for line in query("-g", "IP4.ADDRESS,IP6.ADDRESS", "device", "show", name):
        try:
            values.append(str(ip_interface(line)))
        except ValueError:
            continue
    return ", ".join(values) or "未分配"


def driver(name):
    """内核已经绑定的驱动，包括已编入内核的驱动。"""
    path = Path("/sys/class/net") / name / "device/driver"
    return path.resolve().name if path.is_symlink() else "未知"


def modules(alias, usb):
    """只解析本机内核已有的模块。USB 复合设备仅允许网络驱动。"""
    if not re.fullmatch(r"(pci|usb):[a-zA-Z0-9]+", alias):
        return []
    result = subprocess.run(["/usr/sbin/modprobe", "-R", alias], capture_output=True,
                            text=True, timeout=5)
    names = []
    for name in result.stdout.splitlines():
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", name):
            continue
        if usb:
            info = subprocess.run(["/usr/sbin/modinfo", "-F", "filename", name],
                                  capture_output=True, text=True, timeout=5)
            if "/drivers/net/" not in info.stdout:
                continue
        names.append(name)
    return names


def missing_drivers():
    """未创建网络接口的设备也要识别。忽略已绑定、直通或被其他驱动接管的设备。"""
    for bus in ("pci", "usb"):
        for path in sorted(Path("/sys/bus", bus, "devices").glob("*")):
            if (path / "driver").is_symlink():
                continue
            usb = bus == "usb"
            if not usb and not read(path / "class").startswith("0x02"):
                continue
            if usb and ":" not in path.name:
                continue
            alias = read(path / "modalias").strip()
            names = modules(alias, usb)
            if names or not usb:
                yield path, alias, names


def setup_driver(select):
    """加载前复核总线位置、设备标识和可用模块。禁止替换已绑定驱动。"""
    choices = []
    for path, alias, names in missing_drivers():
        if not names:
            print(f"  {path.name} · 本机没有匹配模块，请检查内核驱动包与固件。")
        for name in names:
            choices.append((f"{path.name} · 加载 {name}", (path, alias, name)))
    if not choices:
        print("  未发现可加载的新网卡驱动。")
        return
    choice = select("选择网卡驱动", choices)
    if not choice:
        return
    path, alias, name = choice
    if input(f"  [1] 加载系统驱动 {name}   [0] 取消 > ").strip() != "1":
        return
    if (read(path / "modalias").strip() != alias or (path / "driver").is_symlink()
            or name not in modules(alias, alias.startswith("usb:"))):
        print("  硬件或驱动状态已变化，请重新检查。")
        return
    cmd = ["/usr/sbin/modprobe", "--use-blacklist", name]
    if os.geteuid():
        cmd = ["/usr/bin/sudo", "--"] + cmd
    if subprocess.call(cmd) or not (path / "driver").is_symlink():
        print("  未确认驱动绑定，请检查固件、模块签名和内核日志。")
    else:
        print("  驱动已绑定 · " + (path / "driver").resolve().name)
        automatic(select)


def menu(select):
    if not Path("/sys/class/net").is_dir():
        print("  请在 Linux 救援机上配置网络。")
        return
    while True:
        info = network()
        dns = any(line.split()[:1] == ["nameserver"] for line in read("/etc/resolv.conf").splitlines())
        print("  默认出口 · " + (", ".join(info["default_routes"]) or "未发现") +
              "   DNS · " + ("已配置" if dns else "未配置"))
        choices = [("检查互联网连接", "check"), ("检测并加载网卡驱动", "driver")]
        try:
            rows = devices()
            if not info["default_routes"]:
                choices.insert(0, ("自动配置网络", "auto"))
            for name, kind, state in rows:
                label = {"connected": "已连接", "disconnected": "未连接", "unavailable": "不可用",
                         "unmanaged": "未接管", "failed": "连接失败"}.get(state, state)
                print(f"  {name} · {'有线' if kind == 'ethernet' else '无线'} · {label} · 驱动 {driver(name)}")
                print("    地址 · " + addresses(name))
            if any(t == "ethernet" and state in ("disconnected", "failed", "unavailable") for _, t, state in rows):
                choices.append(("尝试恢复有线连接", "wired"))
            if any(t == "wifi" for _, t, _ in rows):
                choices.append(("连接 Wi-Fi", "wifi"))
            else:
                print("  未发现无线网卡。虚拟机可通过宿主机 Wi-Fi 上网。")
        except (OSError, subprocess.SubprocessError):
            print("  无法使用 NetworkManager。已启用网卡 · " + (", ".join(info["up"]) or "无"))
        action = select("救援机网络", choices + [("刷新", "refresh")])
        if not action:
            return
        try:
            if action == "check":
                check_internet()
            elif action == "driver":
                setup_driver(select)
            elif action == "auto":
                automatic(select)
            elif action != "refresh":
                connect(select, action == "wifi")
        except (OSError, ValueError, subprocess.SubprocessError):
            print("  操作失败，请检查网卡、默认出口、DNS、系统时间和驱动工具。")
