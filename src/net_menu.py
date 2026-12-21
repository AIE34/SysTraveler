"""只管理救援机的 NetworkManager 设备，不修改离线系统或重置活动连接。"""
import http.client
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from host import network, read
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


def change(*args):
    """仅在明确批准后对选中的网卡操作。由 nmcli 交互询问密码。"""
    if input("  [1] 允许修改救援机网络   [0] 取消 > ").strip() != "1":
        return
    command = [NM, "--ask", "--wait", "40", *args]
    if os.geteuid():
        command = ["/usr/bin/sudo", "--"] + command
    if subprocess.call(command):
        print("  连接未完成，请检查网线、无线开关、密码和授权。")


def connect(select, wifi):
    kind = "wifi" if wifi else "ethernet"
    choices = [(name, name) for name, t, state in devices()
               if t == kind and state in ("disconnected", "failed", "unavailable")]
    if not choices:
        print("  无可用的空闲网卡。虚拟机通常使用宿主机的网络。")
        return
    name = select("选择网卡", choices)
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
    if not any(n == name and t == kind and state in ("disconnected", "failed")
               for n, t, state in devices()):
        print("  网卡已连接或尚未就绪，请检查网线或无线开关。")
        return
    change(*args)


def check_api():
    """只检查网络和证书，不带密钥、查询或故障材料。"""
    from embedding import endpoint
    url = urlsplit(load()["url"] or "https://" + endpoint())
    conn = http.client.HTTPSConnection(url.hostname, port=url.port, timeout=6)
    try:
        conn.request("HEAD", url.path or "/")
        response = conn.getresponse()
        print(f"  {url.hostname} 可达（HTTP {response.status}），尚未验证密钥。")
    finally:
        conn.close()


def menu(select):
    if not Path("/sys/class/net").is_dir():
        print("  请在 Linux 救援机上配置网络。")
        return
    while True:
        info = network()
        dns = any(line.split()[:1] == ["nameserver"] for line in read("/etc/resolv.conf").splitlines())
        print("  默认出口 · " + (", ".join(info["default_routes"]) or "未发现") +
              "   DNS · " + ("已配置" if dns else "未配置"))
        choices = [("检查向量服务网络", "check")]
        try:
            rows = devices()
            for name, kind, state in rows:
                label = {"connected": "已连接", "disconnected": "未连接", "unavailable": "不可用",
                         "unmanaged": "未接管", "failed": "连接失败"}.get(state, state)
                print(f"  {name} · {'有线' if kind == 'ethernet' else '无线'} · {label}")
            if any(t == "ethernet" for _, t, _ in rows):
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
                check_api()
            elif action != "refresh":
                connect(select, action == "wifi")
        except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException):
            print("  操作失败，请检查网卡、默认出口、DNS、系统时间和接口地址。")
