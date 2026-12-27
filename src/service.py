"""通过本机套接字提供只读设备清单、离线评估和本机采样。"""
import json
import logging
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from storage import discover, inventory

SOCKET = "/run/syst/scan.sock"
ACTIONS = ("start", "stop", "restart", "status")
UNIT = "syst.service"
CTL = "/usr/bin/systemctl"


def ensure_started():
    """仅交互入口自动拉起已安装的只读服务。整套界面仍以当前用户运行。"""
    if not sys.platform.startswith("linux") or not Path("/run/systemd/system").is_dir():
        return
    def attempt(command):
        return subprocess.run(command, capture_output=True, timeout=15).returncode == 0
    try:
        if attempt([CTL, "is-active", "--quiet", UNIT]):
            return
        command = [CTL, "start", UNIT]
        if os.geteuid():
            command = ["/usr/bin/sudo", "-n", "--"] + command
        if attempt(command):
            return
        if os.geteuid() and sys.stdin.isatty() and control("start") == 0:
            return
    except (OSError, subprocess.TimeoutExpired):
        pass
    print("只读服务未启动，部分系统可能无法识别。", file=sys.stderr)


def control(action):
    if not sys.platform.startswith("linux") or not Path("/run/systemd/system").is_dir():
        print("服务管理需要 Linux 和 systemd。", file=sys.stderr)
        return 1
    if action == "status":
        return subprocess.call([CTL, "--no-pager", "status", UNIT])
    command = [CTL, action, UNIT]
    if os.geteuid() != 0:
        if sys.stdin.isatty():
            verb = {"start": "启动", "stop": "停止", "restart": "重启"}[action]
            answer = input(f"允许使用管理员权限{verb}只读监测服务？[y/N] ")
            if answer.strip().lower() not in ("y", "yes"):
                print("已取消，服务状态未改变。")
                return 1
            command = ["/usr/bin/sudo", "--"] + command
        else:
            command = ["/usr/bin/sudo", "-n", "--"] + command
    code = subprocess.call(command)
    if code:
        print("服务操作失败，请检查安装和管理员授权。", file=sys.stderr)
    else:
        print("监测服务已停止。" if action == "stop" else "只读监测服务已运行。输入 syst 进入交互页面。")
    return code


def client_devices(target=None, *, live=None, unit=None, probe=None):
    """通过后台服务读取证据。服务不可用时，普通扫描沿用当前用户的权限。"""
    from offline import assess
    if os.name == "nt":
        return None if live else []

    def local_read():
        if live:
            return None
        try:
            tree = inventory()
        except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
            from i18n import tr
            raise RuntimeError(tr("无法获取设备清单，已停止目标选择。请检查 lsblk 和权限。目录副本可用 syst probes --help 查看只读探针。")) from error
        rows = discover(tree)
        return assess(target, rows, unit, probe=probe) if target else rows

    try:
        client = socket.socket(socket.AF_UNIX)
    except PermissionError:
        # 部分受限运行环境在创建套接字而非连接时拒绝。仍需完整清单与身份复核。
        return local_read()
    with client as conn:
        conn.settimeout(60)
        try:
            conn.connect(SOCKET)
        except (FileNotFoundError, ConnectionRefusedError, PermissionError):
            return local_read()
        if live:
            conn.sendall(live)
        elif target:
            query = dict(target, unit_query=unit)
            if probe is not None:
                query["probe_query"] = probe
            conn.sendall(json.dumps(query).encode())
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            data = json.load(stream)
        if isinstance(data, dict) and "error" in data:
            raise ValueError(data["error"])
        if (target or live) and not isinstance(data, dict):
            raise ValueError("请用 syst restart 载入新版服务")
        if probe is not None and "probe_result" not in data:
            raise ValueError("请用 syst restart 载入新版服务")
        if unit is not None and "unit_detail" not in data:
            raise ValueError("请重启新版服务后再做离线单元诊断")
        return data


def response(request, rows):
    """用最新清单核实客户端提交的设备，不能直接信任请求里的路径。"""
    if not request:
        return rows
    from offline import assess
    try:
        target = json.loads(request)
        if not isinstance(target, dict) or "device" not in target:
            raise ValueError
        from storage import recheck
        if "probe_query" in target:
            from routing import STATIC
            if target["probe_query"] not in STATIC or target.get("unit_query") is not None:
                raise ValueError
            return assess(recheck(target,rows),rows,probe=target["probe_query"])
        return assess(recheck(target, rows), rows, target.get("unit_query"))
    except (ValueError, TypeError, KeyError, RecursionError, OSError):
        return {"error": "请确认目标身份、未挂载状态和文件系统读取权限（ext/XFS/Btrfs）"}


def serve():
    # 设备名可能被复用，仅读取本次重新枚举并匹配的设备。
    """持有共享采样窗口，定期检查设备变化。关闭前台菜单不会停止服务。"""
    if os.environ.get("RUNTIME_DIRECTORY") != "/run/syst" or os.geteuid() != 0:
        raise RuntimeError("请用 syst start 启动服务")
    from observe import RollingSampler
    sampler = RollingSampler()
    from logging.handlers import RotatingFileHandler
    handler = RotatingFileHandler("/var/log/syst/events.log", maxBytes=1048576,
                                  backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    events = logging.getLogger("syst")
    events.setLevel(logging.INFO)
    events.addHandler(handler)
    with socket.socket(socket.AF_UNIX) as listener:
        Path(SOCKET).unlink(missing_ok=True)
        listener.bind(SOCKET)
        os.chmod(SOCKET, 0o660)
        listener.listen(8)
        deadline = 0
        previous = None
        conn = None
        while True:
            request = b""
            if conn is not None:
                conn.settimeout(3)
                try:
                    with conn.makefile("rb") as stream:
                        request = stream.read(8193)
                except (ConnectionError, TimeoutError):
                    conn.close()
                    conn = None
            live = request in (b"live.start", b"live.read")
            if not live or time.monotonic() >= deadline:
                deadline = time.monotonic() + 60
                rows = discover(inventory())
                signature = {r["path"]: (r["device"], r["size"], r["fs"], r["uuid"],
                                         r["partuuid"], r["mounts"], r["status"], r["os"]) for r in rows}
                if signature != previous:
                    before = previous or {}
                    if previous is None:
                        events.info("baseline %s", json.dumps(sorted(signature)))
                    else:
                        changes = {
                            "added": sorted(signature.keys() - before.keys()),
                            "removed": sorted(before.keys() - signature.keys()),
                            "updated": sorted(k for k in before.keys() & signature.keys()
                                              if before[k] != signature[k]),
                        }
                        events.info("changed %s", json.dumps(changes))
                    print(f"设备清单更新，{len(rows)} 个设备，{sum(r['selectable'] for r in rows)} 个系统候选",
                          flush=True)
                    previous = signature
            if live:
                sampler.start()
                result = sampler.read()
            else:
                result = response(request, rows) if len(request) <= 8192 else {"error": "请求过长"}
            if conn is not None:
                with conn:
                    try:
                        conn.sendall(json.dumps(result).encode())
                    except (ConnectionError, TimeoutError):
                        pass
            elif "NOTIFY_SOCKET" in os.environ:
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                    address = os.environ.pop("NOTIFY_SOCKET")
                    notify.sendto(b"READY=1", address.replace("@", "\0", 1) if address.startswith("@") else address)
            try:
                listener.settimeout(max(0.1, deadline - time.monotonic()))
                conn, _ = listener.accept()
            except TimeoutError:
                conn = None
