"""使用救援机的 journalctl 读取受限大小的离线日志副本。"""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from storage import debug_read
from symptoms import log_signals
from targets import regular

LIMIT = 8*1024**2


def read_journal(data):
    """只向本机工具提供复制出的日志文件，不运行目标盘内的程序。"""
    if not data.startswith(b"LPKSHHRH") or len(data) > LIMIT:
        raise ValueError("journal 文件头无效或超限")
    with tempfile.TemporaryDirectory(dir="/dev/shm", prefix="syst-") as directory:
        path = Path(directory) / "system.journal"
        path.write_bytes(data)
        proc = subprocess.run(["/usr/bin/journalctl", "--file=" + str(path), "--no-pager",
                               "--quiet", "--lines=120", "--priority=warning",
                               "--output=json", "--output-fields=MESSAGE,_SYSTEMD_UNIT"],
                              capture_output=True, timeout=5, stdin=subprocess.DEVNULL,
                              env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    if proc.returncode:
        if b"Protocol not supported" in proc.stderr:
            raise ValueError("救援机 journalctl 不支持目标日志格式或压缩方式")
        raise ValueError("journalctl 无法读取日志副本")
    counts = {}
    for raw in proc.stdout.splitlines():
        item = json.loads(raw)
        message = item.get("MESSAGE")
        if not isinstance(message, str):
            continue
        unit = item.get("_SYSTEMD_UNIT", "")
        if not isinstance(unit, str) or not re.fullmatch(r"[\w@.:-]{1,160}", unit):
            unit = ""
        for signal in log_signals([message]):
            key = signal, unit
            counts[key] = counts.get(key, 0) + 1
    return [{"source": "system.journal", "signal": s, "device": u,
             "count": n, "last": "历史警告"} for (s, u), n in counts.items()]


def journal_history(row, read):
    """汇总离线日志中的异常线索。历史事件仍需结合本次检查判断。"""
    machine = (read("etc/machine-id") or "").strip()
    if not re.fullmatch("[a-f0-9]{32}", machine):
        raise ValueError("缺少有效的 machine-id")
    name = "var/log/journal/" + machine + "/system.journal"
    if "device" in row:
        path = row["path"]
        meta = debug_read(path, "stat /" + name)
        size = re.search(r"\bSize:\s+(\d+)", meta)
        if "Type: regular" not in meta or not size or int(size[1]) > LIMIT:
            raise ValueError("当前 system.journal 不可读或超过 8 MiB")
        data = debug_read(path, "cat /" + name, binary_data=True)
        if len(data) != int(size[1]):
            raise ValueError("journal 文件读取不完整")
    else:
        root = Path(row["path"])
        if not regular(root, name):
            raise ValueError("缺少可读的 system.journal")
        with (root / name).open("rb") as stream:
            data = stream.read(LIMIT+1)
    return read_journal(data)
