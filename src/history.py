"""使用救援机的 journalctl 读取受限大小的离线日志副本。"""
from datetime import datetime, timezone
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
                               "--output=json", "--output-fields=MESSAGE,_SYSTEMD_UNIT,_BOOT_ID,__REALTIME_TIMESTAMP"],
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
        boot = item.get("_BOOT_ID")
        if not isinstance(boot, str) or not re.fullmatch("[0-9a-f]{32}", boot):
            boot = None
        try:
            stamp = datetime.fromtimestamp(int(item["__REALTIME_TIMESTAMP"])/1e6, timezone.utc).isoformat()
        except (ValueError, KeyError, TypeError, OverflowError, OSError):
            stamp = None
        for signal in log_signals([message]):
            entry = counts.setdefault((signal, unit, boot), dict(source="system.journal",
                signal=signal, device=unit, boot_id=boot, count=0))
            entry.update(count=entry["count"]+1, last=stamp or "历史警告")
    return list(counts.values())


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
