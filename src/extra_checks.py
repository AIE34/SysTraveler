"""补充只读观测。单个高值和设备缺失只作线索，不直接判定根因。"""
from collections import deque
from itertools import islice
import os
from pathlib import Path
import stat


def interface_errors():
    rows = {}
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, _, values = line.partition(":")
        fields = values.split()
        if len(fields) >= 16:
            rows[name.strip()] = int(fields[2]), int(fields[10])
    return rows


def error_deltas(before, after, seconds):
    """忽略接口重建、计数重置和未增加的历史错误。"""
    return [dict(code=code, interface=name, delta=values[i]-before[name][i])
            for name, values in after.items() if name in before
            for i, code in enumerate(("rx_errors", "tx_errors")) if values[i] > before[name][i]]


def proc_events(root=Path("/proc")):
    """仅在本机检查打开的已删除文件。限制遍历规模，不读文件内容或保存文件名。"""
    events = []
    try:
        used, free, limit = map(int, (root/"sys/fs/file-nr").read_text().split())
        if limit and used-free >= limit*.90:
            events.append(dict(code="fd_global", used=used-free, limit=limit))
    except (OSError, ValueError):
        pass
    zombies = 0
    remaining = 4096
    for p in islice((x for x in root.iterdir() if x.name.isdecimal()), 2048):
        try:
            if (p/"stat").read_text(errors="replace").rsplit(")", 1)[-1].split()[0] == "Z":
                zombies += 1
            if not remaining:
                continue
            for fd in islice((p/"fd").iterdir(), remaining):
                remaining -= 1
                if not os.readlink(fd).endswith(" (deleted)"):
                    continue
                info = fd.stat()
                if stat.S_ISREG(info.st_mode) and not info.st_nlink and info.st_blocks >= 2048:
                    events.append(dict(code="deleted_open", pid=int(p.name), allocated=info.st_blocks*512))
                    remaining = 0
                    break
        except (OSError, IndexError):
            continue
    if zombies >= 5:
        events.append(dict(code="zombies", count=zombies))
    return events


class ResidentTrend:
    """四次连续观测相同 PID 和启动时间，至少增长 32 MiB。预热同样可能触发。"""
    def __init__(self):
        self.window = deque(maxlen=4)

    def update(self, processes, page):
        current = {(pid, row[1]): row[3]*page for pid, row in processes.items()}
        self.window.append(current)
        if len(self.window) < 4:
            return 0
        growth = 0
        for key in current:
            series = [sample.get(key) for sample in self.window]
            if None not in series and all(a < b for a, b in zip(series, series[1:])):
                growth = max(growth, series[-1]-series[0])
        return growth // (1024*1024)

    def read(self):
        from probes import processes
        try:
            return self.update(processes(), os.sysconf("SC_PAGE_SIZE"))
        except (OSError, ValueError):
            self.window.clear()
            return None


def pressure_codes(row):
    codes = []
    if row.get("steal_pct", 0) >= 10:
        codes.append("steal")
    # 同时换入换出且总速率较高，区别于仅有交换区占用。
    if min(row.get("pswpin", 0), row.get("pswpout", 0)) >= 128 * max(.1, row.get("interval_s", 1)):
        codes.append("swap_churn")
    if (row.get("rss_growth_mib") or 0) >= 32:
        codes.append("rss_growth")
    return codes


def static_events(report):
    events = []
    seen = set()
    for item in report.get("mount_checks", []):
        mount = item["mount"]
        if mount == "/boot/efi" and item.get("status") == "risk" and not item["optional"]:
            events.append(dict(code="esp", line=item["line"]))
        if mount.startswith("/") and mount in seen:
            events.append(dict(code="overlay", line=item["line"]))
        seen.add(mount)
    for result in report.get("skills", []):
        if result["id"] == "boot.grub":
            for entry in result["evidence"]:
                for ref in entry.get("entries", []):
                    if ref["kind"] == "initrd" and not ref.get("bytes"):
                        events.append(dict(code="initramfs", line=ref["line"]))
    return events
