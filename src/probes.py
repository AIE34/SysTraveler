"""读取本机进程、磁盘和网络计数。进程证据只记录名称，不采集命令行参数。"""
from pathlib import Path
import os
import re
import subprocess
import time

from host import network
from observe import linux_snapshot, sample
from symptoms import log_signals


def processes():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            line = (path / "stat").read_text(errors="replace")
            # 进程名本身可含空格和右括号，最后一个右括号才是名称的结束位置。
            head, tail = line.rsplit(")", 1)
            f = tail.split()  # 剩余字段从第 3 列 state 开始
            result[int(path.name)] = (head.partition("(")[2], int(f[19]), int(f[11])+int(f[12]), int(f[21]))
        except (OSError, ValueError, IndexError):
            continue  # 进程已退出或当前无权读取。
    if not result:
        raise ValueError("无可见进程")
    return result


def process_rates(before, after, seconds):
    """按进程启动时间排除 PID 复用，CPU 占用按单核折算。"""
    hz, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    rows = []
    for pid, (name, start, ticks, pages) in after.items():
        old = before.get(pid)
        if not old or old[1] != start or old[2] > ticks:
            continue
        rows.append(dict(pid=pid, name=name, cpu_pct=round(100*(ticks-old[2])/hz/seconds, 1),
                         rss_mib=round(pages*page/1024**2, 1)))
    if not rows:
        raise ValueError("无连续进程计数")
    return {key: sorted(rows, key=lambda r: r[key], reverse=True)[:5]
            for key in ("cpu_pct", "rss_mib")}


def disks():
    result = {}
    for line in Path("/proc/diskstats").read_text().splitlines():
        f = line.split()
        if len(f) < 14 or f[2].startswith(("loop", "ram", "sr")):
            continue
        if not Path("/sys/block", f[2]).is_dir():
            continue
        result[f[2]] = tuple(int(f[i]) for i in (3, 5, 6, 7, 9, 10, 12))
    return result


def disk_rates(before, after, seconds):
    """从累计读写量和计时差计算速率，等待时间只在有操作时有意义。"""
    rows = []
    for name in before.keys() & after.keys():
        delta = [b-a for a, b in zip(before[name], after[name])]
        if min(delta) < 0:
            continue
        reads, rs, rt, writes, ws, wt, busy = delta
        count = reads + writes
        rows.append(dict(device=name, operations=count, read_mib_s=round(rs/2048/seconds, 2),
                         write_mib_s=round(ws/2048/seconds, 2), busy_pct=round(busy/10/seconds, 1),
                         await_ms=round((rt+wt)/count, 1) if count else None))
    if not rows:
        raise ValueError("无连续磁盘计数")
    return sorted(rows, key=lambda r: (-r["busy_pct"], r["device"]))


def counters(facts, gaps):
    probes = {"processes": (processes, process_rates), "disks": (disks, disk_rates)}
    probes["resources"] = (linux_snapshot, lambda a, b, _: sample(a, b))
    from extra_checks import interface_errors, error_deltas
    probes["interface_errors"] = (interface_errors, error_deltas)
    first = {}
    for key, (read, _) in probes.items():
        try:
            first[key] = (read(), time.monotonic())
        except (OSError, ValueError, IndexError, KeyError) as exc:
            gaps[key] = type(exc).__name__
    if first:
        time.sleep(1)
    for key, (before, start) in first.items():
        read, rates = probes[key]
        try:
            after = read()
            elapsed = time.monotonic() - start
            facts[key] = dict(seconds=round(elapsed, 3), rates=rates(before, after, elapsed))
        except (OSError, ValueError, IndexError, KeyError, ZeroDivisionError) as exc:
            gaps[key] = type(exc).__name__


def connectivity():
    """查看本机接口、路由及解析配置，不向外部地址发送请求。"""
    info = network()
    try:
        lines = Path("/etc/resolv.conf").read_text(errors="replace").splitlines()
        info["nameservers"] = sum(bool(re.match(r"^\s*nameserver\s+[^#;\s]", line)) for line in lines)
    except FileNotFoundError:
        info["nameservers"] = 0
    except OSError:
        info["nameservers"] = None
    return info


def readonly():
    paths = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if fields[4] in ("/", "/var", "/home", "/usr", "/tmp", "/boot", "/var/log"):
            if "ro" in fields[5].split(","):
                paths.append(fields[4])
    return paths


def journal(command, *filters):
    lines = command("/usr/bin/journalctl", "--boot=0", "--no-pager", "--quiet",
                    "--output=cat", "--lines=120", *filters)
    return {"lines": len(lines), "signals": log_signals(lines)}


def unit_details(command, names):
    details = []
    for name in names[:3]:
        if not re.fullmatch(r"[A-Za-z0-9_@.:-]+", name) or name.startswith("-"):
            continue
        entry = {"unit": name}
        try:
            props = command("/usr/bin/systemctl", "show", "--property=Result,ExecMainStatus,NRestarts", name)
            entry.update(dict(line.split("=", 1) for line in props if "=" in line))
            entry["journal"] = journal(command, "--unit=" + name)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            entry["gap"] = type(exc).__name__
        details.append(entry)
    return details
