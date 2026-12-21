"""采集当前操作系统的计数器，使用相邻快照计算各采样区间的变化。"""
from collections import deque
import threading
import os
import platform
import time
from datetime import datetime
from pathlib import Path

from extra_checks import ResidentTrend
from host import local_identity, read
from skills import REGISTRY


def vm_counters():
    try:
        fields = dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())
        return {k: int(fields[k]) for k in ("oom_kill", "pswpin", "pswpout", "pgmajfault") if k in fields}
    except (OSError, ValueError):
        return {}


def linux_snapshot():
    """读取 Linux 资源计数，两次采样的差值用于计算区间占用率。"""
    fields = Path("/proc/stat").read_text().splitlines()[0].split()
    # user 和 nice 已分别包含 guest 和 guest_nice，求和时只取前八项。
    ticks = list(map(int, fields[1:9]))
    mem = {k: int(v.split()[0]) for k, v in
           (line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())}
    return dict(total=sum(ticks), idle=ticks[3], wait=ticks[4], steal=ticks[7],
                available=mem["MemAvailable"], ram=mem["MemTotal"],
                swap_used_mib=round((mem["SwapTotal"] - mem["SwapFree"]) / 1024, 1),
                load1=os.getloadavg()[0], vm=vm_counters())


def windows_snapshot():
    import ctypes as c

    class Memory(c.Structure):
        _fields_ = [("length", c.c_uint32), ("load", c.c_uint32),
                    ("ram", c.c_uint64), ("available", c.c_uint64),
                    ("unused", c.c_uint64 * 5)]

    api = c.windll.kernel32
    idle, kernel, user = (c.c_uint64() for _ in range(3))
    mem = Memory()
    mem.length = c.sizeof(mem)
    if not api.GetSystemTimes(c.byref(idle), c.byref(kernel), c.byref(user)):
        raise c.WinError()
    if not api.GlobalMemoryStatusEx(c.byref(mem)):
        raise c.WinError()
    return dict(total=kernel.value + user.value, idle=idle.value,
                ram=mem.ram / 1024, available=mem.available / 1024)


def sample(prev, curr):
    """根据前后快照计算 CPU 占比和内存状态，单份快照无法表示区间负载。"""
    total = curr["total"] - prev["total"]
    delta = {k: curr[k] - prev[k] for k in ("idle", "wait", "steal") if k in curr}
    if total <= 0 or min(delta.values()) < 0 or sum(delta.values()) > total:
        raise ValueError("CPU 计数不连续，请重新采样")
    row = {"cpu_pct": round(100 * (total - sum(delta.values())) / total, 2),
           "memory_pct": round(100 * (1 - curr["available"] / curr["ram"]), 2),
           "available_mib": round(curr["available"] / 1024, 1)}
    if "wait" in delta:
        row.update(iowait_pct=round(100 * delta["wait"] / total, 2),
                   steal_pct=round(100 * delta["steal"] / total, 2),
                   load1=curr["load1"], swap_used_mib=curr["swap_used_mib"])
    for key, value in curr.get("vm", {}).items():
        old = prev.get("vm", {}).get(key)
        if old is not None and value >= old:
            row[key] = value - old
    return row


def summarize(rows):
    stats = {}
    for key in rows[0]:
        if key in ("time", "elapsed_s"):
            continue
        if any(key not in r for r in rows):
            continue
        values = [r[key] for r in rows]
        stats[key] = {"min": min(values), "max": max(values),
                      "mean": round(sum(values) / len(values), 2),
                      "delta": round(values[-1] - values[0], 2)}
    return stats


def pressure(rows):
    """区分瞬时峰值与连续高负载，阈值只用于提示进一步排查。"""
    signals = []
    for metric, limit in (("cpu_pct", 90), ("memory_pct", 90), ("iowait_pct", 20)):
        if metric not in rows[0]:
            continue
        longest = run = count = 0
        sustained = False
        previous = 0
        for row in rows:
            now = row["elapsed_s"]
            run = run + now - previous if row[metric] >= limit else 0
            count = count + 1 if run else 0
            sustained |= run >= 30 and count >= 2
            longest = max(longest, run)
            previous = now
        if longest:
            signals.append({"metric": metric, "threshold_pct": limit,
                            "longest_s": round(longest, 2),
                            "kind": "持续偏高" if sustained else "高值样本"})
    return signals


INTERVAL = 15
WINDOW = 1800


def observe(duration=180, interval=INTERVAL, progress=None):
    if not 1 <= interval <= duration <= 3600 or duration % interval:
        raise ValueError("采样时长须为间隔的整数倍，范围 1–3600 秒")
    snapshot = windows_snapshot if os.name == "nt" else linux_snapshot
    rows = []
    report = {"mode": "live", "boot_id": read("/proc/sys/kernel/random/boot_id"), "target_os": local_identity(), "source": platform.system(), "hostname": platform.node(),
              "started": datetime.now().astimezone().isoformat(timespec="seconds"),
              "interval_s": interval, "samples": rows}
    trend = ResidentTrend()
    prev = snapshot()
    start = time.monotonic()
    for elapsed in range(interval, duration + 1, interval):
        time.sleep(max(0, start + elapsed - time.monotonic()))
        curr = snapshot()
        row = sample(prev, curr)
        row.update(time=datetime.now().astimezone().isoformat(timespec="seconds"),
                   elapsed_s=round(time.monotonic() - start, 2))
        row["interval_s"] = interval
        if os.name != "nt" and (growth := trend.read()) is not None:
            row["rss_growth_mib"] = growth
        rows.append(row)
        if progress:
            progress(row)
        prev = curr
    report["summary"] = summarize(rows)
    report["signals"] = pressure(rows)
    report["skills"] = REGISTRY.run("live", samples=rows, signals=report["signals"])
    return report


def clock():
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


class RollingSampler:
    """保存最近半小时的内存样本，采样线程与读取者通过锁交换数据。"""
    def __init__(self):
        self.rows = deque(maxlen=WINDOW // INTERVAL)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.worker = None
        self.error = ""

    def start(self):
        if self.worker is None or not self.worker.is_alive():
            self.worker = threading.Thread(target=self.run, daemon=True)
            self.worker.start()

    def stop(self):
        self.stop_event.set()
        if self.worker:
            self.worker.join()

    def run(self):
        """相邻采样间隔过长时重置基线，避免把休眠或故障期间的变化当成短时峰值。"""
        snapshot = windows_snapshot if os.name == "nt" else linux_snapshot
        previous = None
        trend = ResidentTrend()
        while not self.stop_event.is_set():
            try:
                current = snapshot()
                now = clock()
                # 长时间中断后重新建立基线，避免把中断前后的计数差当成一次采样。
                if previous is not None and now - last > INTERVAL * 2:
                    with self.lock:
                        self.rows.clear()
                    previous = None
                    trend = ResidentTrend()
                if previous is not None:
                    row = sample(previous, current)
                    row["interval_s"] = now - last
                    if os.name != "nt" and (growth := trend.read()) is not None:
                        row["rss_growth_mib"] = growth
                    row.update(time=datetime.now().astimezone().isoformat(timespec="seconds"),
                               elapsed_s=round(now - last, 2))
                    with self.lock:
                        self.rows.append((now, row))
                        self.error = ""
                previous, last = current, now
            except (OSError, KeyError, ValueError, IndexError) as exc:
                previous = None
                trend = ResidentTrend()
                with self.lock:
                    self.rows.clear()
                    self.error = str(exc)
            self.stop_event.wait(INTERVAL)

    def read(self):
        """按时间淘汰过期样本，复制后再计算相对时间，避免修改共享窗口。"""
        with self.lock:
            cutoff = clock() - WINDOW
            while self.rows and self.rows[0][0] <= cutoff:
                self.rows.popleft()
            rows = [dict(r) for _, r in self.rows]
            error = self.error
        elapsed = 0
        for row in rows:
            elapsed += row["elapsed_s"]
            row["elapsed_s"] = round(elapsed, 2)
        signals = pressure(rows) if rows else []
        return {"boot_id": read("/proc/sys/kernel/random/boot_id"), "target_os": local_identity(), "samples": rows, "warning": error,
                "summary": summarize(rows) if rows else {},
                "signals": signals, "skills": REGISTRY.run("live", samples=rows, signals=signals)}
