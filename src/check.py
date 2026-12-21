"""汇总当前 Linux 系统的资源、挂载及服务状态，使用调用者的权限。"""
from datetime import datetime
from pathlib import Path
import subprocess
import sys

from host import local_identity, sense, read
from skills import REGISTRY
from probes import connectivity, counters, journal, readonly, unit_details


def command(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                            check=True, timeout=4)
    return result.stdout.decode(errors="replace").splitlines()


def failed_units():
    lines = command("/usr/bin/systemctl", "list-units", "--failed", "--no-legend",
                    "--no-pager", "--plain", "--full")
    units = []
    for line in lines:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 4 or fields[2] != "failed":
            raise ValueError("无法解析 systemctl 输出")
        units.append(fields[0])
    return units


def filesystems():
    """同时检查磁盘空间和 inode，剩余字节充足时仍可能无法创建文件。"""
    lines = command("/usr/bin/df", "--local", "--output=target,fstype,pcent,ipcent")
    rows = []
    for line in lines[1:]:
        target, fs, blocks, inodes = line.rsplit(None, 3)

        def pct(value):
            if value == "-":
                return None
            if not value.endswith("%"):
                raise ValueError("无法解析 df 输出")
            return int(value[:-1])
        rows.append(dict(mount=target, fs=fs, used_pct=pct(blocks), inode_pct=pct(inodes)))
    if not rows:
        raise ValueError("没有可读的本地挂载点")
    return rows


def blocked():
    rows = []
    lines = command("/usr/bin/ps", "-e", "-o", "pid=,state=,comm=")
    if not lines:
        raise ValueError("进程列表为空")
    for line in lines:
        pid, state, name = line.split(None, 2)
        if state == "D":
            rows.append({"pid": int(pid), "name": name})
    return rows


def psi(resource):
    for line in Path("/proc/pressure", resource).read_text().splitlines():
        if line.startswith("some "):
            values = dict(part.split("=", 1) for part in line.split()[1:])
            pct = float(values["avg10"])
            if 0 <= pct <= 100:
                return pct
    raise ValueError("缺少 PSI some avg10")


def check():
    """汇总一次初筛的结果和不可用项目，供命令行及后续专项诊断使用。"""
    if sys.platform != "linux":
        raise ValueError("本机快速检查需要 Linux")
    facts, gaps = {}, {}
    probes = {"units": failed_units, "mounts": filesystems, "blocked": blocked,
              "cpu": lambda: psi("cpu"), "memory": lambda: psi("memory"), "io": lambda: psi("io")}
    probes.update(network=connectivity, readonly=readonly,
                  kernel=lambda: journal(command, "--dmesg", "--priority=warning"))
    for key, probe in probes.items():
        try:
            facts[key] = probe()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            gaps[key] = type(exc).__name__
    facts["unit_details"] = unit_details(command, facts.get("units", []))
    for item in facts["unit_details"]:
        if "gap" in item:
            gaps[item["unit"]] = item["gap"]
    counters(facts, gaps)
    from extra_checks import proc_events, pressure_codes
    events = list(facts.get("interface_errors", {}).get("rates", []))
    try:
        events.extend(proc_events())
    except OSError:
        gaps["proc_events"] = "unavailable"
    window = facts.get("resources", {})
    rates = dict(window.get("rates", {}), interval_s=window.get("seconds", 1))
    events.extend(dict(code=k, rates=rates) for k in pressure_codes(rates))
    try:
        logs = journal(command)
        from evidence import SIGNALS
        events.extend(dict(code=SIGNALS[s], count=count) for s, count in logs.get("signals", {}).items()
                      if s in SIGNALS and SIGNALS[s] in ("dhcp_timeout", "mtu_path", "vermagic"))
    except (OSError, ValueError, subprocess.SubprocessError):
        gaps["system_journal"] = "unavailable"
    results = REGISTRY.run("check", **facts)
    results.sort(key=lambda r: ("risk", "clue", "unknown", "clear").index(r["status"]))
    profile = {}
    try:
        host = sense()
        profile = dict(threads=host["threads"], ram_bytes=host["memory"].get("MemTotal"),
                       firmware=host["firmware"], kernel=host["kernel"], gpu_count=len(host["gpu"]),
                       active_interfaces=len(host["network"]["up"]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        gaps["hardware"] = type(exc).__name__
    return {"mode": "check", "hardware": profile, "boot_id": read("/proc/sys/kernel/random/boot_id"), "target_os": local_identity(), "checked": datetime.now().astimezone().isoformat(timespec="seconds"),
            "extra_checks": events, "gaps": gaps, "unit_details": facts["unit_details"], "skills": results}
