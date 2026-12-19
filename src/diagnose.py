"""对本机启动、指定服务或进程进一步排查，只返回筛选后的证据。"""
from datetime import datetime
import os
from pathlib import Path
import subprocess
import time

from check import command, failed_units
from probes import journal

from unitfiles import UNIT
ERRORS = (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError)


def run_probe(report, key, probe):
    try:
        report[key] = probe()
    except ERRORS as exc:
        report["gaps"][key] = type(exc).__name__


def startup():
    total = command("/usr/bin/systemd-analyze", "time", "--no-pager")
    blame = command("/usr/bin/systemd-analyze", "blame", "--no-pager")
    return {"timing": total[:2], "services": [s.strip() for s in blame if s.endswith(".service")][:5]}


def properties(name):
    if not UNIT.fullmatch(name):
        raise ValueError("请指定完整的 systemd 单元名称")
    keys = ("LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,"
            "StateChangeTimestamp,NRestarts,MainPID,Requires,Requisite,UnitFileState")
    lines = command("/usr/bin/systemctl", "show", "--property=" + keys, name)
    return dict(line.split("=", 1) for line in lines if "=" in line)


def unit_report(name, failed):
    """结合服务状态、直接依赖和日志特征给出下一步排查建议。"""
    if not UNIT.fullmatch(name):
        raise ValueError("单元名称无效或类型不受支持")
    result = {"unit": name, "gaps": {}}
    run_probe(result, "state", lambda: properties(name))
    state = result.get("state", {})
    deps = set((state.get("Requires", "") + " " + state.get("Requisite", "")).split())
    result["failed_dependencies"] = sorted(deps.intersection(failed)) if failed is not None else None
    run_probe(result, "journal", lambda: journal(command, "--unit=" + name))
    signals = result.get("journal", {}).get("signals", {})
    if state.get("LoadState") in ("not-found", "masked", "error", "bad-setting"):
        result["next"] = "核对单元安装、屏蔽与配置状态"
    elif result["failed_dependencies"]:
        result["next"] = "先检查失败的直接依赖，核对故障先后顺序"
    elif {"网络解析异常", "网络不可达"} & signals.keys():
        result["next"] = "日志存在网络线索，核对 DNS、默认路由和隔离策略"
    elif "权限拒绝" in signals:
        result["next"] = "核对服务用户、文件权限及安全策略"
    elif "空间不足" in signals:
        result["next"] = "检查服务数据目录所在挂载点的空间及 inode"
    else:
        result["next"] = "对照状态变化时间和本次启动日志，确认失败是否仍在持续"
    return result


def pid_snapshot(pid):
    path = Path("/proc") / str(pid)
    text = (path / "stat").read_text(errors="replace")
    head, tail = text.rsplit(")", 1)
    fields = tail.split()
    return {"name": head.partition("(")[2], "state": fields[0], "ppid": int(fields[1]),
            "ticks": int(fields[11])+int(fields[12]), "start": int(fields[19]),
            "rss_mib": round(int(fields[21])*os.sysconf("SC_PAGE_SIZE")/1024**2, 2)}


def process_report(pid):
    """两次取样核对进程启动时间，防止把复用同一 PID 的两个进程合并。"""
    if not 0 < pid < 2**31:
        raise ValueError("PID 必须为正整数")
    path = Path("/proc") / str(pid)
    report = {"pid": pid, "gaps": {}}
    first = pid_snapshot(pid)
    start = time.monotonic()
    time.sleep(1)
    run_probe(report, "open_fds", lambda: sum(1 for _ in (path / "fd").iterdir()))
    run_probe(report, "threads", lambda: sum(1 for _ in (path / "task").iterdir()))
    run_probe(report, "wait_channel", lambda: (path / "wchan").read_text().strip())
    current = pid_snapshot(pid)
    elapsed = time.monotonic() - start
    if current["start"] != first["start"] or current["ticks"] < first["ticks"]:
        raise ValueError("进程已变化，请重新选择 PID")
    cpu = (current["ticks"] - first["ticks"])*100/os.sysconf("SC_CLK_TCK")/elapsed
    report.update(name=current["name"], ppid=current["ppid"], state=current["state"],
                  seconds=round(elapsed, 2), cpu_pct=round(cpu, 2), rss_mib=current["rss_mib"],
                  rss_delta_mib=round(current["rss_mib"]-first["rss_mib"], 2))
    return report


def diagnose(unit=None, pid=None):
    report = {"mode": "diagnose", "checked": datetime.now().astimezone().isoformat(timespec="seconds"),
              "gaps": {}}
    if pid is not None:
        report["process"] = process_report(pid)
        return report
    run_probe(report, "failed", failed_units)
    failed = report.get("failed")
    if unit is None:
        run_probe(report, "startup", startup)
    names = [unit] if unit is not None else [n for n in failed or [] if UNIT.fullmatch(n)][:5]
    report["units"] = [unit_report(n, failed) for n in names]
    return report
