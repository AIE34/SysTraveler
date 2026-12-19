"""根据短时间窗口筛选可疑进程、磁盘、网络和内核事件，供专项诊断追查。"""

from .core import Finding, Skill


def processes(facts):
    """CPU 和常驻内存分别排序，两个峰值可能来自不同进程。"""
    window = facts.get("processes")
    if not window:
        return Finding("unknown", "缺少连续的进程计数", [])
    cpu, mem = (window["rates"][key][0] for key in ("cpu_pct", "rss_mib"))
    high = cpu["cpu_pct"] >= 90
    top = f"{cpu['name']}({cpu['pid']}) {cpu['cpu_pct']}%" if cpu["cpu_pct"] else "未见增量"
    summary = f"CPU {top} · RSS {mem['name']}({mem['pid']}) {mem['rss_mib']} MiB"
    return Finding("clue" if high else "clear", summary, [window],
                   "单核口径，复查是否持续占用" if high else "")


def disks(facts):
    """短窗口内的繁忙或高延迟仅作线索，不能仅凭这一项判定硬盘损坏。"""
    window = facts.get("disks")
    if not window:
        return Finding("unknown", "缺少连续整盘计数", [])
    rows = window["rates"]
    alerts = [r for r in rows if r["busy_pct"] >= 90 or
              (r["operations"] >= 5 and r["await_ms"] >= 50)]
    top = (alerts or rows)[0]
    summary = (f"{top['device']} 忙碌 {top['busy_pct']}% · "
               f"读 {top['read_mib_s']} / 写 {top['write_mib_s']} MiB/s")
    if top["await_ms"] is not None:
        summary += f" · 平均等待 {top['await_ms']} ms"
    return Finding("clue" if alerts else "clear", summary, [window],
                   "复查持续延迟及内核设备错误，单次繁忙不能证明坏盘" if alerts else "")


def network(facts):
    """仅依据本机配置判断。缺少路由也可能是有意隔离，不能等同于联网失败。"""
    info = facts.get("network")
    if not info:
        return Finding("unknown", "缺少网络配置", [])
    up = "、".join(info["up"]) or "未见活跃接口"
    default = "、".join(info["default_routes"]) or "未见默认路由"
    dns = info["nameservers"]
    detail = f"{up} · {default} · DNS 配置 {dns if dns is not None else '未知'}"
    if not info["up"] or not info["default_routes"] or dns == 0:
        return Finding("clue", detail, [info], "核对是否有意隔离及解析方式，未主动联网")
    return Finding("unknown" if dns is None else "clear", detail + " · 未测连通性", [info])


def readonly(facts):
    paths = facts.get("readonly")
    if paths is None:
        return Finding("unknown", "无法读取挂载属性", [])
    if paths:
        return Finding("clue", "只读挂载 " + "、".join(paths), paths, "核对预期挂载策略和文件系统错误")
    return Finding("clear", "关键路径未发现只读挂载", [{"readonly": []}])


def kernel(facts):
    logs = facts.get("kernel")
    if not logs or not logs["lines"]:
        return Finding("unknown", "无可见的本次启动内核警告记录", [], "核对日志权限与保留范围")
    if logs["signals"]:
        return Finding("clue", "、".join(logs["signals"]), [logs], "核对发生时间、设备与当前状态")
    return Finding("clear", f"抽查 {logs['lines']} 行内核警告，未匹配已知特征", [logs])


def resources(facts):
    window = facts.get("resources")
    if not window:
        return Finding("unknown", "缺少连续的主机计数", [])
    row = window["rates"]
    high = row["cpu_pct"] >= 90 or row["memory_pct"] >= 90 or row["iowait_pct"] >= 20
    summary = (f"CPU {row['cpu_pct']:.1f}% · 内存 {row['memory_pct']:.1f}% · "
               f"可用 {row['available_mib']:.0f} MiB · 交换已用 {row['swap_used_mib']:.0f} MiB · "
               f"I/O 等待 {row['iowait_pct']:.1f}% · 1 分钟负载 {row['load1']:.2f}")
    return Finding("clue" if high else "clear", summary, [window],
                   "与持续采样、进程榜首和磁盘延迟交叉核对" if high else "")


TRIAGE = (
    Skill("host.resources", "主机资源快照", ("check",), ("/proc/stat", "/proc/meminfo"), resources),
    Skill("host.processes", "进程占用榜首", ("check",), ("/proc/PID/stat",), processes),
    Skill("host.disks", "磁盘 I/O", ("check",), ("/proc/diskstats",), disks),
    Skill("host.readonly", "挂载属性", ("check",), ("/proc/self/mountinfo",), readonly),
    Skill("host.network", "网络配置", ("check",), ("sysfs", "routes", "resolv.conf"), network),
    Skill("host.kernel", "内核日志", ("check",), ("journalctl -b -k",), kernel),
)
