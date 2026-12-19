"""将本机 Linux 状态转换为服务、存储、进程与资源等待方面的检测结果。"""
from .core import Finding, Skill


def units(facts):
    failed = facts.get("units")
    if failed is None:
        return Finding("unknown", "无法读取 systemd 状态", [], "核对 systemd 和总线访问权限")
    if failed:
        details = facts.get("unit_details", [])
        extra = {}
        for item in details:
            hints = list(item.get("journal", {}).get("signals", {}))
            if item.get("Result"):
                hints.insert(0, item["Result"] + " / " + item.get("ExecMainStatus", "?"))
            if hints:
                extra[item["unit"]] = " (" + "、".join(hints) + ")"
        summary = f"{len(failed)} 个失败单元 · " + "、".join(n + extra.get(n, "") for n in failed[:5])
        step = "核对失败时间、依赖与同次启动的日志"
        net = facts.get("network")
        if net and (net["nameservers"] == 0 or not net["default_routes"]) and any(
                {"网络解析异常", "网络不可达"} & set(d.get("journal", {}).get("signals", {}))
                for d in details):
            step = "日志和网络配置均有线索，先确认是否有意隔离，再核对 DNS 和路由"
        return Finding("risk", summary, failed, step)
    return Finding("clear", "当前无 failed 单元", [{"failed": 0}])


def space(facts):
    """分别核对容量和 inode 的使用情况，指标缺失时不假设仍有余量。"""
    rows = facts.get("mounts")
    if not rows:
        return Finding("unknown", "无法读取本地挂载点", [], "核对 df 和文件系统状态")
    alerts = []
    missing = False
    skipped = []
    for row in rows:
        for key, label in (("used_pct", "空间"), ("inode_pct", "inode")):
            value = row[key]
            if value is None and key == "inode_pct" and row["fs"] in ("vfat", "exfat", "msdos"):
                skipped.append(row["mount"])
            elif value is None:
                missing = True
            elif value >= 95:
                alerts.append(f"{row['mount']} {label} {value}%")
    if alerts:
        return Finding("risk", "、".join(alerts[:5]), rows, "核对对应挂载点的目录占用和文件数量")
    if missing:
        return Finding("unknown", "部分挂载点缺少容量或 inode 数据", rows)
    note = " · inode 不适用 " + "、".join(skipped[:5]) if skipped else ""
    return Finding("clear", f"{len(rows)} 个挂载点可用指标均低于 95%" + note, rows)


def blocked(facts):
    tasks = facts.get("blocked")
    if tasks is None:
        return Finding("unknown", "无法读取进程状态", [])
    if tasks:
        ids = "、".join(f"{t['name']}({t['pid']})" for t in tasks[:5])
        return Finding("clue", f"{len(tasks)} 个 D 状态进程 · {ids}", tasks,
                       "复查是否持续阻塞，再核对设备和文件系统等待")
    return Finding("clear", "本次快照没有 D 状态进程", [{"count": 0}])


def stalls(facts):
    """判断近期是否存在资源等待。等待比例描述任务受阻时间，不等于资源利用率。"""
    values = {name: facts[name] for name in ("cpu", "memory", "io") if name in facts}
    summary = "  ".join(f"{name} {val:.2f}%" for name, val in values.items())
    if any(val >= 10 for val in values.values()):
        return Finding("clue", summary, [values], "有资源等待达到 10%，结合持续采样核对进程负载")
    if len(values) < 3:
        return Finding("unknown", summary or "未取得资源等待指标", [values] if values else [],
                       "核对内核 PSI 支持和读取权限")
    return Finding("clear", summary, [values])


CHECKS = (
    Skill("host.units", "失败单元", ("check",), ("systemctl list-units --failed", "systemctl show", "journalctl -b -u"), units),
    Skill("host.mounts", "本地挂载", ("check",), ("df --local",), space),
    Skill("host.blocked", "不可中断睡眠", ("check",), ("ps",), blocked),
    Skill("host.psi", "资源等待 · 10 秒", ("check",), ("/proc/pressure/* some avg10",), stalls),
)
