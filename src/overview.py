"""将一次诊断压缩为可引用的证据摘要。关联仅为待验证的假设，不产生修复动作。"""
from collections import Counter
from datetime import datetime, timezone
from math import isfinite

# 两端分别是可能的上游和下游信号，下一步必须验证是否属于同一对象。
LINKS = (
    ("logs", "space full inode", "日志堆积可能挤占存储", "核对日志目录所在分区及实际占用"),
    ("space full inode", "unit host.units", "存储不足可能影响服务写入", "核对失败服务的写入路径和首次报错"),
    ("io_error reset block_medium block_transport block_alloc", "fs_error readonly", "存储异常可能触发文件系统保护", "核对设备编号与只读策略"),
    ("missing identity", "wait emergency", "挂载异常可能阻塞启动", "核对当次启动等待的分区和原机清单"),
    ("oom memory", "unit host.units", "内存压力可能中断服务", "核对被终止进程、所属服务和内存限制"),
    ("dns route unreachable", "updates cert dnf ntp", "网络异常可能影响更新或时间同步", "核对失败时的目标地址和解析结果"),
    ("clock ntp", "cert", "时钟异常可能干扰证书校验", "核对可信时间与证书有效期"),
    ("host.disks iowait", "host.blocked host.psi", "磁盘排队可能引发进程等待", "核对同一采样窗口内的进程与磁盘"),
    ("port library denied masked", "unit host.units dependency loop", "服务启动异常可能导致依赖失败", "核对首个失败单元及其下游依赖"),
)


def utc(value):
    """无年份、时区或有效日期时不推测时间。"""
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo:
            return stamp.astimezone(timezone.utc)
    except (AttributeError, ValueError, OverflowError):
        pass
    return None


def overview(report, pack):
    records = pack["records"]
    timeline, unknown = [], []
    buckets = {}
    by_code = {}
    for r in records:
        if r["status"] not in ("risk", "clue"):
            continue
        when = utc(r["time"])
        event = dict(ref=r["ref"], scope=r["scope"], source=r["source"], codes=r["codes"],
                     at=when.isoformat() if when else None)
        if r["scope"] == "history":
            entry = report["history"][int(r["ref"].split("/")[-1])]
            event["count"] = entry.get("count", 1)
            event["kind"] = "last_seen"
        else:
            event["kind"] = "observed"
        (timeline if when else unknown).append(event)
        for code in r["codes"]:
            by_code.setdefault(code, []).append(event)
    timeline.sort(key=lambda e: utc(e["at"]))
    # 只有本轮报告内的信号可互相关联。聚合快照是观测时间，不能据此断言先后因果。
    for left, right, title, check in LINKS:
        causes = [e for c in left.split() for e in by_code.get(c, ())]
        effects = [e for c in right.split() for e in by_code.get(c, ())]
        for a in causes:
            for b in effects:
                if a["source"] == "unit.journal" and b["source"] == "host.units":
                    unit = report
                    if a["ref"].startswith("/check/"):
                        unit = report["check"]
                    idx = int(a["ref"].split("/")[-2])
                    skill, entry = b["ref"].split("/")[-3::2]
                    if unit["unit_details"][idx].get("unit") != unit["skills"][int(skill)]["evidence"][int(entry)]:
                        continue
                if a["ref"] == b["ref"]:
                    continue
                scopes = {a["scope"], b["scope"]}
                if "simulation" in scopes and len(scopes) > 1:
                    continue
                past = "history" in scopes
                if past:
                    if len(scopes) != 1 or not a["at"] or not b["at"]:
                        continue
                    x,y = [report["history"][int(e["ref"].split("/")[-1])] for e in (a,b)]
                    if not x.get("boot_id") or x["boot_id"] != y.get("boot_id"):
                        continue
                if a["at"] and b["at"] and abs((utc(a["at"])-utc(b["at"])).total_seconds()) > 300:
                    continue
                scope = "history" if past else "simulation" if "simulation" in scopes else "current"
                buckets.setdefault((title, scope), dict(hypothesis=title, scope=scope,
                    refs=[a["ref"], b["ref"]], next_check=check))
                break
            if (title, "current") in buckets:
                break
    # 聚合统计只来自同一份报告。模型上下文不含设备路径、历史文本、命令或个人卡片。
    metrics = {}
    for name in ("cpu_pct", "memory_pct", "iowait_pct", "steal_pct"):
        values = [s.get(name) for s in report.get("samples", [])]
        values = [v for v in values if type(v) in (int, float) and isfinite(v)]
        if values:
            metrics[name] = dict(latest=values[-1], peak=max(values), samples=len(values))
    gaps = [r["ref"] for r in records if r["status"] == "unknown"]
    linked = {} if pack["excluded_check"] else report.get("check", {})
    if pack["excluded_check"]:
        gaps.append("/check")
    # 只取有定义的数值字段。诊断详情中的进程名、地址和配置原文留在本机。
    for prefix, part in (("", report), ("/check", linked)):
        for i, finding in enumerate(part.get("skills", [])):
            key = finding["id"]
            ref = f"{prefix}/skills/{i}"
            if not any(r["ref"] == ref or r["ref"].startswith(ref + "/") for r in records):
                continue
            rows = finding.get("evidence", [])
            if key == "host.resources" and rows:
                for name in ("cpu_pct", "memory_pct", "iowait_pct", "load1", "available_mib"):
                    value = rows[0].get("rates", {}).get(name)
                    if type(value) in (int,float) and isfinite(value):
                        metrics.setdefault(name, {})["snapshot"] = value
            elif key == "host.mounts":
                for name in ("used_pct", "inode_pct"):
                    values = [r.get(name) for r in rows if isinstance(r, dict)]
                    valid = [v for v in values if type(v) in (int,float) and 0 <= v <= 100]
                    if valid:
                        metrics[name] = dict(max_partition=max(valid))
            elif key == "ext.capacity":
                for row in rows:
                    if row.get("metric") in ("free_blocks_pct", "free_inodes_pct"):
                        metrics[row["metric"]] = dict(snapshot=row["free_pct"])
            elif key == "host.units" and finding["status"] != "unknown":
                metrics["failed_units"] = dict(count=len(rows) if finding["status"] == "risk" else 0)
        raw = part.get("gaps", [])
        gaps.extend(prefix+"/gaps/"+str(k) for k in (raw if isinstance(raw, dict) else range(len(raw))))
    profile = (linked if pack["mode"] == "live" else report).get("hardware", {})
    hardware = {k: profile[k] for k in ("threads", "ram_bytes", "gpu_count", "active_interfaces",
                                        "firmware", "kernel") if k in profile and pack["mode"] in ("check", "live")}
    return dict(checked=pack["checked"] or linked.get("checked"), hardware=hardware, schema="syst.overview/1", mode=pack["mode"], system=pack["system"], version=pack["version"],
                arch=pack["arch"], counts=dict(Counter(r["status"] for r in records)),
                metrics=metrics, timeline=timeline, undated=unknown, gaps=gaps,
                hypotheses=list(buckets.values()), conflicts=conflicts(records))


def conflicts(records):
    """历史报错与本轮正常可以同时成立，单独提示复核。"""
    result = []
    for skill, codes in (("fstab.references", {"wait"}), ("ext.capacity", {"full"})):
        clear = next((r for r in records if r["source"] == skill and r["status"] == "clear"), None)
        old = next((r for r in records if r["scope"] == "history" and codes.intersection(r["codes"])), None)
        if clear and old:
            result.append(dict(refs=[old["ref"], clear["ref"]], note="历史异常与当前检查结果不同，需核对时间和对象"))
    return result
