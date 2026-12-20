"""从同一份报告生成版本化证据，保留原报告内的引用位置，禁止跨目标拼接。"""
from casebook import CARDS

SIGNALS = {
    "内存耗尽或 OOM 终止": "oom", "存储 I/O 错误": "io_error", "文件系统错误": "fs_error",
    "空间不足": "full", "挂载或设备等待失败": "wait", "systemd 单元失败": "unit",
    "内核崩溃": "panic", "只读重挂载": "readonly", "设备超时或重置": "reset",
    "内核卡死": "hang", "硬件异常": "hardware", "网络解析异常": "dns",
    "网络不可达": "unreachable", "单元依赖失败": "dependency", "启动异常": "emergency",
    "进入紧急模式": "emergency", "权限拒绝": "denied",
}
KNOWN = {tag for card in CARDS for tag in card.signals} | {"inventory", "unsupported"}
SCOPE = {"offline": {"offline", "offline_boot", "configuration"},
         "local_static": {"local_static", "configuration"}, "check": {"check"},
         "live": {"live"}, "simulation": {"simulation"}}


def features(skill, item):
    """只转换已注册探针的结构化字段，不将配置、设备名或任意日志拼入在线查询。"""
    if skill == "guest.boot":
        return [SIGNALS.get(item)]
    if skill == "fstab.references":
        return ["optional" if r == "missing" and item.get("optional") else r
                for r in item.get("reasons", ())]
    if skill == "configuration.files":
        return [item.get("key")]
    if skill == "ext.capacity":
        return [{"free_blocks_pct": "space", "free_inodes_pct": "inode"}.get(item["metric"])] if item["free_pct"] < 5 else []
    if skill == "host.mounts":
        return [tag for k, tag in (("used_pct", "space"), ("inode_pct", "inode"))
                if (item.get(k) or 0) >= 95]
    if skill == "host.network":
        return [code for code, active in (("link", not item["up"]), ("route", not item["default_routes"]),
                                          ("dns", item["nameservers"] == 0)) if active]
    if skill == "host.kernel":
        return [SIGNALS.get(s) for s in item["signals"]]
    if skill == "host.readonly":
        return ["readonly"]
    if skill == "host.pressure":
        return ["oom" if item.get("oom_kill") else item.get("metric", "").removesuffix("_pct")]
    if skill == "host.resources":
        return [name for name, limit in (("cpu", 90), ("memory", 90), ("iowait", 20))
                if item["rates"][name + "_pct"] >= limit]
    return [skill]


def normalize(report):
    """生成可复核的本地证据包。ref 是原始报告内的位置，未知项不作为肯定证据。"""
    mode = report.get("mode") or ("live" if "samples" in report else "unknown")
    records = []

    def record(ref, source, status, codes, scope, when):
        records.append(dict(ref=ref, source=source, status=status, codes=sorted(set(codes) & KNOWN),
                            scope=scope, time=when))

    groups = [("", report, mode)]
    if mode == "live" and report.get("check"):
        groups.append(("/check", report["check"], "check"))
    for prefix, part, scope in groups:
        for i, finding in enumerate(part.get("skills", [])):
            if finding.get("mode") not in SCOPE.get(scope, set()):
                continue
            key, state = finding["id"], finding["status"]
            ref = f"{prefix}/skills/{i}"
            when = part.get("checked") or part.get("started")
            if part.get("samples"):
                when = part["samples"][-1].get("time", when)
            if state == "clear" or not finding.get("evidence"):
                record(ref, key, state, [], scope, when)
                continue
            for n, item in enumerate(finding["evidence"]):
                status = item.get("status", state) if key == "fstab.references" else state
                codes = features(key, item) if status in ("risk", "clue") else []
                if codes or status == "unknown":
                    record(f"{ref}/evidence/{n}", key, status, codes, scope, when)
    if mode in ("offline", "local_static"):
        for i, entry in enumerate(report.get("history", [])):
            record(f"/history/{i}", "history", "clue", [SIGNALS.get(entry["signal"])],
                   "history", entry.get("last"))
    if mode == "simulation":
        for i, signal in enumerate(report.get("serial_signals", [])):
            record(f"/serial_signals/{i}", "serial", "clue", [SIGNALS.get(signal)], mode, None)
    return dict(schema="syst.evidence/1", mode=mode, target=report.get("target"),
                os=report.get("os"), arch=report.get("arch"), checked=report.get("checked"),
                records=records)
