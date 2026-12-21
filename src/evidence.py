"""从同一份报告生成版本化证据，保留原报告内的引用位置，禁止跨目标拼接。"""
from casebook import CARDS

SIGNALS = {
    "传统引导分区缺失": "bios_grub",
    "ARM 启动文件缺失": "arm_efi",
    "模块版本冲突": "vermagic",
    "动态地址分配超时": "dhcp_timeout",
    "路径报文过大": "mtu_path",
    "模拟根设备不可见": "virt_controller",
    "模拟未找到启动介质": "virt_firmware",
    "启动镜像加载异常": "initramfs",
    "服务单元被屏蔽": "masked",
    "服务覆盖配置无效": "override",
    "阵列降级": "raid",
    "阵列成员故障": "member",
    "逻辑卷缺失": "lvm",
    "加密卷未解锁": "luks",
    "交换空间激活失败": "swap",
    "网络文件系统超时": "nfs",
    "内核无法挂载根卷": "rootfs",
    "签名校验失败": "signature",
    "初始化程序缺失": "init",
    "证书有效期异常": "cert",
    "远程登录被拒": "ssh",
    "监听地址冲突": "port",
    "进程崩溃": "crash",
    "共享库加载失败": "library",
    "服务重启限速": "loop",
    "文件句柄不足": "fd",
    "连接跟踪表已满": "conntrack",
    "网络链路中断": "flap",
    "时间源不可用": "ntp",
    "微码更新失败": "microcode",
    "设备树加载失败": "dtb",
    "包配置中断": "dpkg",
    "包管理锁冲突": "aptlock",
    "网络配置解析异常": "netplan",
    "仓库元数据异常": "dnf",
    "启动镜像等待超时": "dracut",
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
    linked = report.get("check") or {}
    same = all(not report.get(k) or not linked.get(k) or report[k] == linked[k]
               for k in ("target", "boot_id", "uuid"))
    if mode == "live" and linked and same:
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
        if scope == "check":
            for i, detail in enumerate(part.get("unit_details", [])):
                labels = detail.get("journal", {}).get("signals", {})
                codes = [SIGNALS[label] for label in labels if label in SIGNALS]
                if codes:
                    record(f"{prefix}/unit_details/{i}/journal", "unit.journal", "clue",
                           codes, scope, part.get("checked"))
        for i, event in enumerate(part.get("extra_checks", [])):
            record(f"{prefix}/extra_checks/{i}", event["code"], "clue", [event["code"]],
                   scope, part.get("checked"))
        if scope == "live":
            from extra_checks import pressure_codes
            for i, sample in enumerate(part.get("samples", [])):
                codes = pressure_codes(sample)
                if sample.get("oom_kill", 0):
                    codes.append("oom")
                for name, threshold in (("cpu", 90), ("memory", 90), ("iowait", 20)):
                    if sample.get(name+"_pct", 0) >= threshold:
                        codes.append(name)
                if codes:
                    record(f"{prefix}/samples/{i}", "sampling", "clue", codes, scope, sample.get("time"))
    if mode in ("offline", "local_static"):
        for i, entry in enumerate(report.get("history", [])):
            record(f"/history/{i}", "history", "clue", [SIGNALS.get(entry["signal"])],
                   "history", entry.get("last"))
    if mode == "simulation":
        if report.get("silent_seconds", 0) >= 60:
            record("/silent_seconds", "serial", "clue", ["silent"], mode, None)
        for i, signal in enumerate(report.get("serial_signals", [])):
            record(f"/serial_signals/{i}", "serial", "clue", [SIGNALS.get(signal)], mode, None)
    # 只用采集时保存的目标属性。重放历史报告时不能混入复查机器的信息。
    snapshot = linked if mode == "live" and same else {}
    target = report.get("target_os") or snapshot.get("target_os") or {}
    arch = report.get("arch") or target.get("arch")
    return dict(excluded_check=bool(linked and not same), schema="syst.evidence/1", mode=mode, target=report.get("target"),
                os=report.get("os"), system=target.get("id"), version=target.get("version"),
                arch=arch, checked=report.get("checked"),
                records=records)
