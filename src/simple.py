"""将技术证据转成面向用户的影响说明，分开呈现本次发现和历史记录。"""
import re

from i18n import bullet, sep, tr

MESSAGES = {
    "host.units": "部分系统功能未能正常启动。",
    "host.mounts": "可用存储空间不足。",
    "ext.capacity": "可用存储空间不足。",
    "host.blocked": "部分程序可能停止响应。",
    "host.psi": "系统响应可能变慢。",
    "host.resources": "系统响应可能变慢。",
    "host.pressure": "系统响应可能变慢。",
    "host.processes": "运行中的程序可能拖慢电脑。",
    "host.disks": "文件读写可能较慢。",
    "host.readonly": "部分文件可能无法保存。",
    "host.network": "网络连接可能受限。",
    "host.kernel": "系统运行时记录了异常。",
    "boot.grub": "系统可能无法正常启动。",
    "fstab.references": "系统可能找不到所需的存储设备。",
}

HISTORY = {
    "内存耗尽或 OOM 终止": "可用内存不足",
    "存储 I/O 错误": "文件读写失败",
    "软驱 I/O 错误（外设）": "软盘驱动器读写失败",
    "文件系统错误": "文件存储异常",
    "空间不足": "存储空间不足",
    "挂载或设备等待失败": "存储设备未能就绪",
    "systemd 单元失败": "部分系统功能运行失败",
    "内核崩溃": "系统意外停止运行",
    "只读重挂载": "文件写入受限",
    "设备超时或重置": "存储设备响应异常",
    "内核卡死": "系统停止响应",
    "硬件异常": "硬件运行异常",
    "网络解析异常": "无法找到网络地址",
    "网络不可达": "网络连接失败",
    "服务未能启动": "部分服务未启动",
    "服务环境或程序缺失": "服务启动路径或环境文件需要检查",
    "服务标准流设置失败": "服务未能连接输入或输出",
    "单元依赖失败": "部分系统功能启动失败",
    "启动异常": "系统启动异常",
    "权限拒绝": "操作权限受限",
}


def history_lines(events):
    """保留日志本身的时间信息，避免把历史异常误报为当前故障。"""
    groups = {}
    for event in events:
        label = tr(HISTORY.get(event["signal"], "系统运行异常"))
        stamps = groups.setdefault(label, [])
        # 日志未记录年份时保留原日期，避免把往年的故障误报为近期事件。
        stamp = event.get("last", "")
        match = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2})", stamp or "")
        if match:
            stamps.append(" ".join(match.groups()))
    for label, stamps in groups.items():
        yield label + ("  " + sep() + "  " + max(stamps) if stamps else "")


def summary(report):
    """根据本次检测和历史线索组织说明，不向用户展示原始配置或日志。"""
    findings = report.get("skills", [])
    issues = [tr(item["symptom"]) for item in report.get("config_faults", [])]
    for level in ("risk", "clue"):
        for item in findings:
            if item["status"] != level:
                continue
            if item["id"] == "configuration.files" and report.get("config_faults"):
                continue
            message = MESSAGES.get(item["id"], "系统运行可能存在异常。")
            if item["id"] == "fstab.references" and any(
                    e.get("mount") in ("/", "/boot", "/boot/efi") and e.get("issue")
                    for e in item.get("evidence", [])):
                message = MESSAGES["boot.grub"]
            translated = tr(message)
            if translated not in issues:
                issues.append(translated)
    if report.get("risks") and not issues:
        issues.append(tr("系统启动或存储设置可能有问题。"))
    fs_facts = report.get("filesystem") or {}
    if (fs_facts.get("Filesystem state") == "dirty" or (
            isinstance(fs_facts.get("num_devices"), int) and fs_facts["num_devices"] != 1)):
        note = tr("文件存储异常，建议先核实后再处理。")
        if note not in issues:
            issues.append(note)
    mark = bullet()
    if issues:
        lines = [tr("本次检查   ·   发现异常线索"), ""]
        lines.extend(f"  {mark}  " + message for message in issues)
        lines.append("\n  " + tr("这些问题暂不支持自动修复。"))
    elif not any(s["status"] == "clear" for s in findings):
        lines = [tr("本次检查   ·   暂时无法判断系统状态")]
    else:
        lines = [tr("本次检查   ·   已检查的项目未发现明显异常")]
    if report.get("history"):
        lines += ["", tr("历史记录   ·   不代表当前仍有故障")]
        lines.extend(f"  {mark}  " + event for event in history_lines(report["history"]))
    return "\n  ".join(lines)
