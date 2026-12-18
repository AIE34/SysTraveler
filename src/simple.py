"""Plain-language results, with previous events kept separate from current checks."""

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
    "网络解析异常": "可能打不开部分网站",
    "网络不可达": "网络连接失败",
    "单元依赖失败": "部分系统功能启动失败",
    "启动异常": "系统启动异常",
    "权限拒绝": "操作权限受限",
}


def summary(report):
    findings = report.get("skills", [])
    issues = []
    for level in ("risk", "clue"):
        for item in findings:
            if item["status"] != level:
                continue
            message = MESSAGES.get(item["id"], "系统运行可能存在异常。")
            if item["id"] == "fstab.references" and any(
                    e.get("mount") in ("/", "/boot", "/boot/efi") and e.get("issue")
                    for e in item.get("evidence", [])):
                message = MESSAGES["boot.grub"]
            if message not in issues:
                issues.append(message)
    if report.get("risks") and not issues:
        issues.append("系统启动或存储设置可能有问题。")
    current = bool(issues)
    for event in report.get("history", []):
        issues.append("以前" + HISTORY.get(event["signal"], "出现过异常") + "。")
    if issues:
        return " ".join(issues[:3]) + (" 暂时无法自动修复。" if current else "")
    if not any(item["status"] == "clear" for item in findings):
        return "暂时无法判断这个系统是否正常。"
    return "已检查的部分暂未发现明显问题。"
