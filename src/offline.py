"""Offline evidence, never process statistics from the rescue host."""
import re
from datetime import datetime
from pathlib import Path

from storage import EXT, debug_read, recheck
from targets import regular

LOGS = ("var/log/syslog", "var/log/messages", "var/log/kern.log", "var/log/boot.log")
SIGNALS = {
    "内存耗尽或 OOM 终止": r"out of memory: killed process|oom-kill:|invoked oom-killer",
    "存储 I/O 错误": r"\bi/o error\b|blk_update_request: i/o",
    "文件系统错误": r"ext[234]-fs error|xfs.*corruption",
    "空间不足": r"no space left on device",
    "挂载或设备等待失败": r"failed to mount|timed out waiting for device",
    "内核崩溃": r"kernel panic - not syncing",
}


def directory_text(root, name):
    if not regular(root, name):
        return None
    with (root / name).open("rb") as stream:
        length = stream.seek(0, 2)
        if length > 65536 and name == "etc/fstab":
            return None
        stream.seek(max(0, length - 65536))
        return stream.read(65536).decode(errors="replace")


def disk_text(device, name):
    if "Type: regular" not in debug_read(device, "stat /" + name):
        return None
    return debug_read(device, "cat /" + name, log_tail=name in LOGS)


def filesystem(text, report):
    fields = dict(re.findall(r"^([^:\n]+):\s*([^\n]+)", text, re.M))
    facts = report["filesystem"]
    for key in ("Filesystem state", "Last mount time", "Last write time"):
        if key in fields:
            facts[key] = fields[key]
    if "Filesystem state" not in facts:
        report["gaps"].append("文件系统状态不可用")
    elif facts["Filesystem state"].lower() != "clean":
        report["risks"].append("文件系统状态非 clean，需进一步检查")
    if "needs_recovery" in fields.get("Filesystem features", ""):
        report["risks"].append("日志待回放，不能据此断定文件系统损坏")
    for item, label in (("blocks", "块"), ("inodes", "inode")):
        count = fields.get(item[:-1].capitalize() + " count", "")
        free = fields.get("Free " + item, "")
        if count.isdigit() and free.isdigit() and 0 <= int(free) <= int(count) and int(count):
            pct = 100 * int(free) / int(count)
            facts["free_" + item + "_pct"] = round(pct, 2)
            if pct < 5:
                report["risks"].append(f"空闲{label}不足 5%（含保留空间）")
        else:
            report["gaps"].append(label + " 用量未知")


def mounts(text, rows, report):
    for number, line in enumerate(text.splitlines(), 1):
        parts = line.partition("#")[0].split()
        if not parts:
            continue
        if len(parts) < 4:
            report["risks"].append(f"fstab 第 {number} 行字段不完整")
            continue
        key, _, uid = parts[0].partition("=")
        if key not in ("UUID", "PARTUUID", "LABEL", "PARTLABEL") or not uid or not rows:
            report["gaps"].append(f"fstab 第 {number} 行未核对设备")
            continue
        normalize = str.lower if key.endswith("UUID") else str
        hits = [r for r in rows if normalize(r.get(key.lower(), "")) == normalize(uid)]
        report["mount_checks"].append({"line": number, "mount": parts[1],
                                       "matches": [r["path"] for r in hits]})
        optional = bool({"nofail", "noauto"} & set(parts[3].split(",")))
        if len(hits) != 1 or (hits[0]["protected"] and report.get("mode") != "local_static") or (
                parts[1] == "/" and hits[0]["path"] != report["target"]):
            why = "当前未发现" if not hits else "标识重复、受保护或根设备不符"
            msg = f"fstab 第 {number} 行 {parts[1]} · {why}"
            if optional:
                report["gaps"].append(msg + "（可选挂载）")
            else:
                report["risks"].append(msg + "，请核对原机存储拓扑")


def assess(row, rows):
    if not row["selectable"] or not row["os"] or row["os"]["id"] == "windows":
        raise ValueError("离线评估仅支持已识别的 Linux 根目录或未挂载 ext 分区")
    report = new_report("offline", row["path"], row["os"]["name"])
    if "device" in row:
        row = recheck(row, rows)
        if row["mounts"] or row["fs"] not in EXT:
            raise ValueError("仅检查未挂载 ext 分区，已挂载时请指定离线系统根目录")
        path = row["path"]
        report["uuid"] = row["uuid"]
        header = debug_read(path, "show_super_stats -h")
        if row["uuid"] and not re.search(r"^Filesystem UUID:[ \t]+" + re.escape(row["uuid"]) + r"$", header, re.M | re.I):
            raise ValueError("目标 UUID 无法复核")
        filesystem(header, report)
        read = lambda name: disk_text(path, name)
    else:
        report["gaps"].append("目录模式不推算原分区容量或文件系统状态")
        read = lambda name: directory_text(Path(row["path"]), name)
    return collect(report, rows, read)


def new_report(mode, path, name):
    return {"mode": mode, "target": path, "os": name,
              "checked": datetime.now().astimezone().isoformat(timespec="seconds"),
              "boot": "running" if mode == "local_static" else "unknown", "live_metrics": None, "filesystem": {}, "risks": [],
              "history": [], "gaps": [], "sources": [], "mount_checks": []}


def local_static(row, rows):
    if "/" not in row["mounts"]:
        raise ValueError("未确认当前根分区")
    report = new_report("local_static", row["path"], (row["os"] or {}).get("name", "Linux"))
    return collect(report, rows, lambda name: directory_text(Path("/"), name))


def collect(report, rows, read):
    for name in ("etc/fstab", *LOGS):
        try:
            text = read(name)
        except OSError:
            text = None
        if text is None:
            report["gaps"].append(name + " 缺失、超限或不可读")
            continue
        report["sources"].append(name)
        if name == "etc/fstab":
            mounts(text, rows, report)
            continue
        groups = {}
        for line in text.splitlines():
            for symptom, pattern in SIGNALS.items():
                if not re.search(pattern, line, re.I):
                    continue
                match = re.search(r"\bdev(?:ice)?[ :]+([a-zA-Z0-9_.-]{1,32})\b", line)
                device = match[1] if match else ""
                if re.fullmatch(r"fd\d+", device) and symptom == "存储 I/O 错误":
                    symptom = "软驱 I/O 错误（外设）"
                entry = groups.setdefault((symptom, device), {"signal": symptom, "source": name,
                                                             "device": device, "count": 0})
                stamp = re.match(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?|\w{3}\s+\d{1,2} \d\d:\d\d:\d\d)", line)
                entry["count"] += 1
                entry["last"] = stamp[1] if stamp else "时间未知"
        report["history"].extend(groups.values())
    clear = "未见明确静态异常" if report["mode"] == "local_static" else "未见明确异常，启动能力未知"
    report["assessment"] = ("发现静态风险" if report["risks"] else
                            "发现历史异常线索" if report["history"] else clear)
    return report
