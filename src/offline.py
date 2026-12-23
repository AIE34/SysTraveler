"""从目标系统文件提取离线证据，不将救援机当前负载归给被救援系统。"""
import re
import subprocess
from remedies import RULES
from history import journal_history
from unitfiles import static_unit, validate
from datetime import datetime
from pathlib import Path

from bootfiles import artifacts
from skills import FREE_LIMIT, REGISTRY
from storage import EXT, debug_read, recheck
from targets import regular
from symptoms import SIGNALS

BASE_LOGS = ("var/log/syslog", "var/log/messages", "var/log/kern.log", "var/log/boot.log")
LOGS = BASE_LOGS + tuple(name + ".1" for name in BASE_LOGS)


def directory_text(root, name):
    if not regular(root, name):
        return None
    with (root / name).open("rb") as stream:
        length = stream.seek(0, 2)
        if length > 65536 and name not in LOGS:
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
            pct = round(100 * int(free) / int(count), 2)
            facts["free_" + item + "_pct"] = pct
            if pct < FREE_LIMIT:
                report["risks"].append(f"空闲{label}不足 5%（含保留空间）")
        else:
            report["gaps"].append(label + " 用量未知")


def apply_skills(text, rows, report):
    """将挂载检查明细并入报告，分别保留异常和缺少证据的条目。"""
    mode = report.get("mode", "offline")
    results = REGISTRY.run(mode, fstab=text, rows=rows, target=report["target"],
                           local=mode == "local_static", filesystem=report.get("filesystem", {}))
    report["fstab_readable"] = text is not None
    report["skills"] = results
    for result in results:
        if result["id"] != "fstab.references":
            continue
        for item in result["evidence"]:
            report["mount_checks"].append(item)
            if not item["issue"]:
                continue
            msg = f"fstab 第 {item['line']} 行 {item['mount']} · {item['issue']}"
            if item["optional"]:
                msg += "（可选挂载）"
            report["risks" if item["status"] == "risk" else "gaps"].append(msg)


def assess(row, rows, unit=None, *, probe=None):
    """分区需重新匹配设备并核对文件系统标识，目录模式只能使用可读取的文件。"""
    if unit is not None:
        validate(unit)
    if not row["selectable"] or not row["os"] or row["os"]["id"] == "windows":
        raise ValueError("离线评估仅支持已识别的 Linux 根目录或未挂载 ext 分区")
    report = new_report("offline", row["path"], row["os"]["name"])
    report["target_os"] = row["os"]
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
    if probe is not None:
        from routing import static_probe
        report["probe_result"] = static_probe(probe,read,rows,row["path"])
        return report
    collect(report, rows, read)
    try:
        history = journal_history(row, read)
        report["sources"].append("system.journal")
        report["history"].extend(history)
        if history and not report["risks"]:
            report["assessment"] = "发现历史异常线索"
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        reason = str(exc) if type(exc) is ValueError else type(exc).__name__
        report["gaps"].append("离线 journal · " + reason)
    try:
        files = artifacts(row, rows, report["mount_checks"], disk_text if "device" in row else directory_text)
        findings = REGISTRY.run("offline_boot", artifacts=files)
    except (OSError, ValueError) as exc:
        findings = REGISTRY.run("offline_boot", gap=str(exc))
    if unit is not None:
        report["unit_detail"] = static_unit(unit, read, report["history"])
    report["skills"].extend(findings)
    from extra_checks import static_events
    report["extra_checks"] = static_events(report)
    for item in findings:
        if item["status"] == "risk":
            report["risks"].append(item["summary"])
            report["assessment"] = "发现静态风险"
        elif item["status"] == "unknown" and not report["risks"] and not report["history"]:
            report["assessment"] = "证据不足，需进一步核对"
    return report


def new_report(mode, path, name):
    return {"mode": mode, "target": path, "os": name,
              "checked": datetime.now().astimezone().isoformat(timespec="seconds"),
              "boot": "running" if mode == "local_static" else "unknown", "live_metrics": None, "filesystem": {}, "risks": [],
              "history": [], "gaps": [], "sources": [], "mount_checks": []}


def local_static(row, rows):
    """只检查当前系统的静态配置与日志，不把它当成可写的离线目标。"""
    if "/" not in row["mounts"]:
        raise ValueError("未确认当前根分区")
    report = new_report("local_static", row["path"], (row["os"] or {}).get("name", "Linux"))
    from host import local_identity
    report["target_os"] = local_identity()
    return collect(report, rows, lambda name: directory_text(Path("/"), name))


def collect(report, rows, read):
    """通过调用方提供的读取函数汇总证据，使目录、分区和副本共用检查规则。"""
    fstab = None
    for name in ("etc/fstab", *LOGS):
        try:
            text = read(name)
        except OSError:
            text = None
        if text is None:
            if not name.endswith(".1"):
                report["gaps"].append(name + " 缺失、超限或不可读")
            continue
        report["sources"].append(name)
        if name == "etc/fstab":
            fstab = text
            continue
        groups = {}
        for line in text.splitlines():
            for symptom, pattern in SIGNALS.items():
                if not re.search(pattern, line, re.I):
                    continue
                match = re.search(r"\bdev(?:ice)?[ :]+([a-zA-Z0-9_.-]{1,32})\b", line)
                device = match[1] if match else ""
                if symptom == "systemd 单元失败":
                    device = re.search(r"systemd\[\d+\]:\s+(\S+): Failed with result", line, re.I)[1]
                if re.fullmatch(r"fd\d+", device) and symptom == "存储 I/O 错误":
                    symptom = "软驱 I/O 错误（外设）"
                entry = groups.setdefault((symptom, device), {"signal": symptom, "source": name,
                                                             "device": device, "count": 0})
                stamp = re.match(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?|\w{3}\s+\d{1,2} \d\d:\d\d:\d\d)", line)
                entry["count"] += 1
                entry["last"] = stamp[1] if stamp else "时间未知"
        report["history"].extend(groups.values())
    apply_skills(fstab, rows, report)
    from extra_checks import static_events
    report["extra_checks"] = static_events(report)
    files = {}
    for rule in RULES[1:]:
        try:
            files[rule.path] = read(rule.path)
        except OSError:
            continue
    result, = REGISTRY.run("configuration", files=files)
    report["skills"].append(result)
    report["config_faults"] = result["evidence"] if result["status"] == "risk" else []
    report["repair_candidates"] = ["repair." + item["key"] for item in report["config_faults"]]
    if any(item["mount"] in ("/boot", "/boot/efi") and item["status"] == "risk"
           for item in report["mount_checks"]):
        report["repair_candidates"].insert(0, "repair.boot")
    for fault in report["config_faults"]:
        report["risks"].append(fault["label"] + " · /" + fault["path"])
    has_logs = any(source in LOGS for source in report["sources"])
    if not has_logs:
        report["gaps"].append("未取得历史文本日志，无法判断过去的启动异常")
    clear = "未见明确静态异常" if report["mode"] == "local_static" else "未见明确异常，启动能力未知"
    report["assessment"] = ("发现静态风险" if report["risks"] else
                            "发现历史异常线索" if report["history"] else
                            "证据不足，需进一步核对" if not has_logs or any(
                                s["status"] in ("unknown", "clue") for s in report["skills"]) else clear)
    return report
