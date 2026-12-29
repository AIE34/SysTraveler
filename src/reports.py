"""从可信目录的审计日志生成救援报告，限量读取并只展示允许的字段。"""
import argparse
from collections import deque
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys
import tempfile

LABELS = {"verification-incomplete": "启动验证未完成",
          "joint-approved": "已批准联合修复", "joint-cancelled": "已取消联合修复",
          "joint-verified": "联合修复配置复诊完成", "joint-stopped": "联合修复中止",
          "blank-install-ok": "空盘安装已回读校验，待启动验证",
          "migration-import": "数据导入并校验", "migration-export": "数据导出并校验",
          "install-ok": "重装整盘回读通过，等待原机启动验证",
          "repair-verified": "配置复查通过", "repair-restored": "已撤销修改",
          "login": "模拟启动到登录界面", "verified": "启动验证通过", "emergency": "启动异常",
          "overwrite-ok": "整盘校验通过", "restore": "已回滚副本", "boot-failed": "启动失败"}


def history(folder):
    """从最近的记录中提取操作结果和摘要，供报告及按文件应用修复使用。"""
    path = folder / "audit.jsonl"
    events = deque(maxlen=100)
    if not path.exists():
        return []
    with path.open(encoding="utf8") as src:
        for line in src:
            try:
                event = json.loads(line)
                action = event["action"]
                if not isinstance(action, str) or not re.fullmatch(r"[\w.-]{1,64}", action):
                    raise ValueError()
                stamp = datetime.fromtimestamp(event["time"], timezone.utc).isoformat(timespec="seconds")
                row = dict(time=stamp, action=action, result=LABELS.get(action, action))
                if action in ("verified", "boot-failed") and event.get("firmware") == "bios":
                    row["firmware"] = "bios"
                    row["result"] = "传统 BIOS " + row["result"] + "，未验证 UEFI 启动"
                for field in ("skill", "fault", "before", "after", "backup"):
                    value = event.get(field)
                    if isinstance(value, str) and re.fullmatch(r"[\w.-]{1,110}", value):
                        row[field] = value
                events.append(row)
            except (ValueError, TypeError, KeyError, OverflowError, OSError):
                events.append(dict(time="未知", action="invalid", result="记录不完整"))
    return list(events)


def export(folder):
    """从同一批事件生成 Markdown 与 JSON，分别通过临时文件替换旧报告。"""
    events = history(folder)
    report = dict(target=folder.name, events=events, scope="最近 100 条操作，配置复查不代表服务已恢复")
    lines = ["# 救援报告 · " + folder.name, "", report["scope"], ""]
    for entry in events:
        name = entry.get("skill", entry.get("fault", ""))
        lines.append(f'- {entry["time"]}　{name}　{entry["result"]}')
        if "before" in entry and "after" in entry:
            lines.append(f'  - 摘要 `{entry["before"][:12]}` → `{entry["after"][:12]}`')
        if "backup" in entry:
            lines.append('  - 备份 `' + entry["backup"] + '`')
    if not events:
        lines.append("尚无操作记录。")
    for suffix, data in (("md", "\n".join(lines)), ("json", json.dumps(report, ensure_ascii=False, indent=2))):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=folder, delete=False) as out:
            out.write(data + "\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, folder / ("report." + suffix))
    return report


def main(argv):
    from labdisk import LAB, registration
    from repair import case_path, locked_case
    parser = argparse.ArgumentParser(prog="syst report")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--case")
    target.add_argument("--simulation", action="store_true")
    target.add_argument("--lab", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        parser.error("请在 Linux 救援系统查看")
    if os.geteuid():
        return subprocess.call(["sudo", "--", "/usr/local/bin/syst", "report", *argv])
    if args.case is not None:
        lock = folder = case_path(args.case)
    else:
        registration()
        lock = LAB
        folder = LAB / "simulation" if args.simulation else LAB
    with locked_case(lock):
        if folder.is_symlink() or folder.stat().st_uid or folder.stat().st_mode & 0o077:
            raise ValueError("报告目录异常")
        export(folder)
        print((folder / ("report.json" if args.json else "report.md")).read_text(encoding="utf8"))
    return 0
