"""个人脚本清单、登记和报告规则入口，不加载原生脚本。"""
import argparse
import json
from pathlib import Path
import re
import stat
import sys

from card_io import read_snapshot, unique
from i18n import tr

SCHEMA = "syst.scripts/1"
LIMIT = 128 * 1024
EXAMPLE = {"schema": SCHEMA, "scripts": [
    {"id": "user.boot", "file": "check_boot.py", "purpose": "核对启动文件",
     "permission": "read", "enabled": False}
]}


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("仅接受普通文件，拒绝链接、重解析点及特殊文件")
    return info


def parse(raw, path):
    if len(raw) > LIMIT:
        raise ValueError("清单超过 128 KiB")
    doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if (not isinstance(doc, dict) or set(doc) != {"schema", "scripts"}
            or doc["schema"] != SCHEMA or not isinstance(doc["scripts"], list)
            or not 1 <= len(doc["scripts"]) <= 128):
        raise ValueError("需要 syst.scripts/1 清单，包含 1 至 128 项")
    seen, files, rows = set(), set(), []
    for i, row in enumerate(doc["scripts"], 1):
        if (not isinstance(row, dict) or set(row) != set(EXAMPLE["scripts"][0])
                or row["enabled"] is not False
                or not all(isinstance(row[k], str) for k in ("id", "file", "purpose", "permission"))
                or not re.fullmatch(r"user\.[a-z][a-z0-9_-]{0,47}", row["id"])
                or row["permission"] not in ("read", "write")
                or not row["purpose"].isprintable() or not row["purpose"].strip()
                or len(row["purpose"]) > 120):
            raise ValueError(f"第 {i} 项格式无效，请对照模板，enabled 只能为 false")
        name = row["file"]
        if (name.lower() == path.name.lower() or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}\.(?i:py|sh|ps1|syst)", name)
                or re.fullmatch(r"(?i:con|prn|aux|nul|com[0-9]|lpt[0-9])", name.split(".")[0])):
            raise ValueError(f"第 {i} 项仅允许同目录普通脚本文件名")
        if row["id"] in seen or name.lower() in files:
            raise ValueError(f"第 {i} 项编号或文件名重复")
        seen.add(row["id"])
        files.add(name.lower())
        rows.append(row)
    return rows


def preview(path):
    manifest = parse(read_snapshot(path, LIMIT), path)
    folder = path.parent.resolve(strict=True)
    rows = []
    for row in manifest:
        try:
            info = regular(folder / row["file"])
        except FileNotFoundError:
            state = "missing"
        else:
            state = "present" if info.st_size else "empty"
        rows.append(dict(row, state=state))
    return dict(schema="syst.scripts.preview/1", directory=str(folder),
                scripts=rows, read_only=True, authorized=False)


RULE_EXAMPLES = {
    "windows": ("核对 Windows 加载器", {"kernel": "present", "winload_efi": "empty"}),
    "macos": ("核对 macOS 版本文件与启动服务", {"version_plist": "present", "launchd": "present"}),
    "linux-logs": ("核对历史日志中的介质错误", {"block_medium": "observed"}),
    "linux": ("核对 Linux 包管理与引导状态", {"package_manager": "partial", "boot_health": "unknown"}),
}


def rule_template(folder, system):
    """在新目录内独占创建规则与清单，不覆盖、不登记，也不读取报告。"""
    return _write_rule(folder, system, *RULE_EXAMPLES[system])


def _write_rule(folder, system, purpose, fields):
    entry = dict(id="user.boot", file="boot.syst", purpose=purpose, permission="read", enabled=False)
    manifest = dict(schema=SCHEMA, scripts=[entry])
    rule = dict(schema="syst.check/1", system=system, all=fields)
    folder.mkdir(mode=0o700)
    for name, data in ((entry["file"], rule), ("scripts.json", manifest)):
        with (folder / name).open("x", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    return dict(schema="syst.scripts.template/1", system=system, directory=str(folder),
                manifest="scripts.json", rule=entry["file"], id=entry["id"], enabled=False,
                registered=False, authorized=False)


def show_batch(report):
    from i18n import get_mode, raw_output
    zh = get_mode() == "zh"
    with raw_output():
        print(report["system"], "SHA-256", report["report_sha256"])
        if report.get("scope") == "history":
            print(tr("只比较历史线索，未命中不能排除当前故障"))
        for row in report["rules"]:
            print(row["id"], ", ".join(f"{k}={v}" for k, v in sorted(row["expected"].items())))
            if report["evaluated"]:
                mismatches = [f"{k}={v}" for k, v in row["actual"].items() if row["expected"][k] != v]
                if mismatches:
                    print("  " + ("不符，实际为 " if zh else "Mismatch, observed ") + ", ".join(mismatches))
                else:
                    print("  " + ("条件吻合" if zh else "Match"))
        skipped = report["skipped"]
        print("跳过原生脚本" if zh else "Skipped native scripts", skipped["native"],
              "其他报告类型" if zh else "Other report types", skipped["other_system"])
        if report["evaluated"]:
            print("吻合" if zh else "Matched", report["matched_count"], "/", len(report["rules"]))
        else:
            print("仅预览。确认整组后追加 --confirm" if zh else "Preview. Confirm the batch with --confirm",
                  report["confirmation"])
        print("只读比较，不授权修复。" if zh else "Read-only comparison. No repair authorized.")


def main(argv):
    parser = argparse.ArgumentParser(prog="syst scripts", allow_abbrev=False, description=tr("管理禁用清单。check 比较单条规则，check-all 批量比较同类规则"))
    parser.add_argument("action", choices=("template", "derive", "preview", "register", "status", "unregister", "check", "check-all"))
    parser.add_argument("file", type=Path, nargs="?")
    parser.add_argument("--json", action="store_true", help=tr("以 JSON 输出结果"))
    parser.add_argument("--confirm", help=tr("提供对应操作预览中的确认码"))
    parser.add_argument("--id", help=tr("check 使用的规则编号"))
    parser.add_argument("--report", type=Path, help=tr("boot-files、capabilities 或离线日志探针导出的 JSON"))
    parser.add_argument("--rule", choices=RULE_EXAMPLES, help=tr("template 在新目录创建禁用规则和清单"))
    parser.add_argument("--field", action="append", default=[], help=tr("derive 选取一个报告字段，可重复指定"))
    args = parser.parse_args(argv)
    if args.field and args.action != "derive":
        parser.error(tr("--field 仅用于 derive"))
    if args.rule and args.action != "template":
        parser.error(tr("--rule 仅用于 template"))
    if args.action == "derive":
        if not args.report or args.id is not None or bool(args.file) != bool(args.field):
            parser.error(tr("derive 需要 --report，创建新目录时须指定 --field"))
    elif args.action == "check":
        if not args.file or not args.id or not args.report:
            parser.error("check 需要清单文件、--id 和 --report")
    elif args.action == "check-all":
        if not args.file or args.id is not None or not args.report:
            parser.error(tr("check-all 需要清单和 --report，不接受 --id"))
    elif args.id is not None or args.report is not None:
        parser.error(tr("--id 仅用于 check，--report 用于 derive、check 和 check-all"))
    if args.action in ("template", "preview", "register") and args.file is None:
        parser.error("需要指定清单文件")
    if args.action == "unregister" and args.file is not None:
        parser.error("撤销登记不接受文件路径")
    if args.confirm is not None and args.action not in ("register", "unregister", "check", "check-all"):
        parser.error(tr("--confirm 仅用于 register、unregister、check 或 check-all"))
    try:
        if args.action == "derive":
            from script_checks import derive_fields
            result = derive_fields(args.report, args.field)
            if args.file:
                for parent in args.file.absolute().parents:
                    if (".." in args.file.parts or parent.is_symlink()
                            or getattr(parent.lstat(), "st_file_attributes", 0) & 0x400):
                        raise ValueError("输出目录不能经过链接或上级跳转")
                _write_rule(args.file, result["system"], "Compare selected report fields", result["fields"])
                result.update(read_only=False, manifest="scripts.json", rule="boot.syst")
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(result["system"], "SHA-256", result["report_sha256"])
                for key, value in sorted(result["fields"].items()):
                    print(" ", key, "=", value)
                if args.file:
                    print(tr("已生成禁用的 boot.syst 与 scripts.json，未登记或执行"))
                elif result["fields"]:
                    print(tr("仅预览。指定新目录并用 --field 选取字段"))
                else:
                    print(tr("没有可选的历史证据码"))
            return 0
        if args.action == "check-all":
            from script_checks import check_all
            result = check_all(args.file, args.report, args.confirm)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                show_batch(result)
            return 0
        if args.action == "check":
            from script_checks import check
            result = check(args.file, args.id, args.report, args.confirm)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                if result.get("scope") == "history":
                    print(tr("只比较历史线索，未命中不能排除当前故障"))
                print(result["id"], result["system"], "报告 SHA-256", result["report_sha256"])
                for name, state in result["expected"].items():
                    print(name, "预期", state, "实际", result.get("actual", {}).get(name, "未比较"))
                if result["evaluated"]:
                    print("条件吻合" if result["matched"] else "条件不符", "仅供核对，不授权修复。")
                else:
                    print("仅预览。确认后追加 --confirm", result["confirmation"])
            return 0
        if args.action == "template":
            if args.rule:
                result = rule_template(args.file, args.rule)
                if args.json:
                    print(json.dumps(result, indent=2))
                else:
                    print(tr("已在新目录创建禁用的示例，未登记"), repr(str(args.file)))
                    print(tr("进入该目录，编辑 boot.syst 后运行 syst scripts preview scripts.json"))
                return 0
            if args.json:
                parser.error(tr("template 输出 JSON 时需要 --rule"))
            with args.file.open("x", encoding="utf-8") as stream:
                json.dump(EXAMPLE, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
            print("已创建清单模板。请把脚本放在清单所在目录，再运行 syst scripts preview。")
            return 0
        if args.action in ("status", "unregister"):
            from script_registry import inspect_registry
            report = inspect_registry(args.file, remove=args.action == "unregister", confirm=args.confirm)
        elif args.action == "register":
            from script_registry import register
            report = register(args.file, args.confirm)
        else:
            report = preview(args.file)
        if args.json:
            print(json.dumps(report, indent=2))
            return 0
        if args.action in ("status", "unregister"):
            if not report["registered"]:
                print("没有已登记的清单" if report["read_only"] else "已撤销登记，原脚本未改动。")
                return 0
            print("登记目录", repr(report["directory"]))
            for row in report["scripts"]:
                print(row["id"], row["file"], "已禁用")
            if args.action == "unregister":
                print("仅撤销登记，保留原脚本。确认后追加 --confirm", report["confirmation"])
            elif "matches" in report:
                print("与登记一致" if report["matches"] else "与登记不一致，请检查清单和脚本。")
            else:
                print("仅查看登记，未读取原脚本。")
            return 0
        states = {"missing": "缺失", "empty": "空文件", "present": "非空"}
        print("来源目录", "".join(c if c.isprintable() else "?" for c in report["directory"]))
        for row in report["scripts"]:
            access = "声明只读" if row["permission"] == "read" else "请求写入"
            print(row["id"], row["purpose"])
            print("  ", row["file"], states[row.get("state", "present")], access, "已禁用")
            rule = report.get("rules", {}).get(row["id"])
            if rule:
                print("   ", rule["system"], ", ".join(
                    f"{k}={v}" for k, v in sorted(rule["expected"].items())))
            if "sha256" in row:
                print("   SHA-256", row["sha256"])
        if args.action == "register":
            if report["registered"]:
                print("已登记禁用清单，未授权执行。")
            else:
                print("仅预览，未登记。确认后追加 --confirm", report["digest"])
            return 0
        print("仅核对清单和文件状态。未检查代码行为，未授权、注册或执行。")
        return 0
    except FileExistsError:
        if args.rule or args.action == "derive":
            print(tr("示例目录已存在，请换用新的目录名"), file=sys.stderr)
        elif args.action == "register":
            print("已有登记清单，拒绝覆盖", file=sys.stderr)
        else:
            print("文件已存在，请换用新文件名", file=sys.stderr)
    except (ValueError, RecursionError) as exc:
        print("清单无效", str(exc), file=sys.stderr)
    except OSError:
        print("无法访问清单或脚本文件，请检查路径和权限", file=sys.stderr)
    return 1
