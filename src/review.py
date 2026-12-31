"""A portable, local handoff from allowlisted evidence and built-in cards."""
import argparse
from html import escape
import json
import os
from pathlib import Path
import stat
import sys

from i18n import get_mode, tr
from translations import EXACT


def summarize(path, system=None, cycle=False):
    from casebook import eligible
    from kb.repair import lookup, PLANS
    from platform_matrix import MATRIX
    from script_checks import decode, history_states, report_snapshot

    result = dict(schema="syst.review/1", authorized=False, read_only=True, cards=[])
    if cycle:
        from repair_report import compare
        record = compare(path)
        if system is not None or record["status"] == "rejected" or not record.get("profile"):
            raise ValueError
        return dict(result, scope="qemu_fstab", cycle=record)

    report = decode(report_snapshot(path))
    if report.get("schema") == "syst.boot_files/1":
        from boot_inventory import report_cards
        if "probe" in report:
            raise ValueError
        refs = report_cards(report, system)
        system = report["system"]
        result.update(scope="snapshot", system=system)
    else:
        if system is not None and system not in MATRIX:
            raise ValueError
        history_states(report)
        codes = report["result"]["codes"]
        result.update(scope="history", system=system, codes=codes)
        refs = {}
        for card in eligible(mode="offline", system=system):
            matches = sorted(set(card.signals).intersection(codes))
            if matches:
                refs[card.key] = matches
    cards = {card.key: card for card in eligible(mode="offline", system=system)}
    for key, reasons in refs.items():
        card = cards[key]
        row = dict(id=key, title=card.title, refs=reasons, counter=card.counter, check=card.check)
        if key in PLANS:
            row["plan"] = lookup(key, mode="offline", system=system)
        result["cards"].append(row)
    return result


def _text(zh, en):
    return zh if get_mode() == "zh" else en


def _copy(value, fallback):
    return value if get_mode() == "zh" else EXACT.get(value, fallback)


def sections(doc):
    if doc["scope"] == "qemu_fstab":
        from repair_report import render
        lines = render(doc["cycle"]).splitlines()
        yield lines[0], lines[1], lines[2:-1], []
        return
    for card in doc["cards"]:
        key = card["id"]
        title = _copy(card["title"], key)
        checks = [_text("先核对  ", "Next  ") + _copy(card["check"], "Review the original evidence and target."),
                  _text("排除条件  ", "Consider  ") + _copy(card["counter"], "Rule out other causes before acting.")]
        steps = []
        if "plan" in card:
            labels = (("prerequisite", "前提", "Before"), ("guidance", "处理", "Guidance"),
                      ("verification", "复核", "Verify"))
            for field, zh, en in labels:
                line = _copy(card["plan"][field], "")
                if line:
                    steps.append(_text(zh, en) + "  " + line)
            scope = " --system " + doc["system"] if doc["system"] else ""
            steps.append("syst search" + scope + " --plan " + key)
        yield title, key + " / " + ", ".join(card["refs"]), checks, steps


def heading(doc):
    scope = doc["scope"]
    if scope == "qemu_fstab":
        return (_text("挂载修复实验", "Mount repair lab"),
                _text("仅核对同一组 QEMU 实验记录，未验证实体设备或登录认证。",
                      "QEMU records only. Hardware and authentication unverified."))
    if scope == "history":
        title = _text("历史日志复核", "Log review")
    else:
        title = _text("启动文件复核", "Boot file review")
    return (title + " / " + (doc["system"] or "Linux"),
            _text("仅列出内置卡的复核线索。不能判定当前故障或授权修复。",
                  "Built-in review clues only. Current faults unverified. No repair authorized."))


def empty():
    return _text("未匹配到适用的内置卡。请核对报告范围，不能据此排除故障。",
                 "No matching built-in card. Check the report scope. Faults cannot be ruled out.")


STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f3f6f8;color:#172d3b;
font:16px/1.65 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:820px;margin:auto;padding:clamp(16px,4vw,40px)}
header{border-top:5px solid #05756a;padding:22px 0 14px}
b{color:#00695c;letter-spacing:.06em;font-size:14px}
h1{font-size:clamp(24px,4vw,34px);line-height:1.3;margin:12px 0}
h2{font-size:20px;margin:0 0 6px}p{margin:10px 0}
article{background:white;border:1px solid #ccd8df;border-radius:12px;padding:clamp(14px,3vw,25px);margin:14px 0}
code{font:14px/1.6 ui-monospace,monospace;color:#17556b}
summary{cursor:pointer;color:#00695c;font-weight:650;padding:8px 0}
details{border-top:1px solid #dae4e8;margin-top:16px}
footer{font-size:14px;color:#425a69;margin-top:24px}
@media print{body{background:white}article{break-inside:avoid}main{padding:0}}
"""


def html(doc):
    title, warning = heading(doc)
    language = _text("zh-CN", "en")
    body = []
    for name, refs, checks, steps in sections(doc):
        block = f"<article><h2>{escape(name)}</h2><code>{escape(refs)}</code>"
        block += "".join(f"<p>{escape(line)}</p>" for line in checks)
        if steps:
            label = _text("人工复核指引", "Manual review guide")
            block += f"<details open><summary>{label}</summary>"
            block += "".join(f"<p>{escape(line)}</p>" for line in steps)
            block += "</details>"
        body.append(block + "</article>")
    content = "".join(body) or f"<article>{escape(empty())}</article>"
    return f"""<!doctype html>
<html lang="{language}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} | SysTraveler</title><style>{STYLE}</style></head>
<body><main><header><b>SysTraveler / {_text("离线简报", "Offline brief")}</b>
<h1>{escape(title)}</h1><p>{escape(warning)}</p></header>{content}
<footer>{_text("未包含原始日志、个人卡片或目标路径。分享前请复核。", "Raw logs, personal cards and target paths omitted. Review before sharing.")}</footer>
</main></body></html>
"""


def save(path, document):
    if ".." in path.parts or path.suffix.lower() != ".html" or ":" in path.name:
        raise ValueError
    if os.name == "nt":
        reserved = os.path.isreserved(path) if hasattr(os.path, "isreserved") else path.is_reserved()
        if path.drive.startswith("\\\\") or reserved:
            raise ValueError
    path = path.absolute()
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        mode = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        parent = os.open(path.anchor, mode)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, mode, dir_fd=parent)
                os.close(parent)
                parent = child
            fd = os.open(path.name, flags, 0o600, dir_fd=parent)
        finally:
            os.close(parent)
    else:
        fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(document.encode("utf-8"))


def main(argv):
    parser = argparse.ArgumentParser(prog="syst report brief", allow_abbrev=False,
        description=_text("从离线报告或实验记录生成脱敏简报", "Build a redacted brief from offline evidence"))
    parser.add_argument("source", type=Path, help=_text("报告文件或实验目录", "Report file or lab directory"))
    parser.add_argument("--cycle", action="store_true", help=_text("核对 QEMU 实验目录", "Verify a QEMU lab directory"))
    parser.add_argument("--system", help=tr("目标发行版 ID"))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--html", type=Path, help=_text("新建独立的 HTML 文件", "Create a new HTML file"))
    group.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        doc = summarize(args.source, args.system, args.cycle)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print(_text("无法核对证据，请检查输入类型、系统及完整性。", "Check source type, system and evidence integrity."), file=sys.stderr)
        return 1
    if args.html:
        try:
            save(args.html, html(doc))
        except (OSError, ValueError):
            print(_text("请选择新建的 .html 文件，目录不能含链接。", "Choose a new .html file in a directory without links."), file=sys.stderr)
            return 1
        print(_text("已生成离线简报，分享前请复核。", "Offline brief created. Review before sharing."))
    elif args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    else:
        display(doc, sections(doc))
    return 0


def display(doc, items):
    from capabilities import wrap_brief
    from shutil import get_terminal_size
    lines = list(heading(doc))
    for name, refs, checks, steps in items:
        lines.extend(["", name, refs, *checks, *steps])
    if len(lines) == 2:
        lines.append(empty())
    for line in lines:
        print(wrap_brief(line, max(2, get_terminal_size().columns)))


def browse(select):
    """Review a single immutable projection, never re-open a changed source on export."""
    try:
        kind = select(tr("复核离线报告"), [
            (_text("日志或启动文件 JSON", "Logs or boot files (JSON)"), "snapshot"),
            (_text("QEMU 实验目录", "QEMU lab directory"), "cycle")])
        if not kind:
            return 0
        source = input(_text("  路径（回车返回） > ", "  Path (Enter to go back) > ")).strip()
        if not source:
            return 0
        try:
            doc = summarize(Path(source), cycle=kind == "cycle")
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            print(_text("无法核对证据，请检查输入类型、系统及完整性。",
                        "Check source type, system and evidence integrity."))
            return 1
        from capabilities import wrap_brief
        from shutil import get_terminal_size
        items = list(sections(doc))
        export = _text("另存为 HTML", "Save as HTML")
        while True:
            width = max(2, get_terminal_size().columns)
            print(wrap_brief(heading(doc)[1], width))
            if not items:
                print(wrap_brief(empty(), width))
            choices = []
            for i, (name, refs, *_rest) in enumerate(items):
                if doc["scope"] != "qemu_fstab" and "\n" in wrap_brief(name, max(2, width - 8)):
                    name = refs.split(" / ")[0]
                choices.append((name, i))
            action = select(heading(doc)[0], choices + [(export, "save")])
            if action is None:
                return 0
            if action == "save":
                dest = input(_text("  新文件名（.html，回车取消） > ",
                                   "  New .html path (Enter to cancel) > ")).strip()
                if not dest:
                    continue
                try:
                    save(Path(dest), html(doc))
                except (OSError, ValueError):
                    print(_text("请选择新建的 .html 文件，目录不能含链接。",
                                "Choose a new .html file in a directory without links."))
                else:
                    print(_text("已生成离线简报，分享前请复核。", "Offline brief created. Review before sharing."))
            else:
                display(doc, [items[action]])
    except EOFError:
        return 0
