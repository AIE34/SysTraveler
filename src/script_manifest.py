"""个人脚本清单只做静态预览，不读取脚本内容、不注册、不执行。"""
import argparse
import json
from pathlib import Path
import re
import stat
import sys

from card_io import unique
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


def preview(path):
    regular(path)
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("清单超过 128 KiB")
    doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if (not isinstance(doc, dict) or set(doc) != {"schema", "scripts"}
            or doc["schema"] != SCHEMA or not isinstance(doc["scripts"], list)
            or not 1 <= len(doc["scripts"]) <= 128):
        raise ValueError("需要 syst.scripts/1 清单，包含 1 至 128 项")
    folder = path.parent.resolve(strict=True)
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
        if (name.lower() == path.name.lower() or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}\.(?i:py|sh|ps1)", name)
                or re.fullmatch(r"(?i:con|prn|aux|nul|com[0-9]|lpt[0-9])", name.split(".")[0])):
            raise ValueError(f"第 {i} 项仅允许同目录普通脚本文件名")
        if row["id"] in seen or name.lower() in files:
            raise ValueError(f"第 {i} 项编号或文件名重复")
        seen.add(row["id"])
        files.add(name.lower())
        try:
            info = regular(folder / name)
        except FileNotFoundError:
            state = "missing"
        else:
            state = "present" if info.st_size else "empty"
        rows.append(dict(row, state=state))
    return dict(schema="syst.scripts.preview/1", directory=str(folder),
                scripts=rows, read_only=True, authorized=False)


def main(argv):
    parser = argparse.ArgumentParser(prog="syst scripts", description=tr("生成或预览脚本清单，不执行脚本"))
    parser.add_argument("action", choices=("template", "preview"))
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true", help=tr("以 JSON 输出预览"))
    args = parser.parse_args(argv)
    try:
        if args.action == "template":
            if args.json:
                parser.error("--json 仅用于 preview")
            with args.file.open("x", encoding="utf-8") as stream:
                json.dump(EXAMPLE, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
            print("已创建清单模板。请把脚本放在清单所在目录，再运行 syst scripts preview。")
            return 0
        report = preview(args.file)
        if args.json:
            print(json.dumps(report, indent=2))
            return 0
        states = {"missing": "缺失", "empty": "空文件", "present": "非空"}
        print("来源目录", "".join(c if c.isprintable() else "?" for c in report["directory"]))
        for row in report["scripts"]:
            access = "声明只读" if row["permission"] == "read" else "请求写入"
            print(row["id"], row["purpose"])
            print("  ", row["file"], states[row["state"]], access, "已禁用")
        print("仅核对清单和文件状态。未检查代码行为，未授权、注册或执行。")
        return 0
    except FileExistsError:
        print("文件已存在，请换用新文件名", file=sys.stderr)
    except (ValueError, RecursionError) as exc:
        print("清单无效", str(exc), file=sys.stderr)
    except OSError:
        print("无法访问清单或脚本文件，请检查路径和权限", file=sys.stderr)
    return 1
