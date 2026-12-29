"""个人知识卡 JSON 交换。只处理数据，绝不加载脚本或覆盖现有记录。"""
import argparse
from contextlib import closing
import hashlib
import json
import os
import stat
from pathlib import Path
import sqlite3
import sys
from uuid import uuid4

import library
from i18n import tr

SCHEMA = "syst.cards/1"
LIMIT = 4 * 1024 * 1024
OPTIONS = {"mode", "system", "arch", "version", "code"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON 中存在重复编号或字段")
        result[key] = value
    return result


def parse(raw):
    if len(raw) > LIMIT:
        raise ValueError("文件超过 4 MiB，请分批导入")
    doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if (not isinstance(doc, dict) or set(doc) != {"schema", "cards"}
            or doc["schema"] != SCHEMA or not isinstance(doc["cards"], dict)):
        raise ValueError("需要 syst.cards/1 格式的个人卡文件")
    cards = doc["cards"]
    for key, row in cards.items():
        if not key.startswith("user.") or not isinstance(row, dict):
            raise ValueError("只允许新增个人卡")
        if not set(library.FIELDS) <= row.keys() <= set(library.FIELDS) | OPTIONS:
            raise ValueError("卡片字段缺失或包含不支持的字段，请对照模板")
        if any(row.get(k) is not None and not isinstance(row[k], str) for k in OPTIONS):
            raise ValueError("可选字段只能填写文本或 null")
        for field in ("arch", "system", "version"):
            if row.get(field):
                row[field] = row[field].strip().lower()
                if not row[field]:
                    raise ValueError("平台字段不能只填空格，请用空字符串表示不限")
        library.validate(key, row)
        if row.get("arch"):
            row["arch"] = library.ARCHES.get(row["arch"], row["arch"])
    return cards


def write_file(path, cards):
    raw = json.dumps({"schema": SCHEMA, "cards": cards}, ensure_ascii=False, indent=2)
    data = (raw + "\n").encode("utf-8")
    parse(data)
    with path.open("xb") as stream:
        stream.write(data)


def read_snapshot(path, limit=LIMIT):
    """对清单或个人卡做一次有界读取，拒绝读取期间已发生的变化。"""
    def unchanged(a, b):
        return (os.path.samestat(a, b) and a.st_size == b.st_size and a.st_mode == b.st_mode
                and a.st_mtime_ns == b.st_mtime_ns and a.st_ctime_ns == b.st_ctime_ns
                and a.st_nlink == b.st_nlink and not getattr(b, "st_file_attributes", 0) & 0x400)

    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("请选择常规 JSON 文件")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        # Windows 路径和句柄的时间戳来源可能不同，元数据仅在同类快照间比较。
        if (not stat.S_ISREG(before.st_mode) or not os.path.samestat(info, before)
                or info.st_size != before.st_size):
            raise ValueError("文件已变化，请重新预览")
        if before.st_size > limit:
            raise ValueError("文件超过 4 MiB，请分批导入" if limit == LIMIT else f"文件超过 {limit // 1024} KiB")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) != before.st_size or not unchanged(before, after)
                or not unchanged(info, path.lstat())):
            raise ValueError("文件已变化，请重新预览")
        return raw


def import_file(path, apply, expected=None):
    raw = read_snapshot(path)
    digest = hashlib.sha256(raw).hexdigest()
    if expected is not None and digest != expected.lower():
        raise ValueError(tr("个人卡文件摘要不符，请重新预览"))
    cards = parse(raw)
    conflicts = cards.keys() & library.changes().keys()
    if conflicts:
        raise ValueError(f"已有 {len(conflicts)} 个相同编号，整批取消。首个冲突 {min(conflicts)}")
    if not apply:
        for key, row in cards.items():
            print(row["title"], "·", key)
            scope = [f"{label} {row[field]}" for field, label in (
                ("mode", "场景"), ("system", "系统"), ("version", "版本"), ("arch", "架构")
            ) if row.get(field)]
            print("  适用范围  " + (" / ".join(scope) or "不限"))
            print("  关联证据  " + (row.get("code") or "仅手动检索"))
            for field, label in zip(library.FIELDS[1:], library.LABELS[1:]):
                print(f"  {label}  {row[field]}")
        print(f"预览 {len(cards)} 张，未写入。")
        print(tr("确认此版本时追加"), "--apply --expect-sha256", digest)
        return
    if cards:
        db_path = library.location()
        db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(db_path, timeout=2)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS cards (id TEXT PRIMARY KEY, data TEXT)")
            db.executemany("INSERT INTO cards (id,data) VALUES (?,?)",
                           ((k, json.dumps(v, ensure_ascii=False)) for k, v in cards.items()))
    print(f"已导入 {len(cards)} 张个人卡")


def main(argv):
    parser = argparse.ArgumentParser(prog="syst cards", description="个人知识卡交换，直接运行 syst cards 可交互编辑")
    parser.add_argument("action", choices=("template", "export", "import"))
    parser.add_argument("file", type=Path)
    parser.add_argument("--apply", action="store_true", help="确认写入导入的个人卡")
    parser.add_argument("--expect-sha256", metavar="SHA256", help=tr("导入前核对预览时的文件摘要"))
    args = parser.parse_args(argv)
    if args.expect_sha256 is not None and (args.action != "import" or not args.apply):
        parser.error(tr("--expect-sha256 需要 import --apply"))
    if args.apply and args.action != "import":
        parser.error("--apply 仅用于 import")
    try:
        if args.action == "import":
            import_file(args.file, args.apply, args.expect_sha256)
        else:
            if args.action == "template":
                cards = {"user." + uuid4().hex: dict(
                    title="离线检查启动分区", symptoms="启动时提示挂载失败",
                    counter="日志没有挂载错误", check="核对 fstab 和分区标识",
                    mode="offline", system="", arch="", version="", code=None)}
            else:
                cards = {k: v for k, v in library.changes().items() if k not in library.BASE and v}
            write_file(args.file, cards)
            print(f"已写出 {len(cards)} 张个人卡")
        return 0
    except FileExistsError:
        if args.action == "import":
            print("知识库配置目录与已有文件重名，请检查 XDG_CONFIG_HOME 或 APPDATA", file=sys.stderr)
        else:
            print("文件已存在，请换用新文件名", file=sys.stderr)
    except (OSError, ValueError, sqlite3.Error, RecursionError) as exc:
        print("知识卡操作失败", str(exc), file=sys.stderr)
    return 1
