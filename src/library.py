"""个人诊断卡覆盖层。保存在当前用户目录，不修改程序包或引入可执行代码。"""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from casebook import ARCHES, CARDS, MODES, SCENES, SYSTEMS, VERSIONS, ARCH, WINDOWS, MACOS
from kb.model import Card

BASE = {c.key: c for c in CARDS}
FIELDS = ("title", "symptoms", "counter", "check")
LABELS = ("标题", "典型表现和关键词", "排除条件", "下一步检查")
CODES = sorted({code for c in CARDS for code in c.signals})


def location():
    home = os.environ.get("XDG_CONFIG_HOME") or os.environ.get("APPDATA")
    root = Path(home) if home and Path(home).is_absolute() else Path.home()/".config"
    return root/"syst"/"cards.sqlite3"


def validate(key, data):
    if key not in BASE and not re.fullmatch(r"user\.[0-9a-f]{32}", key):
        raise ValueError("无效卡片编号")
    if data is None:
        return
    for name in FIELDS:
        text = data[name]
        if not isinstance(text, str) or not text.strip() or not text.isprintable() or len(text) > 240:
            raise ValueError("每项请填写 1 至 240 个可打印字符")
    if data.get("mode") not in (None, *MODES) or data.get("code") not in (None, *CODES):
        raise ValueError("无效场景或证据类型")
    for name in ("system", "arch", "version"):
        if data.get(name) and not re.fullmatch(r"[a-z0-9._-]{1,40}", data[name]):
            raise ValueError("平台字段仅接受字母、数字、点、横线与下划线")


def change(key, data=None, *, restore=False):
    """删除内置卡时只保存隐藏标记。恢复时删除个人覆盖记录。"""
    validate(key, data)
    path = location()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=2)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cards (id TEXT PRIMARY KEY, data TEXT)")
        if restore or (data is None and key not in BASE):
            db.execute("DELETE FROM cards WHERE id=?", (key,))
        else:
            db.execute("INSERT OR REPLACE INTO cards VALUES (?,?)",
                       (key, json.dumps(data, ensure_ascii=False)))


def changes():
    path = location()
    if not path.exists():
        return {}
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=1)) as db:
        result = {}
        for key, text in db.execute("SELECT id,data FROM cards"):
            data = json.loads(text)
            validate(key, data)
            result[key] = data
        return result


def scope_value(field, value):
    """只合并同一个平台的名称，不合并同系列发行版、版本或指令集。"""
    value = str(value or "").strip().lower()
    if field == "arch":
        return ARCHES.get(value, value)
    if field == "system":
        if value in WINDOWS:
            return "windows"
        if value in MACOS:
            return "macos"
        if value == "archlinux":
            return "arch"
    return value


def overlay(cards, context, browse, data):
    """内置卡只能改文案，不能扩大适用范围。个人卡可选绑定一个现有证据码。"""
    scope = {k: scope_value(k, context.get(k)) for k in ("mode", "system", "arch", "version")}
    result = {c.key: c for c in cards}
    allowed_codes = {code for card in result.values() for code in card.signals}
    for key, row in data.items():
        if row is None:
            result.pop(key, None)
            continue
        if key in BASE:
            if key not in result:
                continue
            signals = BASE[key].signals
        else:
            if any(row.get(k) and (value or not browse) and scope_value(k, row[k]) != value
                   for k, value in scope.items()):
                continue
            # 个人卡不扩大内置证据的适用范围。跨平台时仍允许手动查看说明。
            signals = (row["code"],) if row.get("code") in allowed_codes else ()
        result[key] = Card(key, signals, *(row[k] for k in FIELDS))
    return tuple(result.values())


def edit(select, card=None, previous=None):
    row = dict(previous or {})
    for name, label in zip(FIELDS, LABELS):
        old = getattr(card, name, "")
        value = input(f"  {label}" + ("（回车保留）" if old else "") + " > ").strip()
        row[name] = value or old
    key = card.key if card else "user." + uuid4().hex
    if key not in BASE:
        mode = select("适用场景", [("全部", "*"), ("实时", "live"), ("本机检查", "check"),
                     ("离线", "offline"), ("本机静态", "local_static"), ("模拟启动", "simulation")])
        if not mode:
            return
        row["mode"] = None if mode == "*" else mode
        for name, label in (("system","系统 ID"), ("version","版本"), ("arch","架构")):
            old = row.get(name) or ""
            row[name] = input(f"  {label}（当前 {old or '不限'}，回车保留，* 清空） > ").strip().lower() or old
            if row[name] == "*":
                row[name] = ""
        row["arch"] = ARCHES.get(row["arch"], row["arch"])
        code = select("关联证据", [("仅手动检索", "*")] + [
            (c.title + " · " + tag, tag) for c in CARDS for tag in c.signals])
        if not code:
            return
        row["code"] = None if code == "*" else code
    validate(key, row)
    if input("  [1] 保存   [0] 取消 > ").strip() == "1":
        change(key, row)
        print("  已保存", key)


def manage(select):
    from i18n import get_mode
    while True:
        try:
            data = changes()
            cards = overlay(CARDS, {}, True, data)
            title = f"本地知识库 · {len(cards)} 张" if get_mode() == "zh" else f"Local cards ({len(cards)})"
            action = select(title, [
                ("浏览和编辑", "view"), ("查找卡片", "find"), ("添加卡片", "add"), ("恢复内置卡", "restore"),
                ("复核离线报告", "brief")])
            if not action:
                return 0
            if action == "brief":
                from review import browse
                browse(select)
                continue
            if action == "add":
                edit(select)
                continue
            if action == "restore":
                key = select("恢复内置卡", [(BASE[k].title, k) for k in data if k in BASE])
                if key and input("  [1] 恢复原版   [0] 取消 > ").strip() == "1":
                    change(key, restore=True)
                continue
            term = input("  关键词 > ").strip().lower() if action == "find" else ""
            c = select("选择卡片", [(("个人 · " if x.key in data else "") + x.title, x)
                                   for x in cards if term in (x.key+" "+x.text).lower()])
            if not c:
                continue
            print(" ", c.key, " · ", c.title)
            for name, label in zip(FIELDS[1:], LABELS[1:]):
                print(" ", label, " · ", getattr(c, name))
            if c.key in BASE:
                family = c.key.split(".")[0]
                print("  场景 ·", " / ".join(SCENES[c.key]))
                print("  平台 ·", " / ".join(SYSTEMS.get(c.key, SYSTEMS.get(family, ("Linux",)))),
                      " ".join(VERSIONS.get(c.key, ())), ARCH.get(family, ""))
            else:
                print("  适用范围 ·", " / ".join(data[c.key].get(k) or "不限"
                                              for k in ("mode","system","version","arch")))
            print("  证据 ·", " / ".join(c.signals) or "仅手动检索")
            if c.user_phrases:
                from kb.model import hint_lines
                print("  口述示例 ·", " / ".join(c.user_phrases))
                for label, text in hint_lines(c.hints()):
                    print(" ", label, "·", text)
            op = input("  [1] 编辑   [2] 删除   [0] 返回 > ").strip()
            if op == "1":
                edit(select, c, data.get(c.key))
            elif op == "2":
                prompt = "隐藏内置卡（可恢复）" if c.key in BASE else "永久删除个人卡"
                if input(f"  [1] {prompt}   [0] 取消 > ").strip() == "1":
                    change(c.key)
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            print("  知识库操作失败 ·", str(exc))
            if not isinstance(exc, ValueError):
                return 1
