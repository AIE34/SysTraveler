"""显式注册禁用的脚本清单。只保存元数据与摘要，无加载、执行或授权入口。"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import library
from script_checks import RULE_LIMIT, conditions
from script_manifest import LIMIT, SCHEMA, parse

SCRIPT_LIMIT = 1024 * 1024


def location():
    return library.location().with_name("registered-scripts.json")


def trusted(folder):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("此平台暂不支持注册权限检查，请使用 preview")
    if not folder.is_absolute() or ".." in folder.parts:
        raise ValueError("需要绝对目录，路径中不能包含上级跳转")
    uid = os.geteuid()
    for parent in reversed([folder, *folder.parents]):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid):
            raise ValueError("目录属主不可信或路径经过链接")
        if info.st_mode & 0o022 and not (parent != folder and info.st_uid == 0
                                       and info.st_mode & stat.S_ISVTX):
            raise ValueError("目录允许其他用户写入")
    if info.st_uid != uid:
        raise ValueError("目录必须归当前用户所有")


def _unchanged(before, after):
    return (os.path.samestat(before, after) and before.st_size == after.st_size
            and before.st_mode == after.st_mode and before.st_nlink == after.st_nlink
            and before.st_uid == after.st_uid and before.st_gid == after.st_gid
            and before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns)


def read_file(path, limit, *, observed=None):
    # O_NONBLOCK 防止在检查与打开之间被替换为管道时阻塞。
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("只允许普通文件")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(fd)
        if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                or not _unchanged(info, actual) or actual.st_uid != os.geteuid()
                or actual.st_mode & 0o022):
            raise ValueError("文件属主、链接数或写权限不符合要求")
        if not 0 < actual.st_size <= limit:
            raise ValueError("文件为空或超过大小限制")
        data = stream.read(limit + 1)
        if (len(data) != actual.st_size or not _unchanged(actual, os.fstat(fd))
                or not _unchanged(actual, path.lstat())):
            raise ValueError("读取期间文件已变化，请重新核对")
        if observed is not None:
            observed[path] = actual
        return data


def digest(snapshot):
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


def snapshot(path):
    path = path.absolute()
    trusted(path.parent)
    observed = {}
    manifest = parse(read_file(path, LIMIT, observed=observed), path)
    rows = []
    rules = {}
    for row in manifest:
        if row["permission"] != "read":
            raise ValueError("仅允许登记声明只读的脚本")
        rule = row["file"].lower().endswith(".syst")
        raw = read_file(path.parent / row["file"], RULE_LIMIT if rule else SCRIPT_LIMIT,
                        observed=observed)
        if rule:
            system, expected = conditions(raw)
            rules[row["id"]] = dict(system=system, expected=expected)
        rows.append(dict(row, sha256=hashlib.sha256(raw).hexdigest()))
    # 后续条目读取期间，清单或先前文件可能已被更新。
    trusted(path.parent)
    if any(not _unchanged(before, source.lstat()) for source, before in observed.items()):
        raise ValueError("核对清单期间文件已变化，请重新预览")
    return dict(schema="syst.scripts.registry/1", directory=str(path.parent), scripts=rows), rules


def save(data):
    target = location()
    # 先校验已有父目录，再逐级创建缺失的私有目录。
    folder = target.parent
    pending = []
    while not folder.exists():
        pending.append(folder)
        folder = folder.parent
    trusted(folder)
    for parent in reversed(pending):
        parent.mkdir(mode=0o700)
        trusted(parent)
    with tempfile.NamedTemporaryFile(dir=target.parent, mode="w", encoding="utf-8",
                                     delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(data, stream, ensure_ascii=True, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
            os.link(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)


def register(path, confirm):
    data, rules = snapshot(path)
    token = digest(data)
    if confirm is not None:
        if token != confirm:
            raise ValueError("确认摘要不符，请重新预览")
        save(data)
    return dict(data, rules=rules, digest=token, registered=confirm is not None,
                authorized=False, read_only=confirm is None)


def inspect_registry(path=None, *, remove=False, confirm=None, include_rules=False):
    """只读取登记元数据。仅当用户另行提供清单时才对其文件重新计算摘要。"""
    from card_io import unique
    target = location()
    try:
        trusted(target.parent)
        info = target.lstat()
    except FileNotFoundError:
        if remove:
            raise ValueError("没有已登记的清单")
        return dict(registered=False, authorized=False, read_only=True, scripts=[])
    raw = read_file(target, 2 * 1024 * 1024)
    data = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(data, dict) or set(data) != {"schema", "scripts", "directory"}
            or data["schema"] != "syst.scripts.registry/1" or not isinstance(data["directory"], str)
            or not Path(data["directory"]).is_absolute() or not isinstance(data["scripts"], list)):
        raise ValueError("登记记录格式异常")
    manifest = []
    for row in data["scripts"]:
        if (not isinstance(row, dict) or row.get("permission") != "read"
                or not isinstance(row.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])):
            raise ValueError("登记条目异常")
        manifest.append({k: v for k, v in row.items() if k != "sha256"})
    # 复用清单校验，不把保存的目录当作需要访问的路径。
    parse(json.dumps({"schema": SCHEMA, "scripts": manifest}).encode(), target)
    token = digest(data)
    report = dict(data, digest=token, registered=True, authorized=False, read_only=True)
    if path is not None:
        current, rules = snapshot(path)
        report["matches"] = current == data
        if include_rules and report["matches"]:
            report["rules"] = rules
    if remove:
        report["confirmation"] = "unregister-" + token
        if confirm is not None:
            if confirm != report["confirmation"] or not _unchanged(info, target.lstat()):
                raise ValueError("撤销确认不符或记录已变化")
            target.unlink()
            report.update(registered=False, read_only=False)
    return report
