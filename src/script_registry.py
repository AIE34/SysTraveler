"""显式注册禁用的脚本清单。只保存元数据与摘要，无加载、执行或授权入口。"""
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

import library
from script_manifest import LIMIT, parse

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


def read_file(path, limit):
    # O_NONBLOCK 防止在检查与打开之间被替换为管道时阻塞。
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("只允许普通文件")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(fd)
        if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                or not os.path.samestat(info, actual) or actual.st_uid != os.geteuid()
                or actual.st_mode & 0o022):
            raise ValueError("文件属主、链接数或写权限不符合要求")
        data = stream.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError("文件为空或超过大小限制")
        return data


def digest(snapshot):
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


def snapshot(path):
    path = path.absolute()
    trusted(path.parent)
    manifest = parse(read_file(path, LIMIT), path)
    rows = []
    for row in manifest:
        if row["permission"] != "read":
            raise ValueError("仅允许登记声明只读的脚本")
        raw = read_file(path.parent / row["file"], SCRIPT_LIMIT)
        rows.append(dict(row, sha256=hashlib.sha256(raw).hexdigest()))
    return dict(schema="syst.scripts.registry/1", directory=str(path.parent), scripts=rows)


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
    data = snapshot(path)
    token = digest(data)
    if confirm is not None:
        if token != confirm:
            raise ValueError("确认摘要不符，请重新预览")
        save(data)
    return dict(data, digest=token, registered=confirm is not None,
                authorized=False, read_only=confirm is None)
