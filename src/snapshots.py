"""按副本及分区身份保存整盘快照，回滚前保留当前工作盘。"""
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import shutil
import tempfile

from repair import audit, private_file, sync_directory


def identity(directory, root):
    """将副本名称与根分区的两种标识绑定，防止同名目录混用其他系统的快照。"""
    parts = directory.name, root["uuid"], root["partuuid"].lower()
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def fingerprint(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stamp(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def copy_verified(source, dest, expected=None):
    # 副本保留稀疏区域，校验时仍要把这些零字节计入摘要。
    """复制时保留稀疏区，按完整逻辑内容计算摘要并回读校验。"""
    original = stamp(source)
    if shutil.disk_usage(dest.parent).free < original[2] + 512 * 1024**2:
        raise ValueError("空间不足，需预留整盘容量和 512 MiB")
    checksum = hashlib.sha256()
    zero = bytes(1024**2)
    with source.open("rb") as inp, dest.open("xb") as out:
        while block := inp.read(len(zero)):
            checksum.update(block)
            if block == zero:
                out.seek(len(block), os.SEEK_CUR)
            else:
                out.write(block)
        out.truncate()
        out.flush()
        os.fsync(out.fileno())
    value = checksum.hexdigest()
    if original != stamp(source) or (expected is not None and value != expected):
        raise ValueError("源文件变更或快照校验失败")
    if dest.stat().st_size != original[2] or fingerprint(dest) != value:
        raise ValueError("写后校验失败")
    return value


def points(directory, root):
    prefix = identity(directory, root)
    pattern = re.compile(prefix + r"\.\d{8}-\d{6}-\d{6}\.(manual|auto)\.[a-f0-9]{64}\.raw")
    return sorted((p for p in directory.iterdir() if pattern.fullmatch(p.name)), reverse=True)


def describe(path):
    _, date, kind, checksum, _ = path.name.split(".")
    when = datetime.strptime(date, "%Y%m%d-%H%M%S-%f")
    label = "回滚前自动保存" if kind == "auto" else "手动保存"
    return f"{when:%Y-%m-%d %H:%M:%S} · {label} · {checksum[:10]}"


def save_point(directory, root, kind="manual"):
    """先生成并校验临时镜像，再按当前分区身份和摘要命名快照。"""
    disk = private_file(directory / "disk.raw")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / "snapshot"
        checksum = copy_verified(disk, staged)
        date = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path = directory / f"{identity(directory, root)}.{date}.{kind}.{checksum}.raw"
        staged.chmod(0o400)
        staged.rename(path)
        sync_directory(directory)
    audit(directory, "snapshot-" + kind, path.name.encode(), checksum.encode(), snapshot=path.name)
    return path


def restore(directory, root, point):
    """复核快照归属和摘要，保存当前状态后再替换工作盘，允许撤销这次回滚。"""
    disk = private_file(directory / "disk.raw")
    original = stamp(disk)
    if point not in points(directory, root) or private_file(point).stat().st_size != original[2]:
        raise ValueError("快照与当前副本不匹配")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp) / "restore"
        copy_verified(point, staged, point.name.split(".")[3])
        # 先保留回滚前的状态。如果保存失败，就在替换副本之前停止。
        safety = save_point(directory, root, "auto")
        audit(directory, "restore-begin", safety.name.encode(), point.name.encode(),
              safety=safety.name, snapshot=point.name)
        if stamp(disk) != original:
            raise ValueError("当前副本已变化，停止回滚")
        os.replace(staged, disk)
        sync_directory(directory)
        audit(directory, "restore", safety.name.encode(), point.name.encode(),
              safety=safety.name, snapshot=point.name)
        return safety


def manage(directory, root, key):
    if key == "6":
        print("  正在保存并校验整盘快照…", flush=True)
        print("  快照已保存", describe(save_point(directory, root)))
        return
    available = points(directory, root)
    if not available:
        print("  当前副本尚无快照。")
        return
    for i, path in enumerate(available, 1):
        print(f"  [{i}] {describe(path)}")
    index = input("  选择快照，0 返回 > ").strip()
    if index not in {str(i) for i in range(1, len(available) + 1)}:
        return
    point = available[int(index)-1]
    print("  将恢复整个副本", directory.name, "到", describe(point))
    print("  回滚前自动保存当前状态。原盘不变。")
    if input("  [1] 确认回滚   [0] 取消 > ").strip() == "1":
        print("  正在校验快照并备份当前副本…", flush=True)
        safety = restore(directory, root, point)
        print("  已回滚。回滚前快照", describe(safety))
