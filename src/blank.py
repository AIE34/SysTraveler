"""仅对两次全盘检查均为零的 Linux 整盘提供交互安装。"""
from contextlib import contextmanager
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile

import installer
import migrate
import storage
from labdisk import require
from maintenance import build_system
from repair import CASES, audit, locked_case, private_file
from snapshots import fingerprint
from workspace import replace_bytes


def identity(row):
    """将设备号与本次接入序号一起绑定，防止更换磁盘后沿用相同盘符。"""
    fields = ("device", "path", "size", "model", "sector", "sequence")
    return hashlib.sha256(json.dumps([row[k] for k in fields]).encode()).hexdigest()


def resolve(token):
    """从新的设备树中查找唯一候选，拒绝已占用、分层或身份不明的设备。"""
    rows = storage.discover(storage.inventory(), reader=lambda row: None)
    matches = [r for r in rows if r.get("install_candidate") and identity(r) == token]
    require(len(matches) == 1, "磁盘已变化或不再符合安装条件，请刷新。")
    row, = matches
    require(sum(r["device"] == row["device"] for r in rows) == 1, "设备有多条访问路径。")
    return row


def check_device(fd, row):
    """核实已打开的文件描述符指向所选块设备，并检查扇区、容量和占用状态。"""
    import fcntl
    info = os.fstat(fd)
    require(stat.S_ISBLK(info.st_mode) and storage.dev_id(info.st_rdev) == row["device"],
            "磁盘设备号已变化。")

    # Linux x86_64 BLKGETDISKSEQ, BLKSSZGET, BLKROGET.
    def ioctl(code, size):
        return int.from_bytes(fcntl.ioctl(fd, code, bytes(size)), "little")

    require(ioctl(0x80081280, 8) == row["sequence"] and ioctl(0x1268, 4) == 512
            and not ioctl(0x125e, 4) and os.lseek(fd, 0, os.SEEK_END) == row["size"],
            "磁盘身份、容量或读写状态变化。")
    require(not any((Path("/sys/dev/block") / row["device"] / "holders").iterdir()),
            "磁盘正被其他设备使用。")


@contextmanager
def exclusive(row, write=False):
    """独占打开整盘，默认只读；只有最终确认后才允许请求读写句柄。"""
    flags = os.O_EXCL | os.O_NOFOLLOW | (os.O_RDWR if write else os.O_RDONLY)
    fd = os.open(row["path"], flags)
    try:
        check_device(fd, row)
        yield fd
    finally:
        os.close(fd)


def check_zero(fd, size):
    """按块读取全部字节。遇到非零内容或短读立即停止，不能只检查分区表。"""
    require(size > 0 and os.lseek(fd, 0, os.SEEK_END) == size, "容量不匹配。")
    os.lseek(fd, 0, os.SEEK_SET)
    zero = bytes(4 * 1024**2)
    remaining = size
    threshold = 10
    while remaining:
        n = min(remaining, len(zero))
        data = os.read(fd, n)
        require(len(data) == n, "磁盘读取不完整，停止安装。")
        require(data == zero[:n], "发现已有数据，停止安装。")
        remaining -= n
        if not remaining or (size - remaining) * 100 >= threshold * size:
            print(f"  检查空盘 · {(size - remaining) * 100 // size}%", flush=True)
            threshold = (size - remaining) * 100 // size + 10


def write_verified(stage, disk, row):
    """确认盘名后重新验空，在同一独占句柄上写入并回读整盘。中断时磁盘可能仅部分写入。"""
    token = identity(row)
    size = row["size"]
    require(private_file(disk).stat().st_size == size, "系统镜像大小不匹配。")
    checksum = fingerprint(disk)
    print(f"  Debian 13.6 → {row['path']} · {size / 2**30:g} GiB")
    phrase = "安装 " + row["path"]
    if input(f"  输入 {phrase} 确认写入，回车取消 > ").strip() != phrase:
        print("  已取消，目标盘未写入。")
        return 0
    # 准备安装镜像期间可能发生换盘，写入前按原标识重新定位并独占设备。
    with exclusive(resolve(token), write=True) as fd:
        check_zero(fd, size)
        check_device(fd, resolve(token))
        audit(stage, "blank-install-begin", token.encode(), checksum.encode())
        print("  正在写入并校验，请勿断电。", flush=True)
        try:
            replace_bytes(fd, disk, size, checksum, empty=True)
        except BaseException:
            print("  安装未完成，目标盘可能只写入了部分数据。")
            raise
        try:
            import fcntl
            fcntl.ioctl(fd, 0x125f)  # BLKRRPART
        except OSError:
            print("  分区表尚未刷新，请重启后检查。")
    audit(stage, "blank-install-ok", token.encode(), checksum.encode())
    print("  整盘校验通过。请从新盘启动验证。")
    return 11


def run(token, select):
    """将耗时的安装和试启动放在救援盘上，全部通过后才进入目标盘写入确认。"""
    require(sys.platform == "linux" and platform.machine() == "x86_64"
            and os.geteuid() == 0 and sys.stdin.isatty(), "需要 x86_64 Linux 本地终端授权。")
    os.umask(0o077)
    row = resolve(token)
    print("  空盘安装 ·", row["path"], f"· {row['size'] / 2**30:g} GiB")
    print("  Debian 13.6 amd64 · BIOS 启动 · 自动分区")
    print("  检查只读取数据，发现已有内容会停止。")
    if input("  [1] 检查整盘   [0] 返回 > ").strip() != "1":
        return 0
    with exclusive(row) as fd:
        check_zero(fd, row["size"])
        check_device(fd, resolve(token))
    print("  空盘检查通过。将先生成镜像并试启动，写入前需再次确认。")
    if input("  [1] 准备安装   [0] 返回 > ").strip() != "1":
        return 0
    home = CASES.parent
    migrate.check_dir(home)
    migrate.check_dir(home / "images")
    iso = private_file(home / "images/debian-13.6.0-amd64-netinst.iso")
    installer.media(iso)
    password = getpass.getpass("  设置 traveler 密码（至少 12 个字符）> ")
    installer.validate_password(password)
    require(password == getpass.getpass("  再次输入密码 > "), "两次密码不一致")
    jobs = home / "installs"
    jobs.mkdir(exist_ok=True, mode=0o700)
    migrate.check_dir(jobs)
    with locked_case(jobs):
        stage = Path(tempfile.mkdtemp(prefix="blank-", dir=jobs))
        disk, _, _ = build_system(select, stage, iso, password, row["size"])
        result = write_verified(stage, disk, row)
        disk.unlink()
        return result


def start(row, select):
    token = identity(row)
    if os.geteuid():
        return subprocess.call(["/usr/bin/sudo", "--", "/usr/local/bin/syst",
                                "--blank-install", token])
    return run(token, select)
