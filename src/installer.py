"""在断网虚拟机中安装 Debian。安装器仅接触只读介质和新建的稀疏镜像。"""
import argparse
import getpass
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

SHA512 = ("ce0eeee7b51fdcdbed1e5116668c1fee27e528767bdf488e5f115a67b225e5df"
          "d0afca1d456aaa9408ceb6b8527521ff7b6b5d62fdbe6f8c5faaf8df56a96292")
PRESEED = """d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/enable boolean false
d-i netcfg/get_hostname string traveler
d-i netcfg/get_domain string local
d-i hw-detect/load_firmware boolean false
d-i clock-setup/utc boolean true
d-i time/zone string Asia/Shanghai
d-i clock-setup/ntp boolean false
d-i passwd/root-login boolean false
d-i passwd/user-fullname string Traveler
d-i passwd/username string traveler
d-i passwd/user-password-crypted password PASSWORD_HASH
d-i partman-auto/disk string /dev/vda
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/default_label string gpt
d-i partman-partitioning/choose_label select gpt
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i apt-setup/use_mirror boolean false
d-i apt-setup/services-select multiselect
d-i apt-setup/cdrom/set-first boolean false
d-i apt-setup/disable-cdrom-entries boolean true
d-i pkgsel/run_tasksel boolean false
d-i pkgsel/upgrade select none
popularity-contest popularity-contest/participate boolean false
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string /dev/vda
d-i debian-installer/add-kernel-opts string console=ttyS0,115200n8
d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
"""


def media(iso):
    """用预设的官方镜像摘要验证安装介质，不接受同名的其他版本。"""
    if not iso.is_file() or iso.is_symlink():
        raise ValueError("需要官方 Debian 13.6 amd64 netinst ISO")
    with iso.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512").hexdigest() != SHA512:
            raise ValueError("安装镜像校验失败")


def validate_password(password):
    if len(password) < 12 or len(password.encode()) > 128 or any(c in password for c in "\r\n\x00"):
        raise ValueError("密码至少 12 个字符，最多 128 字节")


def install(iso, folder, password, size=8 * 2**30):
    """以降权进程在空白镜像上自动分区并安装，超时或救援盘空间不足时终止。"""
    from simulation import QEMU, accelerator
    import gzip
    media(iso)
    from pwd import getpwnam
    import platform
    if platform.machine() != "x86_64" or int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]) < 2 * 1024**2:
        raise ValueError("需要 x86_64 和至少 2 GiB 可用内存")
    if size < 8 * 2**30 or size % 512:
        raise ValueError("需要至少 8 GiB 的整盘空间")
    if not QEMU or shutil.disk_usage(folder).free < min(size, 8 * 2**30) + 2**30:
        raise ValueError("需要 QEMU 和足够的安装空间")
    validate_password(password)
    hashed = subprocess.check_output(["openssl", "passwd", "-6", "-stdin"],
                                     input=(password + "\n").encode()).decode().strip()
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        tmp = Path(tmp)
        mnt = tmp / "iso"
        mnt.mkdir()
        subprocess.run(["mount", "-t", "iso9660", "-o", "loop,ro,nosuid,nodev,noexec", iso, mnt], check=True)
        try:
            for name in ("vmlinuz", "initrd.gz"):
                shutil.copyfile(mnt / "install.amd" / name, tmp / name)
        finally:
            subprocess.run(["umount", mnt], check=True)
        (tmp / "preseed.cfg").write_text(PRESEED.replace("PASSWORD_HASH", hashed))
        payload = subprocess.check_output(["cpio", "--quiet", "-o", "-H", "newc"],
                                          input=b"preseed.cfg\n", cwd=tmp)
        with (tmp / "initrd.gz").open("ab") as out:
            out.write(gzip.compress(payload))
        account = getpwnam("nobody")
        for name in ("vmlinuz", "initrd.gz"):
            os.chown(tmp / name, account.pw_uid, account.pw_gid)
        with ((folder / "disk.raw").open("x+b") as disk, iso.open("rb") as cd,
              (tmp / "vmlinuz").open("rb") as kernel, (tmp / "initrd.gz").open("rb") as initrd,
              (folder / "install.log").open("xb") as log):
            disk.truncate(size)
            args = ["/usr/bin/setpriv", "--no-new-privs", "--pdeathsig", "KILL", QEMU,
                    "-machine", "pc", "-accel", accelerator(), "-m", "1536", "-smp", "2",
                    "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                    "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
                    "-nic", "none", "-monitor", "none", "-serial", "stdio",
                    "-kernel", f"/proc/self/fd/{kernel.fileno()}", "-initrd", f"/proc/self/fd/{initrd.fileno()}",
                    "-append", "auto=true priority=critical console=ttyS0,115200n8 DEBIAN_FRONTEND=text",
                    "-add-fd", f"fd={disk.fileno()},set=1", "-add-fd", f"fd={cd.fileno()},set=2",
                    "-blockdev", "driver=file,filename=/dev/fdset/1,node-name=out,read-only=off",
                    "-blockdev", "driver=raw,file=out,node-name=target,read-only=off",
                    "-device", "virtio-blk-pci,drive=target",
                    "-drive", "file=/dev/fdset/2,format=raw,media=cdrom,readonly=on,if=ide"]
            print("  安装 Debian 到独立虚拟盘，进度见", log.name, flush=True)
            with subprocess.Popen(args, pass_fds=tuple(f.fileno() for f in (disk, cd, kernel, initrd)),
                                  user=account.pw_uid, group=account.pw_gid, extra_groups=[], cwd="/",
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=log) as proc:
                started = time.monotonic()
                deadline = started + 3600
                update = started + 60
                try:
                    while proc.poll() is None:
                        if time.monotonic() > deadline:
                            raise ValueError("安装超时")
                        if shutil.disk_usage(folder).free < 3 * 2**30:
                            raise ValueError("救援盘剩余空间不足，已停止安装")
                        now = time.monotonic()
                        if now >= update:
                            print(f"  正在安装 · 已用 {int((now - started) / 60)} 分钟", flush=True)
                            update = now + 60
                        time.sleep(1)
                    if proc.returncode:
                        raise ValueError("安装未完成，请检查安装日志")
                finally:
                    if proc.poll() is None:
                        proc.kill()
            os.fsync(disk.fileno())


def root_uuid(folder):
    """根据 GPT 分区偏移读取唯一 Linux 数据分区的文件系统标识。"""
    import json
    disk = folder / "disk.raw"
    table = json.loads(subprocess.check_output(["sfdisk", "-J", disk]))["partitiontable"]
    if table["label"] != "gpt" or table["unit"] != "sectors":
        raise ValueError("安装后的分区表异常")
    part, = [p for p in table["partitions"] if
             p["type"].upper() == "0FC63DAF-8483-4772-8E79-3D69D8477DE4"]
    info = subprocess.check_output(["blkid", "-p", "-O", str(part["start"] * table["sectorsize"]),
                                    "-S", str(part["size"] * table["sectorsize"]), "-o", "export", disk])
    facts = dict(line.split("=", 1) for line in info.decode().splitlines() if "=" in line)
    if facts.get("TYPE") != "ext4" or not facts.get("UUID"):
        raise ValueError("未找到新系统根分区")
    return facts["UUID"]


def check_boot(folder):
    """核对发行版和用户目录，再从临时写层试启动。串口登录提示仅证明虚拟环境通过。"""
    import base64
    from repair import layout, mounted
    from simulation import layer, machine, Monitor, accelerator
    from offline import directory_text
    uuid = root_uuid(folder)
    with (folder / "root.uuid").open("w") as out:
        out.write(uuid + "\n")
        out.flush()
        os.fsync(out.fileno())
    disk, _, root = layout(folder)
    with mounted(disk, root) as path:
        if not (directory_text(path, "etc/debian_version") or "").startswith("13"):
            raise ValueError("未能验证 Debian 安装结果")
        if not (path / "home/traveler").is_dir():
            raise ValueError("账号未创建")
    print("  正在从新盘隔离启动…", flush=True)
    with disk.open("rb") as src, layer(disk.stat().st_size) as overlay, \
            machine(src.fileno(), overlay, accelerator(), False) as proc:
        monitor = Monitor(proc)
        raw = b""
        for _ in range(180):
            raw = (raw + base64.b64decode(monitor.query("ringbuf-read", device="boot",
                                                       size=65536, format="base64")))[-131072:]
            if b"emergency mode" in raw or b"Kernel panic" in raw:
                break
            if b" login:" in raw:
                print("  已进入登录界面。")
                return uuid
            time.sleep(2)
    raise ValueError("未通过虚拟启动检查，保留原系统")


def exchange(first, second):
    """用一次目录交换保留原系统，避免分步改名中断后出现目标目录缺失。"""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "renameat2"):
        raise ValueError("当前系统不支持安全交换目录")
    if libc.renameat2(-100, os.fsencode(first), -100, os.fsencode(second), 2) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def activate(stage, dest, previous):
    """发布新副本。替换现有副本时先加锁并复核文件状态，返回保留旧系统的目录。"""
    from repair import locked_case, private_file, sync_directory
    from snapshots import stamp
    sync_directory(stage)
    if previous is None:
        if dest.exists() or dest.is_symlink():
            raise ValueError("名称已占用")
        stage.rename(dest)
    else:
        with locked_case(dest):
            if stamp(private_file(dest / "disk.raw")) != previous:
                raise ValueError("安装期间副本发生变化，停止替换")
            exchange(stage, dest)
    sync_directory(dest.parent)
    return stage if previous is not None else None


def main(argv):
    from repair import CASES, case_path, private_file, locked_case, audit
    from snapshots import stamp
    from migrate import check_dir, safe_name
    parser = argparse.ArgumentParser(prog="syst install", description="仅安装到独立虚拟盘")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="核对安装镜像")
    action.add_argument("--case", type=safe_name, help="独立副本名称")
    parser.add_argument("--replace", action="store_true", help="重装指定副本，保留旧盘")
    args = parser.parse_args(argv)
    if sys.platform != "linux" or args.replace and args.check:
        parser.error("需要 Linux 救援机。重装需指定副本。")
    if os.geteuid():
        return subprocess.call(["sudo", "--", "/usr/local/bin/syst", "install", *argv])
    os.umask(0o077)
    images = CASES.parent / "images"
    check_dir(CASES.parent)
    check_dir(images)
    iso = private_file(images / "debian-13.6.0-amd64-netinst.iso")
    if args.check:
        media(iso)
        print("  Debian 13.6 amd64 · SHA-512 匹配")
        return 0
    if not sys.stdin.isatty():
        raise ValueError("请在本机终端确认安装")
    CASES.mkdir(exist_ok=True)
    check_dir(CASES)
    with locked_case(CASES):
        dest = CASES / args.case
        previous = None
        if args.replace:
            previous = stamp(private_file(case_path(args.case) / "disk.raw"))
            print("  新系统验证通过后替换副本，原副本整体保留。")
        elif dest.exists() or dest.is_symlink():
            raise ValueError("副本已存在，重装请明确指定 --replace")
        print("  Debian 13.6 · 独立虚拟盘", args.case, "· 8 GiB · 离线最小安装")
        if input("  输入副本名称确认，回车取消 > ").strip() != args.case:
            return 0
        password = getpass.getpass("  设置 traveler 密码（至少 12 个字符）> ")
        if password != getpass.getpass("  再次输入密码 > "):
            raise ValueError("两次密码不一致")
        stage = Path(tempfile.mkdtemp(prefix=".install-", dir=CASES))
        try:
            install(iso, stage, password)
            uuid = check_boot(stage)
            audit(stage, "verified", SHA512.encode(), uuid.encode())
            if args.replace:
                final = CASES / ("preinstall-" + stage.name.split("-")[-1])
                if final.exists() or final.is_symlink():
                    raise ValueError("备用目录名称冲突")
                stage.rename(final)
                stage = final
            old = activate(stage, dest, previous)
        except BaseException:
            print("  请检查安装目录", stage)
            raise
        if old:
            print("  旧副本", old.name)
        print("  已安装", dest.name, "· 用户 traveler")
    return 0
