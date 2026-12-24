"""导出离线系统的普通文件和配置清单，导入时只创建新目录。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from repair import audit, case_path, layout, locked_case, mounted, sync_directory
from remedies import RULES
from targets import regular

STORE = Path("/var/lib/syst/transfers")


def safe_name(name):
    """校验迁移包与副本名称仅含字母、数字、短横线和下划线（长度 1..40），防路径穿越。"""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}", name):
        raise ValueError("名称仅支持英文、数字、短横线和下划线")
    return name


def check_dir(path):
    """拒绝符号链接、非 root 属主及组/其他用户可写目录，确保迁移暂存区可信。"""
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
        raise ValueError("目录不可信")


def hash_file(path):
    """流式计算文件的 SHA-256 十六进制摘要。"""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def files(root, skipped):
    """不跨文件系统，不跟随符号链接；硬链接与特殊文件一并记入跳过清单。"""
    def fail(error):
        raise error

    device = root.stat().st_dev
    for base, dirs, names in os.walk(root, onerror=fail):
        for name in list(dirs):
            path = Path(base) / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_dev != device:
                dirs.remove(name)
                skipped.append(path)
        for name in names:
            path = Path(base) / name
            info = path.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_dev == device and info.st_nlink == 1:
                yield path
            else:
                skipped.append(path)


def copy_file(src, dst):
    """独占创建 0600 目标文件、fsync 落盘并对比源/目标 SHA-256，防止静默损坏或覆盖。"""
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as source, dst.open("xb") as out:
        if os.name == "posix":
            os.fchmod(out.fileno(), 0o600)
        shutil.copyfileobj(source, out, 1024 * 1024)
        out.flush()
        os.fsync(out.fileno())
    if hash_file(src) != hash_file(dst):
        raise ValueError("复制校验失败")


def manifest(root):
    """生成目录内普通文件的相对路径→SHA-256 清单；出现链接或特殊文件即抛错拒绝。"""
    skipped = []
    result = {p.relative_to(root).as_posix(): hash_file(p) for p in files(root, skipped)}
    if skipped:
        raise ValueError("迁移包出现链接或特殊文件")
    return result


def verify(folder):
    """比较完整文件集合及逐文件摘要，防止遗漏文件或混入清单外的内容。"""
    check_dir(folder)
    if not regular(folder, "index.json") or not (folder / "data").exists():
        raise ValueError("迁移包不完整")
    check_dir(folder / "data")
    index = json.loads((folder / "index.json").read_text())
    if (not isinstance(index, dict) or not isinstance(index.get("files"), dict)
            or not index["files"] or type(index.get("skipped")) is not int
            or index.get("home_files") != sum(name.startswith("home/") for name in index["files"])
            or manifest(folder / "data") != index["files"]):
        raise ValueError("迁移包校验失败")
    return index


def collect(root, folder, scope="all"):
    """根据所选范围导出根分区内的用户资料、配置或软件清单，不执行旧系统程序。"""
    if scope not in ("all", "home", "config", "software"):
        raise ValueError("请选择要导出的资料")
    data = folder / "data"
    data.mkdir()
    skipped = []
    home = root / "home"
    if scope in ("all", "home") and home.is_symlink():
        raise ValueError("用户目录是链接，请单独核对")
    if scope in ("all", "home") and home.is_dir():
        if home.stat().st_dev != root.stat().st_dev:
            raise ValueError("请单独迁移用户分区")
        for src in files(home, skipped):
            copy_file(src, data / src.relative_to(root))
    for rule in (RULES if scope in ("all", "config") else ()):
        if rule.key == "grub":
            continue
        if regular(root, rule.path):
            copy_file(root / rule.path, data / rule.path)
    packages = "var/lib/dpkg/status"
    software = scope in ("all", "software")
    if software and regular(root, packages):
        with (root / packages).open(errors="replace") as src, (data / "packages.txt").open("x") as out:
            package = ""
            for line in src:
                if line.startswith("Package: "):
                    package = line[9:].strip()
                elif line.strip() == "Status: install ok installed" and re.fullmatch(r"[a-z0-9+.-]+", package):
                    print(package, file=out)
                elif not line.strip():
                    package = ""
    services = root / "etc/systemd/system"
    enabled = []
    if software and all(not (root / p).is_symlink() for p in ("etc", "etc/systemd", "etc/systemd/system")) and services.is_dir():
        for path in services.glob("*.wants"):
            if not path.is_symlink() and path.is_dir():
                enabled.extend(p.name for p in path.glob("*.service") if p.is_symlink())
    if enabled:
        (data / "enabled-services.json").write_text(json.dumps(sorted(set(enabled))))
    result = dict(scope=scope, files=manifest(data), skipped=len(skipped),
                  home_files=sum(1 for p in (data / "home").rglob("*") if p.is_file()))
    if not result["files"]:
        raise ValueError("未找到可迁移文件")
    with (folder / "index.json").open("x") as out:
        json.dump(result, out, sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    return result


def export(root, destination, scope="all"):
    """在同一文件系统内暂存并校验，只有完整迁移包才会出现在正式目录。"""
    if destination.exists() or destination.is_symlink():
        raise ValueError("迁移包已存在")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir(mode=0o700)
        collect(root, stage, scope)
        index = verify(stage)
        stage.rename(destination)
        sync_directory(destination.parent)
        return index


def restore(folder, root):
    """将校验通过的迁移包写入独立归档，目标已存在时拒绝合并或覆盖。"""
    index = verify(folder)
    parent = root / "srv"
    if parent.is_symlink():
        raise ValueError("恢复路径不可用")
    parent.mkdir(exist_ok=True)
    check_dir(parent)
    dest = parent / ("syst-recovered-" + safe_name(folder.name))
    if dest.exists() or dest.is_symlink():
        raise ValueError("恢复目录已存在")
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        stage = Path(tmp) / "restore"
        stage.mkdir(mode=0o700)
        for name in index["files"]:
            copy_file(folder / "data" / name, stage / name)
        if manifest(stage) != index["files"]:
            raise ValueError("恢复校验失败")
        stage.rename(dest)
        sync_directory(parent)
    return dest.relative_to(root)


def personal(bundle, root, user):
    """仅将明确选择的用户文件交给新账号，使用新系统的属主和权限，不启用旧配置。"""
    index = verify(bundle)
    prefix = "home/" + user + "/"
    expected = {k[len(prefix):]: v for k, v in index["files"].items() if k.startswith(prefix)}
    if not expected or "/" in user or user in ("", ".", ".."):
        raise ValueError("未找到对应用户文件")
    if not regular(root, "etc/passwd"):
        raise ValueError("无法确认 traveler 账号")
    account, = [line.split(":") for line in (root / "etc/passwd").read_text().splitlines()
                if line.startswith("traveler:")]
    uid, gid = int(account[2]), int(account[3])
    home = root / "home" / "traveler"
    check_dir(root / "home")
    info = home.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_dev != root.stat().st_dev
            or account[5] != "/home/traveler" or min(uid, gid) < 1000
            or (info.st_uid, info.st_gid) != (uid, gid)):
        raise ValueError("用户目录异常")
    dest = home / ("Recovered-" + safe_name(bundle.name))
    if dest.exists() or dest.is_symlink():
        raise ValueError("用户导入目录已存在")
    with tempfile.TemporaryDirectory(dir=home) as tmp:
        stage = Path(tmp) / "personal"
        stage.mkdir(mode=0o700)
        for name in expected:
            copy_file(bundle / "data" / prefix / name, stage / name)
        if manifest(stage) != expected:
            raise ValueError("个人文件校验失败")
        for path in [*stage.rglob("*"), stage]:
            os.chown(path, uid, gid, follow_symlinks=False)
        stage.rename(dest)
        sync_directory(home)
    return dest.relative_to(root), expected


def main(argv, select=None):
    """syst migrate 入口：导出/校验/恢复普通文件迁移包，恢复仅允许写入独立副本新目录。"""
    parser = argparse.ArgumentParser(prog="syst migrate")
    parser.add_argument("action", choices=["export", "verify", "restore"])
    parser.add_argument("name", type=safe_name)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--case", type=safe_name)
    source.add_argument("--simulation", action="store_true")
    source.add_argument("--lab", action="store_true")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        parser.error("仅支持 Linux 救援机")
    if args.action != "verify" and not (args.case or args.simulation or args.lab):
        parser.error("请选择 --case、--lab 或 --simulation")
    if args.action == "restore" and not args.case:
        parser.error("仅允许恢复到独立副本")
    if os.geteuid():
        return subprocess.call(["sudo", "--", "/usr/local/bin/syst", "migrate", *argv])
    os.umask(0o077)
    check_dir(STORE.parent)
    STORE.mkdir(exist_ok=True)
    check_dir(STORE)
    folder = STORE / args.name
    with locked_case(STORE):
        if args.action == "verify":
            index = verify(folder)
        else:
            import labdisk as lab
            lock = case_path(args.case) if args.case else lab.LAB
            if not args.case:
                binding = lab.registration()
            with locked_case(lock):
                if args.lab:
                    from simulation import discover, inventory, identity
                    row, = [r for r in discover(inventory()) if r.get("uuid") == binding["uuid"]]
                    root, _, _ = lab.inspect_target(binding, identity(row))
                    access = lambda write: lab.partition(root)
                else:
                    case = lock
                    if args.simulation:
                        from saved_systems import library, choose
                        if select is None:
                            raise ValueError("请从 syst 选择模拟副本")
                        case = choose(library(lock), select)
                        if not case:
                            return 0
                    check_dir(case)
                    disk, _, root = layout(case)
                    access = lambda write: mounted(disk, root, write)
                if args.action == "export":
                    print("  用户文件可能含密钥和个人信息，迁移包仅保存在本机私有目录。")
                    if input("  [1] 导出   [0] 返回 > ").strip() != "1":
                        return 0
                    with access(False) as path:
                        index = export(path, folder)
                    print("  保存位置", folder)
                else:
                    index = verify(folder)
                    print("  目标副本", args.case, "· 只写入新目录 /srv/syst-recovered-" + args.name)
                    if input("  [1] 恢复   [0] 取消 > ").strip() != "1":
                        return 0
                    with access(True) as path:
                        relative = restore(folder, path)
                    with access(False) as path:
                        if manifest(path / relative) != index["files"]:
                            raise ValueError("重挂校验失败")
                checksum = (folder / "index.json").read_bytes()
                audit(lock, "migration-" + args.action, checksum, checksum)
    print("  通过校验", len(index["files"]), "份 · 用户文件", index["home_files"],
          "份 · 跳过链接或特殊文件", index["skipped"], "项")
    if not index["home_files"]:
        print("  未复制用户文件，请核对是否有独立 /home 分区。")
    return 0
