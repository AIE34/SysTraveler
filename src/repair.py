"""Manual fstab repair confined to trusted, private experimental copies."""
import argparse
import base64
from contextlib import contextmanager
import difflib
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
import time

from skills.fstab import detect

CASES = Path("/var/lib/syst/cases")


def private_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
            or info.st_mode & 0o022):
        raise ValueError("副本文件权限或类型异常")
    return path


def case_path(name):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,40}", name):
        raise ValueError("实验名无效")
    directory = CASES / name
    for parent in (CASES.parent, CASES, directory):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise ValueError("实验目录不可信")
    if directory.stat().st_mode & 0o077:
        raise ValueError("实验目录必须私有")
    return directory


def layout(directory):
    disk = private_file(directory / "disk.raw")
    root_id = private_file(directory / "root.uuid").read_text().strip()
    table = json.loads(subprocess.check_output(["sfdisk", "-J", disk]))["partitiontable"]
    if table["label"] != "gpt" or table["unit"] != "sectors":
        raise ValueError("只支持 GPT 副本")
    rows = []
    for part in table["partitions"]:
        offset, size = [part[k] * table["sectorsize"] for k in ("start", "size")]
        if (min(offset, size) <= 0 or offset + size > disk.stat().st_size or
                any(offset < r["offset"] + r["size"] and r["offset"] < offset + size
                    for r in rows)):
            raise ValueError("分区范围异常")
        result = subprocess.run(["blkid", "-p", "-O", str(offset), "-S", str(size),
                                 "-o", "export", disk], capture_output=True, text=True)
        if result.returncode not in (0, 2):
            raise ValueError("无法确认分区签名")
        sig = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        rows.append(dict(path=Path(part["node"]).name, offset=offset, size=size,
                         fs=sig.get("TYPE"), label=sig.get("LABEL"), uuid=sig.get("UUID"),
                         partuuid=part["uuid"], partlabel=part.get("name"), protected=False))
    root, = [r for r in rows if r["uuid"] == root_id and r["fs"] == "ext4"]
    return disk, rows, root


@contextmanager
def mounted(disk, row, write=False):
    mode = "rw" if write else "ro,noload"
    opts = f"loop,offset={row['offset']},sizelimit={row['size']},nodev,nosuid,noexec,{mode}"
    path = Path(tempfile.mkdtemp(dir=disk.parent))
    try:
        subprocess.run(["mount", "-t", "ext4", "-o", opts, disk, path], check=True)
        try:
            yield path
        finally:
            subprocess.run(["umount", path], check=True)
    finally:
        path.rmdir()


def config(path):
    if not stat.S_ISDIR((path / "etc").lstat().st_mode):
        raise ValueError("etc 非目录")
    file = private_file(path / "etc/fstab")
    if file.stat().st_size > 65536:
        raise ValueError("fstab 过大")
    return file


def boot(disk, expected, quiet=False):
    from simulation import layer, machine, accelerator, Monitor
    with disk.open("rb") as stream, layer(disk.stat().st_size) as overlay, \
            machine(stream.fileno(), overlay, accelerator(), False) as proc:
        monitor = Monitor(proc)
        log = b""
        for _ in range(180):
            data = monitor.query("ringbuf-read", device="boot", size=65536, format="base64")
            log = (log + base64.b64decode(data))[-262144:]
            clean = re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]", b"", log)
            if b"emergency mode" in clean or b"Dependency failed for /boot" in clean:
                if quiet:
                    return False
                print("启动失败", [line[:170] for line in clean.splitlines()
                                if any(s in line for s in (b"/boot", b"emergency mode",
                                                          b"Timed out", b"FAILED", b"by-uuid"))][-10:])
                return False
            if expected and b" login:" in clean and f"/boot {expected} ext4".encode() in clean:
                if not quiet:
                    print("已验证串口登录提示及实际挂载 /boot", expected, "ext4")
                return True
            time.sleep(2)
        raise RuntimeError("未取得完整串口证据，无法确认启动结果")


def diagnose(data, rows, root):
    return detect(dict(fstab=data.decode(), rows=rows, target=root["path"], local=False))


def boot_ref(report):
    entries = [r for r in report.evidence if r["mount"] == "/boot"]
    if len(entries) != 1 or entries[0]["optional"]:
        raise ValueError("需要唯一且必需的 /boot 挂载")
    return entries[0]


def plan(data, rows, root, uid):
    report = diagnose(data, rows, root)
    entry = boot_ref(report)
    if (entry["status"] != "risk" or entry["matches"] or
            not re.fullmatch(r"UUID=[0-9a-fA-F-]{36}", entry["reference"]) or
            not any(r["mount"] == "/" and r["status"] == "clear" for r in report.evidence)):
        raise ValueError("只允许修复已失配的 /boot UUID，根分区必须匹配")
    candidates = [r for r in rows if r["uuid"] == uid]
    if (len(candidates) != 1 or candidates[0] == root or candidates[0]["fs"] != "ext4"
            or any(candidates[0]["path"] in r["matches"] for r in report.evidence)):
        raise ValueError("需选择副本中唯一、未被引用的 ext4 启动分区")
    lines = data.decode().splitlines(keepends=True)
    i = entry["line"] - 1
    if lines[i].split()[2] != "ext4":
        raise ValueError("仅支持 ext4")
    lines[i] = lines[i].replace(entry["reference"], "UUID=" + uid, 1)
    result = "".join(lines).encode()
    if diagnose(result, rows, root).status != "clear":
        raise ValueError("修改后仍有未核实条目，拒绝写入")
    return result, candidates[0]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(file, before, after):
    if file.read_bytes() != before:
        raise ValueError("配置已变化，请重新检查")
    fd, name = tempfile.mkstemp(dir=file.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(after)
            out.flush()
            info = file.stat()
            os.fchown(out.fileno(), info.st_uid, info.st_gid)
            shutil.copystat(file, name)
            os.fsync(out.fileno())
        os.replace(name, file)
        sync_directory(file.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def read_config(disk, root):
    with mounted(disk, root) as path:
        return config(path).read_bytes()


def audit(directory, action, before, after):
    with (directory / "audit.jsonl").open("a") as out:
        print(json.dumps(dict(time=time.time(), action=action, user=os.getenv("SUDO_UID", "0"),
                              before=digest(before), after=digest(after))), file=out)
        out.flush()
        os.fsync(out.fileno())


def backup(directory, before, after):
    path = directory / (digest(after) + ".bak")
    if path.exists():
        if private_file(path).read_bytes() != before:
            raise ValueError("备份内容冲突")
    else:
        with path.open("xb") as out:
            out.write(before)
            out.flush()
            os.fsync(out.fileno())
    sync_directory(directory)
    return path


def check_kernel(disk, candidate):
    with mounted(disk, candidate) as path:
        if not any(p.is_file() and not p.is_symlink() for p in path.glob("vmlinuz-*")):
            raise ValueError("所选分区缺少内核")


def candidate_rows(data, rows, root):
    options = []
    for row in rows:
        if row["uuid"]:
            try:
                plan(data, rows, root, row["uuid"])
            except ValueError:
                continue
            options.append(row)
    return options


def probe_case(disk, rows, root, report, options):
    print("\n  深入探测   /   实验副本")
    print("  [1] 启动分区与内核   [2] 挂载引用   [3] 分区清单   [0] 返回")
    key = input("  traveler > ").strip()
    if key == "1":
        matched = boot_ref(report)["matches"]
        targets = options or [r for r in rows if r["path"] in matched
                              and r != root and r["fs"] == "ext4"]
        if not targets:
            print("  未找到可核对的独立启动分区。")
        for row in targets:
            try:
                check_kernel(disk, row)
                print("  找到启动内核", row["path"], row["uuid"])
            except ValueError:
                print("  未找到启动内核", row["path"])
    elif key == "2":
        for item in report.evidence:
            print(f"  fstab L{item['line']}", repr(item["mount"]), repr(item["reference"]),
                  item["issue"] or item["matches"])
    elif key == "3":
        for row in rows:
            print(" ", row["path"], row["fs"] or "未知", repr(row["label"]), row["uuid"] or "—")


def case_menu(args, directory):
    if args.demo and directory.name != "demo":
        raise ValueError("故障注入仅限 demo")
    verification = None
    while True:
        disk, rows, root = layout(directory)
        if not args.demo and args.source_uuid != root["uuid"]:
            raise ValueError("副本与所选系统的根 UUID 不一致，停止操作")
        before = read_config(disk, root)
        report = diagnose(before, rows, root)
        print("\n  实验副本", directory.name, "· 原盘不变")
        print("  初步诊断 ·", report.summary)
        for item in report.evidence:
            if item["issue"]:
                print(f"  fstab 第 {item['line']} 行", repr(item["mount"]),
                      repr(item["reference"]), item["issue"])
        options = candidate_rows(before, rows, root)
        if options:
            print("  必需的 /boot 引用失配，可能进入紧急模式。建议先探测启动分区。")
        elif report.status != "clear":
            print("  无符合条件的修复方案，请人工核对。")
        elif not verification:
            print("  静态检查通过。启动状态请用 [4] 验证。")
        if verification:
            print("  上次启动验证 ·", verification)
        print("  [1] 重新诊断   [2] 深入探测   " +
              ("[3] 手动修复" if options else "[3] 修复锁定") + "   [4] 虚拟启动验证")
        if args.demo:
            print("  [5] 故障注入   ·   /boot 挂载失败")
        key = input("  [0] 返回   [Q] 退出\n  traveler > ").strip().lower()
        if key in ("0", "q"):
            return 10 if key == "q" else 0
        request = argparse.Namespace(case=args.case, apply=True, verify=False, uuid=None,
                                     rollback=False, inject=False)
        try:
            if key == "2":
                probe_case(disk, rows, root, report, options)
                continue
            if key == "3" and options:
                for i, row in enumerate(options, 1):
                    print(f"  [{i}]", row["path"], repr(row["label"]), row["uuid"])
                index = input("  选择 /boot 分区编号，回车取消 > ").strip()
                if index not in [str(i) for i in range(1, len(options) + 1)]:
                    continue
                request.uuid = options[int(index) - 1]["uuid"]
            elif key == "4":
                print("  正在隔离启动，检查串口登录与实际挂载，最长约 6 分钟…", flush=True)
                request.verify = True
            elif key == "5" and args.demo:
                if report.status != "clear" or not (directory / (digest(before) + ".bak")).exists():
                    print("  需要已修复且保留故障备份的 demo 副本。")
                    continue
                print("  将使 demo 的 /boot 无法挂载。只修改副本，可用 [3] 修复。")
                request.rollback = request.inject = True
            else:
                continue
            verification = None
            status = run(request, directory, expected=(disk, rows, root, before))
            if request.verify:
                verification = "未通过" if status else "通过，登录提示与 /boot 实际挂载均匹配"
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
            print("  操作未完成", repr(str(error)))
        print("  正在重新读取副本并复诊…")


def simple_case(directory):
    disk, rows, root = layout(directory)
    data = read_config(disk, root)
    report = diagnose(data, rows, root)
    if report.status == "clear":
        print("  本次检查   ·   启动设置未发现异常")
        return 0
    options = candidate_rows(data, rows, root)
    if len(options) != 1:
        print("  测试系统的启动设置可能有问题。暂时无法自动修复。")
        return 0
    try:
        check_kernel(disk, options[0])
    except (OSError, ValueError, subprocess.SubprocessError):
        print("  测试系统可能无法启动。暂时无法自动修复。")
        return 0
    print("  本次检查   ·   启动设置异常\n\n    •  测试系统可能无法正常启动。\n\n  要修复这个副本吗？")
    print("  [1] 修复   [2] 不修复", flush=True)
    if input().strip() != "1":
        audit(directory, "repair-cancelled", data, data)
        print("  未做更改。")
        return 0
    request = argparse.Namespace(uuid=options[0]["uuid"], rollback=False, verify=False,
                                 apply=True, case=directory.name, simple=True)
    try:
        run(request, directory, expected=(disk, rows, root, data))
        disk, rows, root = layout(directory)
        updated = read_config(disk, root)
        if diagnose(updated, rows, root).status != "clear":
            raise ValueError("复诊未通过")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        print("  未能确认修复成功。")
        return 0
    print("  启动设置已修复，正在检查测试系统能否启动。", flush=True)
    try:
        ok = boot(disk, request.uuid, quiet=True)
        audit(directory, "verified" if ok else "boot-failed", updated, updated)
        print("  测试系统已能正常启动。" if ok else "  测试系统仍未能正常启动。")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        audit(directory, "verification-incomplete", updated, updated)
        print("  暂时无法确认测试系统能否启动。")
    return 0


def run(args, directory, expected=None):
    disk, rows, root = layout(directory)
    image = disk.stat()
    before = read_config(disk, root)
    report = diagnose(before, rows, root)
    if expected is not None and expected != (disk, rows, root, before):
        raise ValueError("副本内容已变化，需重新选择")
    if expected is None:
        print("实验副本", directory.name, "·", report.summary)
        for row in rows:
            if row["fs"]:
                print(row["path"], row["fs"], row["uuid"], repr(row["label"]))
        for item in report.evidence:
            print(item["line"], repr(item["mount"]), repr(item["reference"]),
                  item["issue"] or item["matches"])
    if args.verify:
        entry = boot_ref(report)
        if (report.status != "clear" and expected is None) or not entry["reference"].startswith("UUID="):
            raise ValueError("静态复核未通过或缺少启动 UUID")
        try:
            ok = boot(disk, entry["reference"][5:]) and report.status == "clear"
        except (RuntimeError, OSError, subprocess.SubprocessError, KeyboardInterrupt):
            audit(directory, "verification-incomplete", before, before)
            raise
        audit(directory, "verified" if ok else "boot-failed", before, before)
        return 0 if ok else 1
    if args.rollback:
        after = private_file(directory / (digest(before) + ".bak")).read_bytes()
        uid = boot_ref(report)["reference"].removeprefix("UUID=")
        restored, candidate = plan(after, rows, root, uid)
        if restored != before:
            raise ValueError("备份或当前内容不符")
        action = "rollback"
        if getattr(args, "inject", False):
            check_kernel(disk, candidate)
            action = "inject"
    elif args.uuid:
        after, candidate = plan(before, rows, root, args.uuid)
        check_kernel(disk, candidate)
        action = "repair"
    else:
        return 0 if report.status == "clear" else 1
    simple = getattr(args, "simple", False)
    if simple and (expected is None or action != "repair" or not args.apply):
        raise ValueError("缺少修复确认")
    if not simple:
        diff = difflib.unified_diff(before.decode().splitlines(), after.decode().splitlines(),
                                    "etc/fstab", "etc/fstab", lineterm="")
        for line in diff:
            print("".join(c if c.isprintable() or c == "\t" else "?" for c in line))
        if not args.apply:
            print("仅预览。加 --apply 后确认写入副本。")
            return 0
        if expected is not None:
            label = "注入故障" if action == "inject" else "修复"
            confirmed = input(f"  {args.case}   [1] 确认{label}   [0] 取消 > ").strip() == "1"
        else:
            confirmed = input("输入实验名确认写入副本 " + args.case + " > ") == args.case
        if not confirmed:
            audit(directory, action + "-cancelled", before, after)
            raise ValueError("取消写入")
    if not os.path.samestat(image, disk.stat()) or layout(directory) != (disk, rows, root):
        raise ValueError("分区已变化")
    if not args.rollback or action == "inject":
        saved = backup(directory, before, after)
        if not simple:
            print("备份", saved)
    audit(directory, action + "-begin", before, after)
    try:
        with mounted(disk, root, True) as path:
            atomic(config(path), before, after)
        if read_config(disk, root) != after:
            raise RuntimeError("写后回读不一致，请保留现场")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt):
        audit(directory, action + "-incomplete", before, after)
        raise
    audit(directory, action, before, after)
    if not simple:
        print("写后回读一致 ·", diagnose(after, rows, root).summary)
    return 0


def choose_case(source):
    choices = []
    if CASES.is_dir():
        for item in sorted(CASES.iterdir()):
            try:
                directory = case_path(item.name)
                size = private_file(directory / "disk.raw").stat().st_size
                root = private_file(directory / "root.uuid").read_text().strip()
                if root and (source is None or source == root):
                    choices.append((directory.name, root, size))
            except (ValueError, OSError):
                continue
    if not choices:
        print("  没有与所选系统匹配的副本。" if source else "  没有可用的实验副本。")
        return None
    print("\n  选择实验副本   /   原盘保持只读")
    for i, (name, _, size) in enumerate(choices, 1):
        print(f"  [{i}]  {name}   ·   {size / 1024**3:.1f} GiB")
    while True:
        key = input("  [0]  返回\n  traveler > ").strip()
        if key in ("", "0"):
            return None
        if key in {str(i) for i in range(1, len(choices) + 1)}:
            name, root, _ = choices[int(key) - 1]
            return name, root


def main(argv):
    parser = argparse.ArgumentParser(prog="syst repair", description="仅处理受信实验副本的 /boot UUID")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--case", help="实验副本名")
    target.add_argument("--choose", action="store_true", help="编号选择已准备的实验副本")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--simple", action="store_true", help=argparse.SUPPRESS)
    action.add_argument("--demo", action="store_true", help="专业模式 · 进入 demo 副本交互演示")
    action.add_argument("--source-uuid", help="核对来源根分区后进入副本交互")
    action.add_argument("--uuid", help="手动指定 /boot 文件系统 UUID")
    action.add_argument("--rollback", action="store_true", help="恢复故障配置")
    action.add_argument("--verify", action="store_true", help="在带串口探针的实验副本上验证启动")
    parser.add_argument("--apply", action="store_true", help="确认后写入副本")
    args = parser.parse_args(argv)
    if args.choose and (args.demo or args.simple or args.uuid or args.rollback or args.verify or args.apply):
        parser.error("--choose 仅用于查看副本列表")
    if args.apply and not (args.uuid or args.rollback):
        parser.error("--apply 需要 --uuid 或 --rollback")
    if sys.platform != "linux":
        parser.error("仅支持 Linux 实验环境")
    if os.geteuid():
        command = ["sudo", "--", "/usr/local/bin/syst", "repair", *argv]
        if args.simple:
            return subprocess.call(command, stderr=subprocess.DEVNULL)
        return subprocess.call(command)
    os.umask(0o077)
    if args.choose:
        choice = choose_case(args.source_uuid)
        if not choice:
            return 0
        args.case, args.source_uuid = choice
    directory = case_path(args.case)
    with locked_case(directory):
        if args.simple:
            return simple_case(directory)
        if args.demo or args.source_uuid:
            return case_menu(args, directory)
        return run(args, directory)


@contextmanager
def locked_case(directory):
    import fcntl
    import ctypes
    with private_file(directory / "disk.raw").open("rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if ctypes.CDLL(None).unshare(0x00020000):  # CLONE_NEWNS
            raise RuntimeError("无法隔离挂载空间")
        subprocess.run(["mount", "--make-rprivate", "/"], check=True)
        yield
