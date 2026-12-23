"""管理可信 GPT 副本的布局、挂载、配置修改、回滚和启动验证。"""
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
    """拒绝符号链接、多重硬链接和非管理员可改写的副本文件。"""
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
    """从分区表计算字节范围，排除越界与重叠，再按保存的 UUID 选出唯一 ext4 根分区。"""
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
    """在临时目录挂载指定分区。只读模式禁用 ext4 日志回放；vfat 仅允许只读检查。"""
    fs = row.get("fs") or "ext4"
    if fs == "vfat":
        if write:
            raise ValueError("vfat 分区仅允许只读检查")
        mode = "ro"
    elif fs == "ext4":
        mode = "rw" if write else "ro,noload"
    else:
        raise ValueError("不支持的分区文件系统")
    opts = f"loop,offset={row['offset']},sizelimit={row['size']},nodev,nosuid,noexec,{mode}"
    path = Path(tempfile.mkdtemp(dir=disk.parent))
    try:
        # 只读 loop 解绑后可能被 mount 短暂复用。
        for attempt in range(6):
            subprocess.run(["mount", "-t", fs, "-o", opts, disk, path], check=True)
            try:
                readonly = bool(os.statvfs(path).f_flag & os.ST_RDONLY)
                if readonly == (not write):
                    yield path
                    return
                if not write:
                    raise ValueError("未能只读挂载")
            finally:
                subprocess.run(["umount", path], check=True)
            time.sleep(0.1 * (attempt + 1))
        raise ValueError("副本仍为只读，请稍后重试")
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
    """通过临时写层启动副本。仅同时看到登录提示和预期启动分区的挂载证据才判定通过。"""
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


def efi_ref(report):
    entries = [r for r in report.evidence if r["mount"] == "/boot/efi"]
    if len(entries) != 1 or entries[0]["optional"]:
        raise ValueError("需要唯一且必需的 /boot/efi 挂载")
    return entries[0]


def plan_efi(data, rows, root, uid):
    """限定为一次 /boot/efi 的 vfat 8 位 UUID 引用修改，并复核整份配置无剩余风险。"""
    report = diagnose(data, rows, root)
    entry = efi_ref(report)
    if (entry["status"] != "risk" or entry["matches"] or
            not re.fullmatch(r"UUID=[0-9a-fA-F]{4}-[0-9a-fA-F]{4}", entry["reference"]) or
            not any(r["mount"] == "/" and r["status"] == "clear" for r in report.evidence)):
        raise ValueError("只允许修复已失配的 /boot/efi vfat UUID，根分区必须匹配")
    candidates = [r for r in rows if (r.get("uuid") or "").lower() == (uid or "").lower()]
    if (len(candidates) != 1 or candidates[0] == root or candidates[0]["fs"] != "vfat"
            or candidates[0].get("protected")
            or any(candidates[0]["path"] in r["matches"] for r in report.evidence)):
        raise ValueError("需选择同盘唯一、未被引用的 vfat EFI 分区")
    lines = data.decode().splitlines(keepends=True)
    i = entry["line"] - 1
    if lines[i].split()[2] != "vfat":
        raise ValueError("仅支持 vfat EFI 分区")
    lines[i] = lines[i].replace(entry["reference"], "UUID=" + candidates[0]["uuid"], 1)
    result = "".join(lines).encode()
    if diagnose(result, rows, root).status != "clear":
        raise ValueError("修改后仍有未核实条目，拒绝写入")
    return result, candidates[0]


def efi_candidates(data, rows, root):
    """缩小未被引用的同盘 vfat EFI 候选，最终仍需只读确认含 .efi 引导文件。"""
    options = []
    for row in rows:
        if row.get("fs") == "vfat" and row.get("uuid"):
            try:
                plan_efi(data, rows, root, row["uuid"])
            except ValueError:
                continue
            options.append(row)
    return options


def plan(data, rows, root, uid):
    """限定为一次启动引用修改，先在内存中检查整份新配置，再交给写入流程。"""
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
    """核对当前内容后在同目录写临时文件并替换。调用方负责独占目标和保存备份。"""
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


def audit(directory, action, before, after, **details):
    """记录前后摘要和操作结果，报告生成失败时仍保留审计日志。"""
    with (directory / "audit.jsonl").open("a") as out:
        print(json.dumps(dict(time=time.time(), action=action, user=os.getenv("SUDO_UID", "0"),
                              before=digest(before), after=digest(after), **details)), file=out)
        out.flush()
        os.fsync(out.fileno())
    if not action.endswith("-begin"):
        from reports import export
        try:
            export(directory)
        except (OSError, ValueError):
            print("  记录已保存，报告稍后可重新生成。", file=sys.stderr)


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
    """根据分区布局和已有挂载引用缩小候选集，最终选择仍需核对内核文件。"""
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
    print()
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


def repair_options(disk, rows, root, data):
    candidates = candidate_rows(data, rows, root)
    if len(candidates) == 1:
        try:
            check_kernel(disk, candidates[0])
        except (ValueError, OSError, subprocess.SubprocessError):
            return [], None
        return candidates, candidates[0]
    return candidates, None


def execute_repair(request, directory, expected):
    """Both interfaces approve a plan before or inside run, then verify it here."""
    simple = getattr(request, "simple", False)
    run(request, directory, expected=expected)
    disk, rows, root = layout(directory)
    updated = read_config(disk, root)
    report = diagnose(updated, rows, root)
    if (disk, rows, root) != expected[:3] or report.status != "clear":
        raise ValueError("复诊未通过")
    if boot_ref(report)["reference"] != "UUID=" + request.uuid:
        raise ValueError("复诊与已选方案不一致")
    print("  启动设置已修复，正在检查测试系统能否启动。" if simple else
          "  配置正常，正在测试启动…", flush=True)
    try:
        ok = boot(disk, request.uuid, quiet=simple)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        audit(directory, "verification-incomplete", updated, updated)
        return "暂时无法确认测试系统能否启动。"
    audit(directory, "verified" if ok else "boot-failed", updated, updated)
    return "测试系统已能正常启动。" if ok else "测试系统仍未能正常启动。"


def case_menu(args, directory):
    if args.demo and directory.name != "demo":
        raise ValueError("故障注入仅限 demo")
    verification = None
    first_action = getattr(args, "entry", None)
    source_part = getattr(args, "source_partuuid", None)
    demo = args.demo
    while True:
        disk, rows, root = layout(directory)
        if not args.demo and args.source_uuid != root["uuid"]:
            raise ValueError("副本与所选系统的根 UUID 不一致，停止操作")
        if source_part and source_part.lower() != root["partuuid"].lower():
            raise ValueError("根分区身份不符，拒绝操作")
        before = read_config(disk, root)
        report = diagnose(before, rows, root)
        print("\n  实验副本", directory.name, "· 原盘不变")
        print("  初步诊断 ·", report.summary)
        for item in report.evidence:
            if item["issue"]:
                print(f"  fstab 第 {item['line']} 行", repr(item["mount"]),
                      repr(item["reference"]), item["issue"])
        options, recommended = repair_options(disk, rows, root, before)
        if options:
            print("  /boot 异常，可能无法启动。")
            if recommended:
                print("  推荐修正 /boot 引用 · 唯一匹配且已找到内核", recommended["path"])
            else:
                print("  多个分区可选，无法唯一推荐。请先探测。")
        elif report.status != "clear":
            print("  无符合条件的修复方案，请人工核对。")
        elif not verification:
            print("  配置正常。按 4 测试启动。")
        if verification:
            print("  上次启动验证 ·", verification)
        print("  [1] 复查   [2] 详细检查   " +
              ("[3] 选择方案" if options else "[3] 修复锁定") + "   [4] 测试启动")
        if demo:
            print("  [5] 故障注入   ·   /boot 挂载失败")
        print("  [6] 保存快照   [7] 回滚快照")
        if first_action in ("5", "6", "7"):
            key, first_action = first_action, None
        else:
            key = input("  [0] 返回   [Q] 退出\n  traveler > ").strip().lower()
            print()
        if key in ("0", "q"):
            return 10 if key == "q" else 0
        request = argparse.Namespace(case=args.case, apply=True, verify=False, uuid=None,
                                     rollback=False, inject=False)
        try:
            if key in ("6", "7"):
                from snapshots import manage
                if key == "7":
                    verification = None
                manage(directory, root, key)
                continue
            if key == "2":
                probe_case(disk, rows, root, report, options)
                continue
            if key == "3" and options:
                for i, row in enumerate(options, 1):
                    print(f"  [{i}] 修正 /boot 引用 →", row["path"], repr(row["label"]),
                          row["uuid"], "（推荐）" if row == recommended else "")
                print("  [0] 暂不修复 · 仅修改挂载配置，确认后自动复诊并验证启动")
                index = input("  选择 /boot 分区编号，回车取消 > ").strip()
                if index not in [str(i) for i in range(1, len(options) + 1)]:
                    continue
                request.uuid = options[int(index) - 1]["uuid"]
            elif key == "4":
                print("  正在测试启动…", flush=True)
                request.verify = True
            elif key == "5" and demo:
                if report.status != "clear" or not (directory / (digest(before) + ".bak")).exists():
                    print("  需要已修复且保留故障备份的 demo 副本。")
                    continue
                print("  将使 demo 的 /boot 无法挂载。只修改副本，可用 [3] 修复。")
                request.rollback = request.inject = True
            else:
                continue
            verification = None
            if request.uuid:
                verification = execute_repair(request, directory, (disk, rows, root, before))
                continue
            status = run(request, directory, expected=(disk, rows, root, before))
            if request.verify:
                verification = "未通过" if status else "通过，登录提示与 /boot 实际挂载均匹配"
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
            print("  操作未完成", repr(str(error)))
        print("  正在复查…")


def simple_case(directory):
    disk, rows, root = layout(directory)
    data = read_config(disk, root)
    report = diagnose(data, rows, root)
    if report.status == "clear":
        print("  本次检查   ·   启动设置未发现异常")
        return 0
    _, recommended = repair_options(disk, rows, root, data)
    if not recommended:
        print("  测试系统的启动设置可能有问题。暂时无法自动修复。")
        return 0
    print("  本次检查   ·   启动设置异常\n\n    •  测试系统可能无法正常启动。\n\n  要修复这个副本吗？")
    print("  [1] 修复   [2] 不修复", flush=True)
    if input().strip() != "1":
        audit(directory, "repair-cancelled", data, data)
        print("  未做更改。")
        return 0
    request = argparse.Namespace(uuid=recommended["uuid"], rollback=False, verify=False,
                                 apply=True, case=directory.name, simple=True)
    try:
        print("  " + execute_repair(request, directory, (disk, rows, root, data)))
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        print("  未能确认修复成功。")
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


def choose_case(source, part=None, injection=False):
    choices = []
    if CASES.is_dir():
        for item in sorted(CASES.iterdir()):
            try:
                if injection and item.name != "demo":
                    continue
                directory = case_path(item.name)
                size = private_file(directory / "disk.raw").stat().st_size
                root = private_file(directory / "root.uuid").read_text().strip()
                if root and (source is None or source == root):
                    if part and layout(directory)[2]["partuuid"].lower() != part.lower():
                        continue
                    choices.append((directory.name, root, size))
            except (ValueError, OSError, subprocess.SubprocessError):
                continue
    if not choices:
        print("  没有与所选系统匹配的副本。" if source else "  没有可用的实验副本。")
        return None
    print("\n  选择副本 · 原盘不变")
    for i, (name, _, size) in enumerate(choices, 1):
        print(f"  [{i}]  {name}   ·   {size / 1024**3:.1f} GiB")
    while True:
        key = input("  [0]  返回\n  traveler > ").strip()
        print()
        if key in ("", "0"):
            return None
        if key in {str(i) for i in range(1, len(choices) + 1)}:
            name, root, _ = choices[int(key) - 1]
            return name, root


def main(argv):
    parser = argparse.ArgumentParser(prog="syst repair", description="诊断和修复受信实验副本")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--case", help="实验副本名")
    target.add_argument("--choose", action="store_true", help="编号选择已准备的实验副本")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--blind", action="store_true", help="仅根据当前副本诊断，配合 --apply 交互修复")
    action.add_argument("--simple", action="store_true", help=argparse.SUPPRESS)
    action.add_argument("--demo", action="store_true", help="专业模式 · 进入 demo 副本交互演示")
    action.add_argument("--source-uuid", help="核对来源根分区后进入副本交互")
    action.add_argument("--uuid", help="手动指定 /boot 文件系统 UUID")
    action.add_argument("--rollback", action="store_true", help="恢复故障配置")
    action.add_argument("--verify", action="store_true", help="在带串口探针的实验副本上验证启动")
    from remedies import INDEX
    parser.add_argument("--skill", choices=["repair." + k for k in INDEX], help="只检查指定的修复项")
    parser.add_argument("--apply", action="store_true", help="确认后写入副本")
    parser.add_argument("--source-partuuid", help=argparse.SUPPRESS)
    parser.add_argument("--entry", choices=["4", "5", "6", "7"], help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.skill and not args.blind:
        parser.error("--skill 仅用于 --blind")
    if (args.entry or args.source_partuuid) and not (args.choose and args.source_uuid and args.source_partuuid):
        parser.error("缺少所选系统的分区身份")
    if args.choose and (args.blind or args.demo or args.simple or args.uuid or args.rollback or args.verify or args.apply):
        parser.error("--choose 仅用于查看副本列表")
    if args.apply and not (args.blind or args.uuid or args.rollback):
        parser.error("--apply 需要 --blind、--uuid 或 --rollback")
    if sys.platform != "linux":
        parser.error("仅支持 Linux 实验环境")
    if os.geteuid():
        command = ["sudo", "--", "/usr/local/bin/syst", "repair", *argv]
        if args.simple:
            return subprocess.call(command, stderr=subprocess.DEVNULL)
        return subprocess.call(command)
    os.umask(0o077)
    if args.choose:
        choice = choose_case(args.source_uuid, args.source_partuuid, args.entry == "5")
        if not choice:
            return 0
        args.case, args.source_uuid = choice
    directory = case_path(args.case)
    with locked_case(directory):
        if args.blind:
            from treatment import on_copy
            on_copy(directory, *layout(directory), preview=not args.apply, selected=args.skill)
            return 0
        if args.simple:
            return simple_case(directory)
        if args.demo or args.source_uuid:
            return case_menu(args, directory)
        return run(args, directory)


@contextmanager
def locked_case(directory):
    """非阻塞地独占副本，并在私有挂载命名空间内操作，避免传播挂载变更。"""
    import fcntl
    import ctypes
    with (directory / ".case.lock").open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("另一个会话正在使用此目标，请先退出该会话。") from exc
        if ctypes.CDLL(None).unshare(0x00020000):  # CLONE_NEWNS
            raise RuntimeError("无法隔离挂载空间")
        subprocess.run(["mount", "--make-rprivate", "/"], check=True)
        yield
