"""管理登记盘的持久模拟副本，只有明确选择覆盖时才写回整盘。"""
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import labdisk as lab
import simulation
from faults import BY_KEY
from offline import collect, directory_text, new_report
from repair import (atomic, audit, config, layout, locked_case, mounted,
                    private_file, sync_directory)
from snapshots import fingerprint, manage, stamp
from skills import REGISTRY
from skills.operations import WorkspaceTarget

BLOCK = 2**20


def read_disk(fd, size, dest=None):
    """从盘首读取指定容量并计算摘要，复制时可以跳过全零块的实际分配。"""
    os.lseek(fd, 0, os.SEEK_SET)
    check = hashlib.sha256()
    remaining = size
    zero = bytes(BLOCK)
    while remaining:
        block = os.read(fd, min(remaining, BLOCK))
        lab.require(block, "原盘读取不完整")
        check.update(block)
        remaining -= len(block)
        if dest:
            if block == zero:
                dest.seek(BLOCK, os.SEEK_CUR)
            else:
                dest.write(block)
    if dest:
        dest.truncate(size)
        dest.flush()
        os.fsync(dest.fileno())
    return check.hexdigest()


def clone(fd, size, path, expected=None):
    """将源盘复制到新文件并回读校验，提供预期摘要时同时检查原盘有无变化。"""
    lab.require(shutil.disk_usage(path.parent).free > size + 512 * BLOCK, "空间不足")
    with path.open("xb") as out:
        value = read_disk(fd, size, out)
    lab.require((expected is None or expected == value) and fingerprint(path) == value,
                "原盘已变化或备份校验失败")
    sync_directory(path.parent)
    return value


def prepare(home, row):
    """首次进入时从原盘创建副本并保存来源摘要，之后沿用工作盘上的修复进度。"""
    work = home / "simulation"
    if not work.exists():
        print("  首次使用，正在复制原盘…", flush=True)
        with tempfile.TemporaryDirectory(dir=home) as tmp:
            stage = Path(tmp) / "new"
            stage.mkdir()
            with simulation.open_target(row) as (fd, size):
                value = clone(fd, size, stage / "disk.raw")
            for name, text in (("root.uuid", row["uuid"]), ("source.sha256", value)):
                with (stage / name).open("x") as out:
                    out.write(text)
                    out.flush()
                    os.fsync(out.fileno())
            layout(stage)
            sync_directory(stage)
            stage.rename(work)
            sync_directory(home)
    lab.require(not work.is_symlink() and work.stat().st_uid == 0
                and not work.stat().st_mode & 0o077, "副本目录异常")
    return work


def scan(disk, rows, root):
    with mounted(disk, root) as path:
        from host import release
        from knowledge import enrich
        report = new_report("offline", root["path"], "模拟系统")
        report["target_os"] = release(directory_text(path, "usr/lib/os-release") or "") or release(
            directory_text(path, "etc/os-release") or "")
        report = enrich(collect(report, rows, lambda name: directory_text(path, name)))
    for option in report["knowledge"].get("options", [])[:2]:
        print("  副本静态候选 ·", option["title"], "·", option["confidence"])
    print("  " + report["assessment"])
    for item in report["history"][:3]:
        print("  历史 ·", item["signal"], "·", item["count"], "次")
    for risk in report["risks"]:
        print("  ·", ascii(risk) if not risk.isprintable() else risk)
    return report


def inject(work, disk, rows, root):
    """在模拟副本中构造一项故障，保存修改前内容并重新检测。"""
    report = scan(disk, rows, root)
    lab.require(not report["config_faults"] and not report["risks"], "请先修复当前故障")
    key = lab.select_fault()
    if key is None:
        return
    case = BY_KEY.get(key)
    locate = case.file if case else config
    with mounted(disk, root) as path:
        before = locate(path).read_bytes()
    if case:
        after = case.inject(before)
    else:
        from repair import boot_ref, diagnose
        import uuid
        entry = boot_ref(diagnose(before, rows, root))
        lab.require(entry["status"] == "clear", "无法核对启动分区")
        lines = before.splitlines(keepends=True)
        n = entry["line"] - 1
        lines[n] = lines[n].replace(entry["reference"].encode(),
                                    ("UUID=" + str(uuid.uuid4())).encode(), 1)
        after = b"".join(lines)
    from treatment import persist, Proposal, target_id
    action = "注入"
    print("  模拟系统 ·", case.label if case else "启动挂载失败")
    if input(f"  [1] 确认{action}   [0] 取消 > ").strip() != "1":
        return
    persist(work, Proposal(key, before, after, target_id(root)))
    audit(work, action + "-begin", before, after, fault=key)
    with mounted(disk, root, True) as path:
        atomic(locate(path), before, after)
    with mounted(disk, root) as path:
        lab.require(locate(path).read_bytes() == after, "回读失败")
    audit(work, action, before, after, fault=key)
    print("  已" + action + "，正在复查。")
    scan(disk, rows, root)


def replace_bytes(fd, disk, size, expected, *, empty=False):
    """覆盖前核对镜像，写完同步并回读整盘。仅调用方已验证全盘为零时可传 empty=True。"""
    lab.require(disk.stat().st_size == size and fingerprint(disk) == expected, "副本已变化")
    os.lseek(fd, 0, os.SEEK_SET)
    with disk.open("rb") as src:
        remaining = size
        # 跳过写入不会清除旧数据，只有已确认全零的目标盘才能跳过零块。
        zero = bytes(BLOCK) if empty else None
        while remaining:
            block = src.read(min(BLOCK, remaining))
            lab.require(block, "副本读取失败")
            if block == zero:
                os.lseek(fd, len(block), os.SEEK_CUR)
                remaining -= len(block)
                continue
            view = memoryview(block)
            while view:
                count = os.write(fd, view)
                lab.require(count > 0, "写入失败")
                view = view[count:]
            remaining -= len(block)
    os.fsync(fd)
    lab.require(read_disk(fd, size) == expected, "写后校验失败")


def publish(work, binding, token, disk, rows, root):
    """先备份并确认原盘未偏离副本创建时的状态，再覆盖整盘。写入中断需用备份人工恢复。"""
    row, _, _ = lab.inspect_target(binding, token)
    source = private_file(work / "source.sha256").read_text().strip()
    report = scan(disk, rows, root)
    lab.require(not report["risks"], "仍有风险，请先修复")
    lab.require("etc/fstab" in report["sources"] and
                all(any(i["mount"] == name and i["status"] == "clear"
                        for i in report["mount_checks"]) for name in ("/", "/boot")),
                "无法确认启动分区")
    initial = stamp(disk)
    expected = fingerprint(disk)
    lab.require(expected != source, "副本与原盘相同")
    print("  模拟系统 →", row["disk"], f"({binding['size']/2**30:g} GiB)")
    print("  将替换整盘，所有分区和文件都会被覆盖。断电可能导致无法启动。")
    if input("  [1] 备份原盘   [0] 取消 > ").strip() != "1":
        return
    with simulation.open_target(row, write=True) as (fd, size):
        lab.require(size == binding["size"] == initial[2], "容量不符")
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            staged = Path(tmp) / "original.raw"
            print("  正在备份并核对原盘…", flush=True)
            clone(fd, size, staged, source)
            backup = work / ("original-" + source + ".raw")
            staged.replace(backup)
            sync_directory(work)
        print("  已备份", backup, flush=True)
        if input("  输入 覆盖 " + row["disk"] + " 确认，回车取消 > ").strip() != "覆盖 " + row["disk"]:
            return
        again, _, _ = lab.inspect_target(binding, token)
        lab.require(again["device"] == row["device"] and stamp(disk) == initial
                    and read_disk(fd, size) == source, "原盘或副本已变化")
        audit(work, "overwrite-begin", source.encode(), expected.encode(), backup=backup.name)
        try:
            print("  正在覆盖并校验，请勿关机。", flush=True)
            replace_bytes(fd, disk, size, expected)
        except BaseException:
            print("  覆盖未完成，请勿启动原盘。备份位置", backup)
            raise
        audit(work, "overwrite-ok", source.encode(), expected.encode(), backup=backup.name)
        temp = work / "next.sha256"
        with temp.open("w") as out:
            out.write(expected)
            out.flush()
            os.fsync(out.fileno())
        temp.replace(work / "source.sha256")
        sync_directory(work)
        print("  覆盖完成，整盘校验通过。请重启验证。")


def enter(row, token, select_item):
    """锁定工作区并在每轮操作前重读布局。重装改变分区身份后禁止将新布局写回原盘。"""
    os.umask(0o077)
    try:
        binding = lab.registration()
        lab.inspect_target(binding, token)
    except (ValueError, OSError):
        print("  此系统仅支持临时采样。")
        return simulation.sample(row=row)
    with locked_case(lab.LAB):
        work = prepare(lab.LAB, row)
        while True:
            disk, rows, root = layout(work)
            from maintenance import simulated, local_menu
            fresh = simulated(work, binding, disk, rows, root)
            print("\n  模拟系统 ·", "Debian 13.6" if fresh else row["disk"] + " 的副本")
            print("  [1] 实时采样   [2] 离线检测")
            print("  [3] 注入故障   [4] 修复故障")
            print("  [5] 保存快照   [6] 回滚快照")
            if not fresh:
                print("  [7] 覆盖原盘   [8] 仅应用修复")
            print("  [9] 数据迁移   [10] 系统重装   [0] 返回   [Q] 退出")
            key = input("  traveler > ").strip().lower()
            print()
            try:
                if key in ("q", "0"):
                    return 10 if key == "q" else 0
                if key in ("9", "10"):
                    local_menu(select_item, work, binding, key)
                    continue
                if fresh and key in ("7", "8"):
                    print("  重装后的模拟系统不能写回原盘。")
                    continue
                context = WorkspaceTarget(work, binding, token, disk, rows, root)
                actions = {"1": "simulation.sample", "2": "verify.offline",
                           "3": "experiment.inject", "5": "snapshot.save",
                           "6": "snapshot.restore", "7": "disk.publish", "8": "disk.apply"}
                if key == "4":
                    from treatment import on_copy
                    on_copy(work, disk, rows, root, mode="workspace")
                    key = "2"
                if key in actions:
                    result = REGISTRY.invoke(actions[key], "workspace", context=context)
                    if key == "1" and result == 10:
                        return 10
            except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                print("  操作未完成 ·", str(exc) if str(exc).isprintable() else ascii(exc))
