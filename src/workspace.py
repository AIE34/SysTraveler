"""管理登记盘的持久模拟副本，只有明确选择覆盖时才写回整盘。"""
import hashlib
import time
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import labdisk as lab
import simulation
import saved_systems as saved
from faults import BY_KEY
from offline import collect, directory_text, new_report
from repair import (atomic, audit, config, layout, locked_case, mounted,
                    private_file, sync_directory)
from snapshots import fingerprint, manage, stamp
from skills import REGISTRY
from skills.operations import WorkspaceTarget

BLOCK = 2**20

# 多分支启动顺序环演示：仅新增未占用的标准角色单元与日志线索，不启用到 wants，不影响启动。
CYCLE_MARKER = "cycle-demo.json"
CYCLE_SYSLOG_BACKUP = "cycle-syslog.before"
CYCLE_LOG_LINE = "systemd[1]: portal.service: Failed with result exit-code.\n"
CYCLE_UNITS = {
    "portal.service": "[Unit]\nRequires=containerd.service dropbear.service sddm.service\nAfter=containerd.service dropbear.service sddm.service\n",
    "containerd.service": "[Unit]\nRequires=syst-dep-c1.service\nAfter=syst-dep-c1.service\n",
    "syst-dep-c1.service": "[Unit]\nRequires=syst-dep-c2.service\nAfter=syst-dep-c2.service\n",
    "syst-dep-c2.service": "[Unit]\nAfter=network.target\n",
    "dropbear.service": "[Unit]\nRequires=syst-dep-s1.service\nAfter=syst-dep-s1.service\n",
    "syst-dep-s1.service": "[Unit]\nRequires=syst-dep-s2.service\nAfter=syst-dep-s2.service\n",
    "syst-dep-s2.service": "[Unit]\nAfter=dropbear.service\n",
    "sddm.service": "[Unit]\nRequires=syst-dep-d1.service\nAfter=syst-dep-d1.service\n",
    "syst-dep-d1.service": "[Unit]\nRequires=syst-dep-d2.service\nAfter=syst-dep-d2.service\n",
    "syst-dep-d2.service": "[Unit]\nAfter=network.target\n",
}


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


def config_signature(path):
    """只对实验涉及的配置做变化提示，不能替代覆盖原盘前的整盘校验。"""
    result = hashlib.sha256()
    for locate in [config, *(case.file for case in BY_KEY.values())]:
        try:
            value = hashlib.sha256(locate(path).read_bytes()).digest()
        except (ValueError, OSError):
            value = b"?"
        result.update(value)
    return result.hexdigest()


def prepare(home, row, source=None):
    """读取时始终独立复制。原盘与已保存副本均不会成为当前工作盘。"""
    work = home / "simulation"
    if work.exists():
        lab.require(not (saved.checked(work) / "disk.raw").exists(), "请先保留旧工作盘")
        saved.archive(work)
    if source:
        saved.copy_system(source, work, loading=True)
        return work
    print("  正在复制原盘…", flush=True)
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
        disk, _, root = layout(stage)
        with mounted(disk, root) as path:
            with (stage / "source.config").open("x") as fp:
                fp.write(config_signature(path))
        (stage / ".temporary").touch(mode=0o600)
        sync_directory(stage)
        stage.rename(work)
        sync_directory(home)
    return work


def warn_difference(work, row):
    """提示来源差异，不替用户切换或覆盖选中的版本。"""
    with lab.partition(row) as path:
        current = config_signature(path)
    marker = work / "source.config"
    if marker.exists():
        baseline = private_file(marker).read_text()
    else:
        disk, _, root = layout(work)
        with mounted(disk, root) as path:
            baseline = config_signature(path)
    if current != baseline:
        print("  副本与当前原盘的配置基线不同。要检查原盘的新故障，请返回选择新建。")


def static_report(disk, rows, root):
    """启动前只取一次工作盘证据，与客机运行读数分开。"""
    with mounted(disk, root) as path:
        from host import release
        report = new_report("offline", root["path"], "模拟系统")
        report["target_os"] = release(directory_text(path, "usr/lib/os-release") or "") or release(
            directory_text(path, "etc/os-release") or "")
        return collect(report, rows, lambda name: directory_text(path, name))


def scan(disk, rows, root):
    from knowledge import enrich
    report = enrich(static_report(disk, rows, root),False)
    for option in report["knowledge"].get("options", [])[:2]:
        print("  副本静态候选 ·", option["title"], "·", option["confidence"])
    print("  " + report["assessment"])
    for item in report["history"][:3]:
        print("  历史 ·", item["signal"], "·", item["count"], "次")
    for risk in report["risks"]:
        print("  ·", ascii(risk) if not risk.isprintable() else risk)
    return report


def _unit_dir(root):
    import stat
    path = root
    for part in ("etc", "systemd", "system"):
        path = path / part
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise ValueError("单元目录异常")
    return path


def _guest_log(path):
    """检查待测系统 var/log/syslog：允许属主为客机 syslog 账号，但拒绝符号链接、硬链接和超大文件。"""
    import stat
    log_parent = path / "var/log"
    lab.require(stat.S_ISDIR(log_parent.lstat().st_mode), "日志目录异常")
    syslog = log_parent / "syslog"
    if not syslog.exists() and not syslog.is_symlink():
        return syslog, False, b""
    info = syslog.lstat()
    lab.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 16 * 1024 * 1024,
                "syslog 文件类型异常或过大")
    return syslog, True, syslog.read_bytes()


def inject_cycle(work, disk, rows, root):
    """在模拟副本预置三分支服务启动依赖环（SSH 分支成环），供 AI 语义选路与追问对照演示。"""
    import json
    marker = work / CYCLE_MARKER
    if marker.exists():
        return remove_cycle(work, disk, rows, root)
    with mounted(disk, root) as path:
        unit_dir = _unit_dir(path)
        for name in CYCLE_UNITS:
            if (unit_dir / name).exists() or (unit_dir / name).is_symlink():
                raise ValueError(f"副本已存在 {name}，为避免覆盖原有配置已取消")
        _, had_log, before_log = _guest_log(path)
    print("  模拟系统 · 多分支服务依赖环（AI 语义选路演示）")
    print("  将在副本新增 portal.service 及容器/远程登录/图形登录三条依赖链（仅远程登录链成环），")
    print("  并追加一条历史失败日志；不启用开机自启，可用 [3]→[8] 随时移除。")
    if input("  [1] 确认注入   [0] 取消 > ").strip() != "1":
        return
    after_log = (before_log + (b"" if not before_log or before_log.endswith(b"\n") else b"\n")
                 + CYCLE_LOG_LINE.encode("utf8"))
    if had_log:
        backup = work / CYCLE_SYSLOG_BACKUP
        backup.write_bytes(before_log)
    with mounted(disk, root, True) as path:
        unit_dir = _unit_dir(path)
        for name, body in CYCLE_UNITS.items():
            dest = unit_dir / name
            with dest.open("x", encoding="utf8") as out:
                out.write(body)
            dest.chmod(0o644)
        syslog, exists_now, cur_now = _guest_log(path)
        lab.require(exists_now == had_log and cur_now == before_log, "syslog 在写入前发生变化")
        if had_log:
            atomic(syslog, before_log, after_log)
        else:
            with syslog.open("xb") as out:
                out.write(after_log)
            syslog.chmod(0o640)
    record = dict(units=sorted(CYCLE_UNITS), had_log=had_log,
                  before_sha=fingerprint_bytes(before_log), after_sha=fingerprint_bytes(after_log))
    marker.write_text(json.dumps(record, indent=2), encoding="utf8")
    audit(work, "inject", before_log, after_log, fault="cycle")
    print("  已注入多分支服务依赖环。")
    print("  建议体验：进入 [12] 联合诊断，输入“登录不进去”并允许模型读口述，对比脚本模式。")
    scan(disk, rows, root)


def fingerprint_bytes(data):
    return hashlib.sha256(data).hexdigest()


def remove_cycle(work, disk, rows, root):
    """仅移除由本演示记录创建且未被外部改动的单元文件与日志追加内容。"""
    import json
    marker = work / CYCLE_MARKER
    record = json.loads(private_file(marker).read_text(encoding="utf8"))
    print("  模拟系统 · 移除多分支服务依赖环演示")
    if input("  [1] 确认移除   [0] 取消 > ").strip() != "1":
        return
    with mounted(disk, root) as path:
        unit_dir = _unit_dir(path)
        for name in record["units"]:
            target = unit_dir / name
            if target.exists():
                lab.require(target.read_text(encoding="utf8") == CYCLE_UNITS[name], f"{name} 已被修改，拒绝自动删除")
        _, _, cur_log = _guest_log(path)
        lab.require(fingerprint_bytes(cur_log) == record["after_sha"], "syslog 已被其他操作修改，拒绝自动覆盖")
    backup = work / CYCLE_SYSLOG_BACKUP
    before_log = private_file(backup).read_bytes() if record["had_log"] else b""
    if record["had_log"]:
        lab.require(fingerprint_bytes(before_log) == record["before_sha"], "syslog 备份摘要不符")
    with mounted(disk, root, True) as path:
        unit_dir = _unit_dir(path)
        for name in record["units"]:
            target = unit_dir / name
            if target.exists():
                target.unlink()
        syslog, _, cur_now = _guest_log(path)
        lab.require(fingerprint_bytes(cur_now) == record["after_sha"], "syslog 在移除前发生变化")
        if record["had_log"]:
            atomic(syslog, cur_now, before_log)
        elif syslog.exists():
            syslog.unlink()
    backup.unlink(missing_ok=True)
    marker.unlink(missing_ok=True)
    audit(work, "restore", cur_log, before_log, fault="cycle")
    print("  已移除多分支服务依赖环演示。")
    scan(disk, rows, root)


def inject(work, disk, rows, root):
    """在模拟副本中构造一项故障，保存修改前内容并重新检测。"""
    cycle_active = (work / CYCLE_MARKER).exists()
    report = scan(disk, rows, root)
    key = lab.select_fault(include_cycle=True, cycle_active=cycle_active)
    if key is None:
        return
    if key == "cycle":
        return inject_cycle(work, disk, rows, root)
    lab.require(not report["config_faults"] and not report["risks"], "请先修复当前故障")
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
        print("  此系统未登记为实验盘，仅提供临时只读模拟。")
        action = select_item("临时模拟", [("后台启动并采样", "sample"), ("进入临时串口终端", "console")])
        if action == "console":
            return simulation.console(row=row)
        if action == "sample":
            return simulation.sample(row=row)
        return 0
    with locked_case(lab.LAB):
        store = saved.library(lab.LAB)
        while True:
            action = select_item("模拟启动", [("从原盘新建", "new"), ("读取副本", "load"),
                                           ("管理副本", "manage")])
            if not action:
                return 0
            try:
                if action == "manage":
                    saved.manage(store, select_item)
                    continue
                source = saved.choose(store, select_item) if action == "load" else None
                if action == "load" and not source:
                    continue
                lab.inspect_target(binding, token)
                work = prepare(lab.LAB, row, source)
                try:
                    if source:
                        print("  读取副本 ·", source.name)
                        warn_difference(work, row)
                    print("  退出后丢弃临时工作盘和快照。按 11 保存工作盘。")
                    result = workspace_menu(work, row, binding, token, select_item)
                finally:
                    saved.discard(work)
                if result == 10:
                    return result
            except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                print("  操作未完成 ·", str(exc) if str(exc).isprintable() else ascii(exc))


def workspace_menu(work, row, binding, token, select_item):
    """启动和读取共用同一会话。修改工作盘前释放临时客机，之后从新状态启动。"""
    session = None
    try:
        while True:
            disk, rows, root = layout(work)
            from maintenance import simulated, local_menu
            fresh = simulated(work, binding, disk, rows, root)
            context = WorkspaceTarget(work, binding, token, disk, rows, root)
            if session is None:
                session = simulation.Background(context)
            print("\n  模拟系统 ·", "Debian 13.6" if fresh else row["disk"] + " 的副本")
            print("  后台采样中" if session.thread.is_alive() else session.latest)
            print("  [1] 查看实时结果   [2] 离线检测")
            print("  [3] 注入故障   [4] 修复故障")
            print("  [5] 保存快照   [6] 回滚快照")
            if not fresh:
                print("  [7] 覆盖原盘   [8] 仅应用修复")
            print("  [9] 数据迁移   [10] 系统重装")
            import profiles
            assisted = profiles.active in ("local","cloud")
            extra = "   [12] 联合诊断 · " + profiles.LABELS[profiles.active] if assisted else ""
            print("  [11] 保存当前副本" + extra + "   [13] 模拟终端")
            print("  [0] 返回   [Q] 退出")
            key = input("  traveler > ").strip().lower()
            print()
            try:
                if key in ("q", "0"):
                    return 10 if key == "q" else 0
                session.touched = time.monotonic()
                if key == "1":
                    if session.thread.is_alive():
                        for issue in session.issues:
                            print("  启动前配置 ·", issue if issue.isprintable() else ascii(issue))
                        print(session.latest)
                    else:
                        session.close()
                        session = None
                    continue
                if key == "11":
                    name = input("  保存工作盘，不含本次快照及开机临时写入。副本名称，回车取消 > ").strip()
                    if name:
                        dest = saved.destination(saved.checked(lab.LAB / "saved"), name)
                        saved.copy_system(work, dest)
                        print("  已保存 ·", name)
                    continue
                if key == "13":
                    session.close()
                    session = None
                    simulation.console(disk=disk)
                    continue
                if key == "12" and assisted:
                    from agent import workspace_plan
                    if profiles.active=="local" or input("  [1] 使用本地检索并发送脱敏证据到联网模型   [0] 返回 > ").strip() == "1":
                        session.close()
                        session = None
                        workspace_plan(work, disk, rows, root)
                    continue
                if key in ("3", "4", "6", "9", "10"):
                    session.close()
                    session = None
                if key in ("9", "10"):
                    local_menu(select_item, work, binding, key)
                    continue
                if fresh and key in ("7", "8"):
                    print("  重装后的模拟系统不能写回原盘。")
                    continue
                actions = {"2": "verify.offline",
                           "3": "experiment.inject", "5": "snapshot.save",
                           "6": "snapshot.restore", "7": "disk.publish", "8": "disk.apply"}
                if key == "4":
                    from treatment import on_copy
                    on_copy(work, disk, rows, root, mode="workspace")
                    key = "2"
                if key in actions:
                    REGISTRY.invoke(actions[key], "workspace", context=context)
            except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                print("  操作未完成 ·", str(exc) if str(exc).isprintable() else ascii(exc))

    finally:
        if session:
            session.close()
