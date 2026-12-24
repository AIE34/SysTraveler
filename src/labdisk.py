"""仅操作已登记的 VMware 实验盘，设备位置、分区标识及整盘备份需独立核对。"""
from contextlib import contextmanager
import argparse
import base64
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from faults import CASES, BY_KEY
from linuxfs import DIRECT_FS, btrfs_mount_kwargs, safe_mount, verify_direct_target
from repair import (mounted, atomic, audit, boot_ref, config, diagnose, digest, layout, locked_case,
                    plan, private_file, read_config, sync_directory)
from simulation import (Monitor, accelerator, discover, inventory, layer, machine,
                        open_target, target_disk)
from snapshots import fingerprint, stamp

LAB = Path("/var/lib/syst/lab-target")
REPAIRS = Path("/var/lib/syst/repairs")


def require(ok, message):
    """安全不变量断言：条件不成立时抛出 ValueError，阻断后续扫描或写入。"""
    if not ok:
        raise ValueError(message)


def registration():
    """从管理员控制的私有目录加载登记记录；不限制主板厂商，只核验登记目录与字段。"""
    for path in (LAB.parent, LAB):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_uid and not info.st_mode & 0o022,
                "实验目录不可信")
    require(not LAB.stat().st_mode & 0o077, "实验目录必须私有")
    binding = json.loads(private_file(LAB / "target.json").read_text())
    require(isinstance(binding, dict) and
            {"uuid", "partuuid", "boot", "partitions", "slot", "size", "config", "sha256"} <= binding.keys(),
            "测试盘登记不完整")
    return binding


def inspect_target(binding, token, *, installed=False):
    """用本次选择、控制器位置和分区清单交叉验证。新装系统不沿用旧的独立启动分区。"""
    rows = discover(inventory())
    roots = [r for r in rows if r.get("uuid") == binding["uuid"]]
    require(len(roots) == 1, "测试盘缺失或重复")
    root = roots[0]
    disk = target_disk(root, rows)
    from simulation import identity
    require(identity(root) == token and root["partuuid"] == binding["partuuid"]
            and root["fs"] == "ext4" and not root["ro"], "所选系统与登记信息不符")
    link = Path("/dev/disk/by-path") / binding["slot"]
    require(str(link.resolve(strict=True)) == disk["path"] and not disk["ro"]
            and disk["size"] == binding["size"], "虚拟控制器位置或容量有变化")
    group = [r for r in rows if r["disk"] == disk["path"] and r["type"] == "part"]
    require(sorted(r["partuuid"] for r in group) == binding["partitions"], "分区清单变化")
    if installed:
        return root, None, group
    boot, = [r for r in group if r["uuid"] == binding["boot"] and r["fs"] == "ext4"
             and r["label"] == "BOOT" and r != root]
    return root, boot, group


@contextmanager
def partition(row, write=False, mount_parent=None, subvol=None, subvolid=None):
    """按已核对的设备号挂载 ext4/XFS/Btrfs（或只读挂载 vfat 核验 EFI），确认实际文件系统确属所选设备。"""
    fs = (row.get("fs") or "ext4").lower()
    if fs in ("xfs", "btrfs"):
        parent = mount_parent or LAB
        with safe_mount(row, write=write, subvol=subvol, subvolid=subvolid, mount_parent=parent) as path:
            yield path
        return
    if fs == "vfat":
        require(not write, "vfat 分区仅允许只读核验")
        opts = "nodev,nosuid,noexec,ro"
    elif fs == "ext4":
        opts = "nodev,nosuid,noexec," + ("rw" if write else "ro,noload")
    else:
        require(False, "不支持的分区文件系统")
    parent = mount_parent or LAB
    path = Path(tempfile.mkdtemp(dir=parent))
    try:
        dev = Path(row["path"]).lstat()
        require(stat.S_ISBLK(dev.st_mode) and
                f"{os.major(dev.st_rdev)}:{os.minor(dev.st_rdev)}" == row["device"],
                "设备号已变化")
        subprocess.run(["mount", "-t", fs, "-o", opts, row["path"], path], check=True)
        try:
            require(path.stat().st_dev == dev.st_rdev, "挂载设备与目标不符")
            yield path
        finally:
            subprocess.run(["umount", path], check=True)
    finally:
        path.rmdir()


def current(root):
    """只读挂载已核对的根分区并返回 /etc/fstab 原始字节。"""
    with partition(root) as path:
        return config(path).read_bytes()


def original_config(binding):
    """读取登记时的原始 fstab 备份并核验 SHA-256 摘要，防止恢复基准被篡改。"""
    original = private_file(LAB / "original.fstab").read_bytes()
    require(digest(original) == binding["config"], "原配置备份异常")
    return original


def verify_image(raw, checksum, quiet=False):
    """同次开机内复用只读备份的完整校验。替换、写入或权限变化后重新计算。"""
    cache = LAB / ".verified-image.json"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    before = stamp(private_file(raw))
    record = [boot, checksum, *before]
    if boot and not raw.stat().st_mode & 0o222:
        try:
            if json.loads(private_file(cache).read_text()) == record:
                return
        except (OSError, ValueError):
            pass
    if not quiet:
        print("  正在核实整盘备份…", flush=True)
    require(fingerprint(raw) == checksum and stamp(raw) == before, "备份校验失败，停止操作")
    with tempfile.NamedTemporaryFile("w", dir=LAB, delete=False) as out:
        json.dump(record, out)
    os.replace(out.name, cache)


def verified_backup(binding, root, quiet=False):
    """对照原登记记录检查备份身份、整盘摘要和启动配置，避免把错误副本当作恢复来源。"""
    raw, rows, saved = layout(LAB)
    require(raw.stat().st_size == binding["size"] and saved["uuid"] == root["uuid"]
            and saved["partuuid"].lower() == root["partuuid"].lower(), "备份身份不符")
    checksum = private_file(LAB / "verified.sha256").read_text().strip()
    require(checksum == binding["sha256"], "备份登记摘要异常")
    verify_image(raw, checksum, quiet)
    require(read_config(raw, saved) == original_config(binding), "备份与原配置不一致")


def changes(before, original, rows, root, boot, inject):
    """计算登记盘 /boot 故障注入或撤销的目标字节；发现备份以外的额外改动即拒绝覆盖。"""
    clean = diagnose(original, rows, root)
    entry = boot_ref(clean)
    require(clean.status == "clear" and entry["reference"] == "LABEL=BOOT"
            and entry["matches"] == [boot["path"]], "原始启动配置无法唯一核对")
    if inject:
        require(before == original, "配置与备份不符")
        lines = original.splitlines(keepends=True)
        n = entry["line"] - 1
        lines[n] = lines[n].replace(b"LABEL=BOOT", f"UUID={uuid.uuid4()}".encode(), 1)
        bad = b"".join(lines)
    else:
        bad = before
    fixed, candidate = plan(bad, rows, root, boot["uuid"])
    require(candidate == boot and fixed == original.replace(
        b"LABEL=BOOT", ("UUID=" + boot["uuid"]).encode(), 1), "存在额外改动，拒绝覆盖")
    return bad if inject else original


def startup(root, quiet=False):
    """以只读基础盘+临时写层启动登记盘并监听串口，出现 emergency mode 即判失败。"""
    with open_target(root) as (fd, size), layer(size) as overlay, \
            machine(fd, overlay, accelerator()) as proc:
        mon = Monitor(proc)
        log = b""
        for _ in range(180):
            data = mon.query("ringbuf-read", device="boot", size=65536, format="base64")
            log = (log + base64.b64decode(data))[-262144:]
            clean = re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]", b"", log)
            if b"emergency mode" in clean or b" login:" in clean:
                for line in clean.splitlines():
                    if not quiet and (b"/boot" in line or b"emergency mode" in line or b" login:" in line):
                        print(" ", repr(line[:180]))
                return b"emergency mode" not in clean
            time.sleep(2)
    raise RuntimeError("串口未提供明确结果")


def active_fault(root):
    """对比 fault.json 摘要与当前磁盘文件；若已被外部修改则抛错停止，避免误撤销。"""
    record = LAB / "fault.json"
    if not record.exists():
        return None
    state = json.loads(private_file(record).read_text())
    case = BY_KEY[state["key"]]
    with partition(root) as path:
        data = case.file(path).read_bytes()
    if digest(data) == state["before"]:
        return None
    require(digest(data) == state["after"], "配置已变化，停止操作")
    return case


def record_fault(case, before, after):
    """以临时文件+fsync+os.replace 原子记录当前注入故障的键名及前后文件摘要。"""
    with tempfile.NamedTemporaryFile(dir=LAB, mode="w", delete=False) as out:
        json.dump(dict(key=case.key, before=digest(before), after=digest(after)), out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, LAB / "fault.json")
    sync_directory(LAB)


def config_change(case, original, before, inject):
    """生成非启动配置故障注入或精确撤销后的字节，内容与基线不符时中止。"""
    bad = case.inject(original)
    if inject:
        require(before == original, "配置与备份不符，已取消")
        return bad
    require(before == bad, "故障内容不匹配，已取消")
    return original


def config_task(binding, token, root, case, action):
    """注入或撤销一次非启动配置实验，撤销时不得覆盖注入后出现的其他改动。"""
    inject = action == "inject"
    with partition(root) as path:
        before = case.file(path).read_bytes()
    print("  目标", root["path"], "·", case.label)
    print("  " + case.symptom if inject else "  撤销注入 · " + case.remedy)
    print("  文件 /" + case.path)
    print("  [1] 确认注入   [0] 取消" if inject else "  [1] 确认撤销   [0] 取消", flush=True)
    if input().strip() != "1":
        audit(LAB, action + "-cancelled", before, before, fault=case.key)
        print("  未做更改。")
        return 0
    verified_backup(binding, root)
    disk, _, saved = layout(LAB)
    with mounted(disk, saved) as path:
        original = case.file(path).read_bytes()
    after = config_change(case, original, before, inject)
    if inject:
        record_fault(case, before, after)
    else:
        state = json.loads(private_file(LAB / "fault.json").read_text())
        require(state["before"] == digest(after) and state["after"] == digest(before),
                "备份与记录不符")
    again, _, _ = inspect_target(binding, token)
    require(again["device"] == root["device"] and current(again) == original_config(binding),
            "目标已变化")
    audit(LAB, action + "-begin", before, after, fault=case.key)
    with partition(again, True) as path:
        atomic(case.file(path), before, after)
    with partition(again) as path:
        actual = case.file(path).read_bytes()
    require(actual == after and case.detects(actual.decode()) == inject, "复查失败")
    audit(LAB, action, before, actual, fault=case.key)
    print("  已注入 · " + case.label if inject else "  已撤销 · 配置检查通过")
    return 0


def select_fault(*, include_cycle=False, cycle_active=False):
    """交互展示可选注入故障编号；仅在模拟工作区中按需追加多分支依赖环演示项。"""
    print("\n  选择故障\n  [1] 启动挂载失败")
    for number, case in enumerate(CASES, 2):
        print(f"  [{number}] {case.label}")
    choices = ["boot", *(case.key for case in CASES)]
    if include_cycle:
        label = "移除多分支服务依赖环（AI 演示）" if cycle_active else "多分支服务依赖环（AI 语义选路演示）"
        print(f"  [{len(choices)+1}] {label}")
        choices.append("cycle")
    key = input("  [0] 返回 > ").strip()
    return dict(zip(map(str, range(1, len(choices)+1)), choices)).get(key)


def independent(binding, token, root, rows, guided, skills=None):
    """根据现场证据执行通用修复，只有启动挂载修复才追加隔离启动检查。"""
    from treatment import check_boot_media, run

    def kernel(row):
        with partition(row) as path:
            return check_boot_media(row, path)

    def recheck():
        again, _, group = inspect_target(binding, token)
        require(again["device"] == root["device"] and
                [(r["device"], r["uuid"]) for r in group] ==
                [(r["device"], r["uuid"]) for r in rows], "分区已变化")
        verified_backup(binding, root, quiet=guided)

    if not guided:
        print("  原盘 ·", root["path"])
    if skills is not None:
        from agent import batch
        done = batch(LAB, rows, root, lambda write: partition(root, write), kernel,
                     recheck, skills, "registered", guided)
        if not done:
            return 1
        if "repair.boot" in done or "repair.grub" in done:
            return verify(root, current(root), guided)
        return 0
    result = run(LAB, rows, root, lambda write: partition(root, write), kernel, recheck, guided)
    if result == "boot":
        return verify(root, current(root), guided)
    return 1 if result is None else 0


def perform(binding, token, action, key="boot"):
    """区分按现场证据修复与按注入记录撤销。已变化的实验配置不得直接还原。"""
    root, boot, rows = inspect_target(binding, token)
    if action in ("guided", "repair"):
        return independent(binding, token, root, rows, action == "guided")
    require(action in ("inject", "restore", "verify"), "操作未注册")
    before = current(root)
    report = diagnose(before, rows, root)

    if action == "verify":
        return verify(root, before)
    inject = action == "inject"
    original = original_config(binding)
    pending = active_fault(root)
    if inject:
        require(key != "cycle", "多分支依赖环仅限模拟工作区演示")
        require(not pending and before == original, "请先修复当前故障")
        if key != "boot":
            return config_task(binding, token, root, BY_KEY[key], action)
    elif pending:
        return config_task(binding, token, root, pending, action)
    if inject:
        verified_backup(binding, root)
    elif (before == original or not (LAB / "pending.fstab").exists()
          or private_file(LAB / "pending.fstab").read_bytes() != before):
        raise ValueError("没有可撤销的注入记录")
    with partition(boot) as path:
        require(any(p.is_file() and not p.is_symlink() for p in path.glob("vmlinuz-*")),
                "未发现启动内核")
    after = changes(before, original, rows, root, boot, inject)
    print("  目标", root["path"])
    print("  /boot", boot_ref(report)["reference"], "→",
          boot_ref(diagnose(after, rows, root))["reference"])
    print("  注入后可能无法启动。" if inject else "  恢复注入前的启动设置。")
    print("  [1] 确认写入   [0] 取消", flush=True)
    if input().strip() != "1":
        audit(LAB, action + "-cancelled", before, before)
        print("  未做更改。")
        return 0
    if inject:
        with (LAB / "pending.fstab").open("wb") as out:
            out.write(after)
            out.flush()
            os.fsync(out.fileno())
        sync_directory(LAB)
    audit(LAB, action + "-begin", before, after)
    again, checked, _ = inspect_target(binding, token)
    require(again["device"] == root["device"] and checked["uuid"] == boot["uuid"],
            "确认期间设备发生变化")
    with partition(again, True) as path:
        atomic(config(path), before, after)
    require(current(again) == after, "回读不一致，停止操作")
    audit(LAB, action, before, after)
    print("  复查 ·", diagnose(after, rows, root).summary, flush=True)
    return 0 if inject else verify(again, after)


def verify(root, data, guided=False):
    """将启动检查中断、进入登录界面和仍有启动异常分别写入审计记录。"""
    print("  已恢复设置，正在检查能否启动。" if guided else "  正在测试启动…", flush=True)
    try:
        ok = startup(root, quiet=guided)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, KeyboardInterrupt):
        audit(LAB, "startup-incomplete", data, data)
        raise
    audit(LAB, "login" if ok else "emergency", data, data)
    print("  测试启动已到达登录界面。" if ok else "  测试启动仍有异常。")
    return 0 if ok else 1


def direct_folder(root_uuid):
    """为未登记的真实离线盘建立 root 私有备份与审计目录，禁止符号链接与路径穿越。"""
    require(bool(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", root_uuid or "")), "根分区 UUID 无效")
    for path, mode in ((REPAIRS.parent, 0o755), (REPAIRS, 0o700), (REPAIRS / root_uuid, 0o700)):
        if not path.exists() and not path.is_symlink():
            path.mkdir(mode=mode, parents=False, exist_ok=True)
            path.chmod(mode)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_uid and not info.st_mode & 0o022,
                "修复备份目录不可信")
    folder = REPAIRS / root_uuid
    require(not folder.stat().st_mode & 0o077, "修复备份目录必须私有")
    return folder


def direct_target(token):
    """通用离线目标复核：不限制主板厂商，支持普通单盘 ext4/XFS/Btrfs 与单盘线性已激活 LV。"""
    from simulation import identity
    rows = discover(inventory())
    matches = [r for r in rows if r.get("os") and r.get("type") in ("part", "lvm")
               and r.get("uuid") and (r.get("partuuid") or r.get("type") == "lvm")
               and identity(r) == token]
    require(len(matches) == 1, "目标分区缺失、重复或身份已变化")
    root = matches[0]
    require(root.get("selectable") and not root.get("protected") and not root.get("mounts")
            and not root.get("ro") and not root.get("conflict") and root.get("fs") in DIRECT_FS,
            "仅支持未挂载、未受保护且可写的离线 ext4/XFS/Btrfs 根分区或单盘线性 LV")
    if root.get("type") == "lvm":
        parents = sorted(set(root.get("lvm_parents") or ([root["disk"]] if root.get("disk") else [])))
        require(len(parents) == 1, "LVM 目标跨多块物理盘或父盘不明，拒绝写入")
    group = [r for r in rows if r.get("disk") == root.get("disk") and r.get("type") in ("part", "lvm")]
    uuids = [r["uuid"] for r in group if r.get("uuid")]
    require(len(uuids) == len(set(uuids)) and not any(r.get("conflict") or r.get("protected") for r in group),
            "目标盘存在冲突、受保护分区或重复 UUID")
    if root.get("fs") in ("xfs", "btrfs") or root.get("type") == "lvm":
        verified = verify_direct_target(root, group)
        if root.get("fs") == "btrfs":
            require(verified.get("subvol") is not None, "Btrfs 根子卷不明确，拒绝写入")
            root = dict(root, subvol=verified["subvol"])
        elif verified.get("subvol") is not None:
            root = dict(root, subvol=verified["subvol"])
    return root, group


def direct_repair(token, guided=False, skills=None):
    """通用真机受控单文件修复：文件级备份、二次确认、原子写入、回读复查与失败回退。"""
    from treatment import check_boot_media, run
    root, rows = direct_target(token)
    folder = direct_folder(root["uuid"])

    def kernel(row):
        with partition(row, mount_parent=folder) as path:
            return check_boot_media(row, path)

    def access(write):
        if root.get("fs") == "btrfs":
            return partition(root, write, mount_parent=folder, **btrfs_mount_kwargs(root.get("subvol")))
        return partition(root, write, mount_parent=folder)

    def recheck():
        again, group = direct_target(token)
        require(again["device"] == root["device"] and
                again.get("subvol") == root.get("subvol") and
                [(r["device"], r["uuid"]) for r in group] ==
                [(r["device"], r["uuid"]) for r in rows], "分区已变化，停止写入")

    with locked_case(folder):
        if not guided:
            print(f"  离线系统盘 · {root['path']}（UUID {root['uuid']}）")
        if skills is not None:
            from agent import batch
            done = batch(folder, rows, root, access, kernel, recheck, skills, "direct", guided)
            if not done:
                return 1
            print("  说明 · 仅完成配置写入与回读复查，尚未验证启动。")
            return 0
        result = run(folder, rows, root, access, kernel, recheck, guided, mode="direct")
        if result is None:
            return 1
        if result != "cancelled":
            print("  说明 · 仅完成配置写入与回读复查，尚未验证启动。")
        return 0


def main(argv):
    """syst lab 入口：匹配已登记实验盘时走整盘保护路径，否则仅允许 direct 单文件受控修复。"""
    parser = argparse.ArgumentParser(prog="syst lab")
    parser.add_argument("action", choices=("inject", "restore", "repair", "verify", "guided", "agent"))
    parser.add_argument("token")
    parser.add_argument("steps", nargs="*")
    parser.add_argument("--simple", action="store_true")
    args = parser.parse_args(argv)
    if bool(args.steps) != (args.action == "agent") or (args.simple and args.action != "agent"):
        parser.error("联合修复需要指定步骤")
    if sys.platform != "linux":
        parser.error("仅支持 Linux 救援机")
    if os.geteuid():
        if args.action == "guided":
            return subprocess.call(["sudo", "-n", "--", "/usr/local/bin/syst", "lab", *argv],
                                   stderr=subprocess.DEVNULL)
        return subprocess.call(["sudo", "--", "/usr/local/bin/syst", "lab", *argv])
    os.umask(0o077)
    binding = None
    if LAB.is_dir():
        try:
            candidate = registration()
            inspect_target(candidate, args.token)
            binding = candidate
        except (ValueError, OSError):
            binding = None
    if binding is None:
        if args.action in ("repair", "guided", "agent"):
            return direct_repair(args.token, args.simple or args.action == "guided",
                                 args.steps if args.action == "agent" else None)
        require(False, "注入、撤销注入和隔离复测仅支持已登记的测试盘")
    with locked_case(LAB):
        if args.action == "agent":
            root, _, rows = inspect_target(binding, args.token)
            return independent(binding, args.token, root, rows, args.simple, args.steps)
        from skills import REGISTRY
        from skills.operations import REGISTERED_ACTIONS, RegisteredTarget
        if args.action in REGISTERED_ACTIONS:
            ctx = RegisteredTarget(binding, args.token)
            return REGISTRY.invoke(REGISTERED_ACTIONS[args.action], ctx.mode, context=ctx)
        return perform(binding, args.token, args.action)
