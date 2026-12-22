"""将已登记的操作映射到本地实现，区分副本、模拟系统与登记盘的权限。"""
import subprocess
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Callable

from remedies import RULES
from .core import Operation


@dataclass(frozen=True)
class RepairTarget:
    """把本次方案与访问、复核和确认函数绑定，避免执行时重新接受任意路径。"""
    mode: str
    folder: Path
    rows: list
    root: dict
    access: Callable
    kernel: Callable
    recheck: Callable
    guided: bool
    proposal: object
    approved: object = None


@dataclass(frozen=True)
class WorkspaceTarget:
    folder: Path
    binding: dict
    token: str
    disk: Path
    rows: list
    root: dict
    feed: object = None
    mode = "workspace"


@dataclass(frozen=True)
class RegisteredTarget:
    binding: dict
    token: str
    mode = "registered"


def registered(action, ctx):
    """重新读取登记信息，拒绝使用已失效的测试盘上下文。"""
    import labdisk
    if not isinstance(ctx, RegisteredTarget) or labdisk.registration() != ctx.binding:
        raise ValueError("登记信息已变化")
    if action == "inject":
        key = labdisk.select_fault()
        if not key:
            return 0
        return labdisk.perform(ctx.binding, ctx.token, action, key)
    return labdisk.perform(ctx.binding, ctx.token, action)


@dataclass(frozen=True)
class StaticTarget:
    """只接受本地绑定的目标读取器，模型不能指定设备或路径。"""
    reader: Callable
    mode = "offline"


def static_probe(context, unit):
    from unitfiles import validate
    if not isinstance(context, StaticTarget):
        raise ValueError("离线目标未绑定")
    return context.reader(validate(unit))


def network_probe(context):
    from host import network, read
    from check import command
    info = network()
    values = dict(active_links=len(info["up"]), routes=len(info["default_routes"]),
                  resolvers=sum(line.split()[:1] == ["nameserver"]
                                for line in read("/etc/resolv.conf").splitlines()))
    try:
        sync = command("/usr/bin/timedatectl", "show", "-p", "NTPSynchronized", "--value")
        if sync in (["yes"], ["no"]):
            values["clock_synced"] = sync == ["yes"]
    except (OSError, subprocess.SubprocessError):
        pass
    return values


def probe(context, **params):
    from diagnose import diagnose
    from unitfiles import validate
    if "unit" in params:
        validate(params["unit"])
    if "pid" in params and (type(params["pid"]) is not int or not 0 < params["pid"] <= 4194304):
        raise ValueError("进程号无效")
    return diagnose(**params)


def repair(key, context):
    """复核方案类型及规则编号，再交给统一的写前检查与复查流程。"""
    from treatment import confirm, execute, Proposal
    if (not isinstance(context, RepairTarget) or not isinstance(context.proposal, Proposal)
            or key != context.proposal.key):
        raise ValueError("方案与修复项不符")
    if context.approved is not None and context.approved != context.proposal:
        raise ValueError("方案超出批准范围")
    return execute(context.folder, context.proposal, context.rows, context.root,
                   context.access, context.kernel, lambda item: (context.approved == item
                       if context.approved is not None else confirm(item, context.guided)),
                   context.recheck)


def workspace(action, ctx):
    """核对工作目录及分区布局后再分派，避免快照回滚后继续使用旧布局。"""
    import workspace as work
    from repair import layout
    if (not isinstance(ctx, WorkspaceTarget) or ctx.folder != work.lab.LAB / "simulation"
            or ctx.folder.is_symlink() or layout(ctx.folder) != (ctx.disk, ctx.rows, ctx.root)):
        raise ValueError("工作副本已变化")
    args = ctx.disk, ctx.rows, ctx.root
    if action == "sample":
        from guest import sample
        if ctx.feed:
            try:
                ctx.feed.issues = tuple(work.static_report(*args)["risks"])
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                ctx.feed.issues = ("未能读取，请单独离线检查",)
            return sample(ctx.disk, ctx.root, feed=ctx.feed)
        return sample(ctx.disk, ctx.root)
    if action == "scan":
        return work.scan(*args)
    if action == "inject":
        return work.inject(ctx.folder, *args)
    if action in ("save", "restore"):
        return work.manage(ctx.folder, ctx.root, "6" if action == "save" else "7")
    if action == "apply":
        from selective import apply_one
        return apply_one(ctx)
    if action == "publish":
        if work.lab.registration() != ctx.binding:
            raise ValueError("原盘登记信息已变化")
        return work.publish(ctx.folder, ctx.binding, ctx.token, *args)
    raise ValueError("无效的副本操作")


REGISTERED_ACTIONS = {"inject": "lab.inject", "restore": "lab.restore", "verify": "lab.verify"}

OPERATIONS = (
    Operation("lab.inject", "测试盘注入", ("registered",), ("登记信息",), "inject", "modify",
              partial(registered, "inject"), verification="回读配置", rollback="撤销注入", systems=("ubuntu",)),
    Operation("lab.restore", "撤销测试盘注入", ("registered",), ("注入记录",), "rollback", "modify",
              partial(registered, "restore"), verification="核对备份和目标", rollback="保留注入记录", systems=("ubuntu",)),
    Operation("lab.verify", "隔离启动复测", ("registered",), ("QEMU",), "verify", "read",
              partial(registered, "verify"), systems=("ubuntu",)),
    Operation("probe.offline_unit", "离线单元依赖", ("offline",), ("systemd",), "probe", "read", static_probe, ("unit",)),
    Operation("probe.network", "网络与时钟", ("host",), ("routes", "resolv.conf", "timedatectl"), "probe", "read", network_probe),
    Operation("probe.startup", "启动与服务", ("host",), ("systemd",), "probe", "read", probe),
    Operation("probe.service", "服务依赖", ("host",), ("systemd",), "probe", "read", probe, ("unit",)),
    Operation("probe.process", "进程资源", ("host",), ("/proc",), "probe", "read", probe, ("pid",)),
    *(Operation("repair." + rule.key, rule.label, ("copy", "workspace", "registered"),
                (rule.path,), "repair", "modify", partial(repair, rule.key),
                verification="重挂回读并重新诊断", rollback="复查失败时恢复写前配置",
                systems=("ubuntu:jammy", "ubuntu:noble") if rule.key == "updates" else ("linux",))
      for rule in RULES),
    Operation("simulation.sample", "实时采样", ("workspace",), ("systemd", "serial", "QEMU"),
              "simulate", "read", partial(workspace, "sample")),
    Operation("verify.offline", "离线复查", ("workspace",), ("disk.raw",), "verify", "read",
              partial(workspace, "scan")),
    Operation("experiment.inject", "副本故障注入", ("workspace",), ("disk.raw",), "inject",
              "modify", partial(workspace, "inject"), verification="回读和复查", rollback="写前配置备份"),
    Operation("snapshot.save", "保存快照", ("workspace",), ("disk.raw",), "snapshot", "backup",
              partial(workspace, "save"), verification="整盘摘要", rollback="工作盘不变"),
    Operation("snapshot.restore", "回滚快照", ("workspace",), ("snapshot",), "rollback", "modify",
              partial(workspace, "restore"), verification="整盘摘要", rollback="回滚前自动快照"),
    Operation("disk.apply", "仅应用已验证修复", ("workspace",), ("disk.raw", "audit.jsonl"),
              "repair", "modify", partial(workspace, "apply"),
              verification="重算并比对修改前后摘要", rollback="写前备份", systems=("ubuntu",)),
    Operation("disk.publish", "覆盖原盘", ("workspace",), ("disk.raw", "source.sha256"),
              "publish", "overwrite", partial(workspace, "publish"),
              verification="整盘回读校验", rollback="独立备份，人工恢复", systems=("ubuntu",)),
)
