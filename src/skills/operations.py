"""将已登记的操作映射到本地实现，区分副本、模拟系统与登记盘的权限。"""
import subprocess
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Callable

from remedies import RULES
from .core import Operation
from .probe_ops import (
    SimulationTarget,
    StaticTarget,
    kernel_probe,
    net_detail_probe,
    offline_boot_probe,
    offline_config_probe,
    offline_fstab_probe,
    offline_logs_probe,
    packages_probe,
    resources_probe,
    security_probe,
    simulation_probe,
    storage_probe,
)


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


def static_probe(context, unit):
    from unitfiles import validate
    if not isinstance(context, StaticTarget):
        raise ValueError("离线目标未绑定")
    detail = context.reader(validate(unit))
    if not isinstance(detail, dict) or detail.get("unit") != unit or detail.get("runtime") != "unknown":
        raise ValueError("离线单元摘要未绑定或身份不符")
    return detail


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
                       if context.approved is not None else confirm(
                           item, context.guided,
                           confirm_path=(context.root.get("path") if context.mode == "direct" and not context.guided else None))),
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
    Operation("probe.offline_unit", "离线单元依赖", ("offline", "local_static"), ("systemd",),
              "probe", "read", static_probe, ("unit",),
              purpose="读取目标系统的单元主文件静态依赖、屏蔽与覆盖线索，不推断服务当前运行状态"),
    Operation("probe.offline_fstab", "离线挂载与分区引用", ("offline", "local_static"), ("etc/fstab", "etc/crypttab", "lsblk"),
              "probe", "read", offline_fstab_probe,
              purpose="核对目标系统的挂载配置、设备身份匹配、重复挂载与加密卷映射，不改写分区或配置"),
    Operation("probe.offline_boot", "离线引导与启动镜像", ("offline", "local_static"), ("grub.cfg", "etc/default/grub", "boot/"),
              "probe", "read", offline_boot_probe,
              purpose="静态核对 GRUB 配置、内核与 initramfs 引用、启动参数和环境块，不执行引导写入"),
    Operation("probe.offline_config", "离线系统关键配置", ("offline", "local_static"), ("etc/hostname", "etc/default/*", "etc/systemd/timesyncd.conf", "etc/resolv.conf", "etc/ssh/sshd_config"),
              "probe", "read", offline_config_probe,
              purpose="只读巡检主机名、键盘、时间、日志、软件源、解析与登录相关静态配置，不泄露文件内容"),
    Operation("probe.offline_logs", "离线历史日志线索", ("offline", "local_static"), ("var/log/syslog", "var/log/messages", "var/log/kern.log", "var/log/boot.log"),
              "probe", "read", offline_logs_probe,
              purpose="汇总目标系统历史文本日志中的错误特征，严格标明历史来源，不代表当前运行状态"),
    Operation("probe.simulation", "模拟启动与串口线索", ("simulation",), ("QEMU", "serial", "firmware/controller"),
              "probe", "read", simulation_probe,
              purpose="查看隔离虚拟机的启动阶段、串口报错、固件与控制器差异，不触碰原盘"),
    Operation("probe.network", "网络与时钟", ("host",), ("routes", "resolv.conf", "timedatectl"),
              "probe", "read", network_probe,
              purpose="核对本机活跃网卡、默认路由、DNS 配置和 NTP 时钟同步状态，不主动联网探测"),
    Operation("probe.net_detail", "接口错误、连接与端口", ("host",),
              ("/proc/net/dev", "/sys/class/net", "/proc/sys/net/netfilter/nf_conntrack_count",
               "/proc/sys/net/netfilter/nf_conntrack_max", "/proc/net/tcp", "/proc/net/tcp6",
               "/proc/net/sockstat", "/proc/net/sockstat6", "/proc/sys/net/ipv4/ip_local_port_range"),
              "probe", "read", net_detail_probe,
              purpose="0.5 秒窗口采样接口收发错包增量与重置、接口 MTU，并读取当前网络命名空间的连接跟踪、sockstat 套接字计数、临时端口范围及 TCP 监听数量、通配/回环/指定绑定范围和是否仅回环监听（未知分类或无监听时为 null）；不主动联网、不返回地址端口载荷或逐连接明细"),
    Operation("probe.storage", "本机存储与挂载", ("host",),
              ("df --local", "/proc/self/mountinfo", "/proc/diskstats", "/proc/mdstat", "/proc/swaps",
               "/sys/block/dm-*"),
              "probe", "read", storage_probe,
              purpose="复用 df --local（4 秒超时，跳过已识别远程类型）核对本地挂载容量、inode、tmpfs 与只读挂载，0.5 秒采样磁盘速率，有界扫描已删未释放线索，并从 mountinfo、/proc/mdstat、/proc/swaps 与 sysfs 统计远程挂载类型、RAID 降级/故障标记、交换条目及 LVM/LUKS 类型计数；不修改挂载"),
    Operation("probe.resources", "主机资源与压力", ("host",),
              ("/proc/stat", "/proc/meminfo", "/proc/vmstat", "/proc/pressure", "/proc/loadavg",
               "ps", "/proc/sys/fs/file-nr", "/proc"),
              "probe", "read", resources_probe,
              purpose="0.5 秒窗口采样本机 CPU、内存、换页、steal、PSI、D 状态任务与前 5 个名称及全局文件表；僵尸仅在达到 5 个时单列，未达阈值或采集失败不当成 0"),
    Operation("probe.kernel", "内核告警与硬件状态", ("host",),
              ("journalctl --boot=0 --dmesg --priority=warning", "/sys/class/thermal", "/proc/cpuinfo",
               "/proc/meminfo", "/sys/class/dmi/id", "/sys/bus/pci/devices"),
              "probe", "read", kernel_probe,
              purpose="提取本次启动内核 warning 及以上最近 120 行的特征计数、架构/固件/GPU 数量与有效温区最高温；不返回 DMI 序列号、主机名或日志原文，日志为空/失败记缺口，部分温区无效时标注 partial"),
    Operation("probe.packages", "包管理与动态库状态", ("host",),
              ("/var/lib/dpkg/updates", "/var/lib/dpkg/lock*", "/var/lib/apt/lists/lock",
               "/etc/yum.repos.d", "journalctl --boot=0"),
              "probe", "read", packages_probe,
              purpose="只读统计 dpkg updates 数字条目、3 个包管理锁文件存在性、yum .repo 文件数，以及本次启动最近 120 行日志中的包相关特征；不判断锁持有者、不解析包数据库、不删锁或改动软件包"),
    Operation("probe.security", "权限、登录与安全策略", ("host",),
              ("journalctl --boot=0", "/sys/fs/selinux/enforce", "/sys/module/apparmor/parameters/enabled"),
              "probe", "read", security_probe,
              purpose="只读核对 SELinux enforce 与 AppArmor enabled 开关，并统计本次启动最近 120 行日志中的认证、权限、签名、PAM、sudoers、账户、强制访问控制与防火墙拒绝特征；不采集口令、私钥或审计原文"),
    Operation("probe.startup", "启动与服务", ("host",), ("systemd",), "probe", "read", probe,
              purpose="核对本机本次启动耗时、失败单元列表及直接依赖，定位最早阻塞启动的服务"),
    Operation("probe.service", "服务依赖", ("host",), ("systemd",), "probe", "read", probe, ("unit",),
              purpose="核对指定服务的加载与退出状态、直接依赖及当次启动日志特征"),
    Operation("probe.process", "进程资源", ("host",), ("/proc",), "probe", "read", probe, ("pid",),
              purpose="连续采样指定进程的 CPU 占用、常驻内存增量、打开句柄数、线程数与等待通道"),
    *(Operation("repair." + rule.key, rule.label, ("copy", "workspace", "registered", "direct"),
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
