"""集中登记内置检测规则与操作，不从目标磁盘搜索或加载插件。"""
from .boot import BOOT
from .health import CHECKS
from .triage import TRIAGE
from .core import Finding, Operation, Registry, Skill
from .operations import OPERATIONS
from .fstab import SKILL as FSTAB


FREE_LIMIT = 5


def capacity(facts):
    fs = facts["filesystem"]
    known = [{"metric": key, "free_pct": fs[key]}
             for key in ("free_blocks_pct", "free_inodes_pct") if key in fs]
    if any(item["free_pct"] < FREE_LIMIT for item in known):
        return Finding("risk", "空闲块或 inode 低于 5%", known, "核对分区用途、保留空间和大文件")
    if len(known) < 2:
        return Finding("unknown", "根分区容量证据不完整", known, "需要未挂载 ext 分区元数据")
    return Finding("clear", "空闲块和 inode 均未低于 5%", known)


def pressure(facts):
    if not facts["samples"]:
        return Finding("unknown", "尚无本机样本", [])
    kills = sum(r.get("oom_kill", 0) for r in facts["samples"])
    if kills:
        return Finding("risk", f"窗口内发生 {kills} 次 OOM 杀进程", [{"oom_kill": kills}] + facts["signals"],
                       "核对内核日志、进程内存和 cgroup 限额")
    if facts["signals"]:
        return Finding("clue", "采样窗口内出现资源高值", facts["signals"],
                       "补采同一时段的进程和设备指标")
    return Finding("clear", "未触发资源高值提示", [{"sample_count": len(facts["samples"])}])


def boot(facts):
    stage = facts.get("stage")
    if not stage:
        return Finding("unknown", "等待串口启动证据", [], "核对串口配置和引导方式")
    if stage in ("内核崩溃", "进入紧急模式"):
        return Finding("risk", stage, [stage], "核对串口报错与离线配置，排除虚拟硬件差异")
    return Finding("clue", stage, [stage], "仅代表模拟环境中观察到的启动阶段")


def configurations(facts):
    """把配置检查结果转为诊断证据，候选项本身不授权修改文件。"""
    from remedies import inspect
    files = facts["files"]
    issues = inspect(files.get)
    if issues:
        return Finding("risk", "、".join(i["label"] for i in issues), issues, "逐项复核配置和修复依据")
    checked = sorted(name for name, text in files.items() if text)
    if not checked:
        return Finding("unknown", "未获取配置", [])
    return Finding("clear", "已读配置未命中异常规则", checked)


REGISTRY = Registry(
    Skill("configuration.files", "系统配置", ("configuration",), ("etc",), configurations),
    FSTAB, BOOT,
    *CHECKS,
    *TRIAGE,
    Skill("ext.capacity", "根分区空间", ("offline",), ("ext superblock",), capacity),
    Skill("host.pressure", "本机资源", ("live",), ("samples", "signals"), pressure),
    Skill("guest.boot", "虚拟启动", ("simulation",), ("serial",), boot),
    operations=OPERATIONS,
)
