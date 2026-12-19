"""将内核、服务与启动日志中的已知错误归类为诊断线索。"""

from collections import Counter
import re

SIGNALS = {
    "内存耗尽或 OOM 终止": r"out of memory: killed process|oom-kill:|invoked oom-killer",
    "存储 I/O 错误": r"\bi/o error\b|blk_update_request: i/o",
    "文件系统错误": r"ext[234]-fs error|xfs.{0,256}corruption",
    "空间不足": r"no space left on device",
    "挂载或设备等待失败": r"failed to mount|timed out waiting for device",
    "systemd 单元失败": r"systemd\[\d+\]:\s+\S+\.(?:service|mount|socket|timer): Failed with result",
    "内核崩溃": r"kernel panic - not syncing",
    "只读重挂载": r"remount(?:ing|ed).{0,256}read.only|read-only file system",
    "设备超时或重置": r"nvme.{0,256}(?:timeout|resetting controller)|ata\d+: hard resetting link",
    "内核卡死": r"(?:soft|hard) lockup|blocked for more than \d+ seconds|rcu:.{0,256}detected stalls",
    "硬件异常": r"machine check events logged|hardware error:|critical temperature reached",
    "网络解析异常": r"could(?: not|n't) resolve host|temporary failure in name resolution|name or service not known",
    "网络不可达": r"network is unreachable|no route to host",
    "单元依赖失败": r"dependency failed for|failed to start .{1,256}\.service",
    "启动异常": r"entered emergency mode|you are in emergency mode|gave up waiting for root file system",
    "权限拒绝": r"permission denied|avc:\s+denied",
}


def log_signals(lines):
    """按错误特征计数。匹配次数不等于独立故障数，也不能证明故障仍在持续。"""
    counts = Counter()
    for line in lines:
        for signal, pattern in SIGNALS.items():
            if re.search(pattern, line, re.I):
                counts[signal] += 1
    return dict(counts)
