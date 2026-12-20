"""将内核、服务与启动日志中的已知错误归类为诊断线索。"""

from collections import Counter
import re

SIGNALS = {
    "传统引导分区缺失": r"no bios boot partition|no bios boot|gpt partition label contains no bios boot",
    "ARM 启动文件缺失": r"(?:failed to (?:load|open)|not found).{0,80}bootaa64\.efi|bootaa64\.efi.{0,60}not found",
    "模块版本冲突": r"version magic .{0,160}should be|invalid module format",
    "动态地址分配超时": r"dhcp.{0,90}(?:timed out|timeout|no lease|no offers)|no dhcpoffers received",
    "路径报文过大": r"fragmentation needed|packet too big.{0,50}mtu|mtu mismatch",
    "模拟根设备不可见": r"waiting for (?:root )?device /dev/vd|virtio.blk.{0,80}(?:failed|not found)|cannot open root device .?vd",
    "模拟未找到启动介质": r"no bootable device|no bootable option|failed to load boot[0-9a-f]{4}",
    "启动镜像加载异常": r"initramfs unpacking failed|failed to load initrd|initrd.{0,90}not found",
    "服务单元被屏蔽": r"unit .{1,120} is masked|failed to start .{0,100}masked",
    "服务覆盖配置无效": r"\.service\.d/.{1,120}\.conf.{0,100}(?:unknown|invalid|failed)|(?:failed to parse|invalid).{0,100}\.service\.d/",
    "阵列降级": r"md.{0,90}array is degraded|degraded raid",
    "阵列成员故障": r"md.{0,90}disk failure on",
    "逻辑卷缺失": r"volume group .{1,90} not found|couldn.t find device with uuid",
    "加密卷未解锁": r"failed to start cryptography setup|cryptsetup.{0,80}failed",
    "交换空间激活失败": r"swapon failed|failed to activate swap",
    "网络文件系统超时": r"nfs: server .{1,90} not responding",
    "内核无法挂载根卷": r"vfs: unable to mount root fs",
    "签名校验失败": r"module verification failed|security violation.{0,30}signature",
    "初始化程序缺失": r"no working init found",
    "证书有效期异常": r"certificate has expired|certificate is not yet valid",
    "远程登录被拒": r"sshd.{0,100}authentication refused",
    "监听地址冲突": r"address already in use",
    "进程崩溃": r"segfault at|code=dumped|core dumped",
    "共享库加载失败": r"error while loading shared libraries",
    "服务重启限速": r"start request repeated too quickly",
    "文件句柄不足": r"too many open files",
    "连接跟踪表已满": r"nf_conntrack: table full",
    "网络链路中断": r"link is down",
    "时间源不可用": r"no suitable server for synchronization",
    "微码更新失败": r"microcode.{0,80}update failed",
    "设备树加载失败": r"failed to load.{0,50}\.dtb",
    "包配置中断": r"dpkg was interrupted",
    "包管理锁冲突": r"could not get lock /var/lib/(dpkg|apt)",
    "网络配置解析异常": r"error in network definition",
    "仓库元数据异常": r"failed to download metadata for repo",
    "启动镜像等待超时": r"dracut-initqueue.{0,50}timeout",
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
