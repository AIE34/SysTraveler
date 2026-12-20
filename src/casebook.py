"""自编 Linux 故障卡。短句兼顾口述检索和小模型阅读，条件采用同一组证据码。"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Card:
    key: str
    signals: tuple
    title: str
    symptoms: str
    counter: str
    check: str

    @property
    def text(self):
        return "。".join((self.title, self.symptoms, self.counter, self.check))


def card(key, signals, title, symptoms, counter, check):
    return Card(key, tuple(signals.split()), title, symptoms, counter, check)


# 每行一个可证伪的假设。检索分数只决定次序，不能充当故障概率。
CARDS = (
    card("disk.absent", "missing wait", "原机磁盘未接齐", "开机等待设备，找不到分区，UUID 无匹配", "救援机看不到原机全盘时无法排除缺盘", "对照原机盘数、控制器和虚拟盘连接"),
    card("disk.changed", "missing wait", "迁盘后仍引用旧分区", "换盘克隆重装后进紧急模式，fstab UUID 失配", "缺盘也会无匹配，单靠扫描不能改写", "确认原盘齐全后比对迁移前后的分区标识"),
    card("disk.clone", "identity", "副本与原盘身份冲突", "多个分区标识相同或根分区指错", "同名系统不一定是同一块盘", "用拓扑和卷标核对目标，暂停写入"),
    card("disk.protected", "protected", "引用受保护的系统盘", "故障系统指向救援盘或正在使用的分区", "设备编号会在重启后变化", "停止写入并核对当前根分区"),
    card("fstab.repeat", "duplicate", "挂载位置重复", "重复条目导致启动挂载顺序异常", "绑定挂载可能有意重复", "检查路径、类型与顺序"),
    card("fstab.syntax", "syntax", "挂载配置字段缺失", "fstab 行截断，无法解析", "没有读到文件不能认定语法错误", "逐行对照原始备份"),
    card("fstab.optional", "optional", "可选数据盘未接入", "外接盘缺失，nofail noauto", "可选项缺失未必阻塞启动", "核对该盘用途及依赖服务"),
    card("boot.loader", "boot.grub", "引导器引用失效", "GRUB 内核 initrd 文件丢失或路径错误", "独立启动分区未接入会造成假象", "先核对启动分区及默认引导项"),
    card("boot.emergency", "emergency wait", "关键挂载阻塞启动", "emergency mode 启动卡住等待分区", "紧急模式也可能由文件系统异常引起", "核对本次启动中首个失败的挂载单元"),
    card("boot.panic", "panic", "内核启动崩溃", "kernel panic 无法挂载根文件系统", "虚拟控制器与原机驱动可能不同", "核对崩溃前最后的根设备与驱动信息"),
    card("disk.space", "space full", "磁盘数据块不足", "磁盘满，写文件失败 no space left on device ENOSPC", "空间充足时仍可能是 inode 或配额不足", "核对写入路径对应分区的可用块和保留空间"),
    card("disk.inode", "inode full", "文件数量耗尽 inode", "还有剩余空间却无法新建文件，小文件太多，ENOSPC", "不支持 inode 指标的文件系统不能据此判断", "核对同一挂载点剩余 inode 和小文件分布"),
    card("disk.quota", "full", "用户或项目配额受限", "磁盘没满但某个用户写入失败，disk quota exceeded", "整个分区都无法写入时优先查空间和只读状态", "检查失败账户与目录所属的配额范围"),
    card("disk.readonly", "readonly fs_error", "文件系统进入只读保护", "只读重挂载，read-only file system，写入失败", "救援环境可能主动只读挂载", "核对挂载策略和发生重挂载前的文件系统日志"),
    card("disk.io", "io_error reset", "存储链路异常", "I/O error，硬盘掉线，控制器超时重置", "历史错误可能来自已移除设备", "比对设备、控制器与报错时间，优先保全数据"),
    card("disk.fs", "fs_error io_error", "文件系统元数据异常", "EXT4-fs error，XFS corruption，目录读取失败", "底层设备错误也会引发文件系统报错", "核对分区与首个读写错误，避免直接写盘"),
    card("disk.busy", "host.disks iowait host.blocked", "存储请求排队", "系统卡顿，磁盘繁忙，D 状态进程，await 高", "短时批量读写不等于磁盘损坏", "对齐连续延迟、等待进程和备份任务时段"),
    card("cpu.load", "cpu host.processes", "进程持续占用处理器", "CPU 飙高，系统响应慢，风扇转速高", "单核繁忙未必耗尽整机算力", "对齐进程增量、核心数与整机占用"),
    card("memory.oom", "oom memory", "内存压力导致进程退出", "程序突然消失，内存不足，OOM killed process", "容器单独触发限额时宿主内存可能充足", "核对被终止进程及全机可用内存趋势"),
    card("memory.limit", "oom", "服务内存限额过低", "主机还有内存但容器被杀，cgroup OOM", "全机内存耗尽也会结束进程", "比对服务组 memory.events 与 memory.max"),
    card("resource.stall", "host.psi hang", "资源争用造成停顿", "系统假死，PSI 高，任务长期等待", "一次负载高峰不表示持续死锁", "区分 CPU、内存与 I/O 等待窗口"),
    card("hardware.thermal", "hardware", "硬件报告异常", "过温，机器检查，硬件告警", "历史温度告警不能说明当前仍过热", "比对报错时间与当前硬件健康状态"),
    card("network.link", "link unreachable", "网络接口不可用", "网线断开，网卡未启用，无法联网", "隔离救援环境可能未配置网卡", "核对链路和虚拟交换机"),
    card("network.route", "route unreachable", "缺失到目标网络的路由", "有 IP 但无法访问外网，no route to host", "仅访问内网时可能不需要默认路由", "核对目的网段、默认网关和策略路由"),
    card("network.dns", "dns", "域名解析不可用", "网站打不开，IP 能通域名不通，DNS resolution failed", "网络本身断开也会导致解析失败", "核对本地解析服务和上游地址"),
    card("service.failed", "host.units unit", "服务启动失败", "systemd failed 服务反复退出", "失败状态可能来自早前的一次启动", "检查最近退出原因和首次失败时间"),
    card("service.chain", "dependency unit", "上游依赖失败", "多个服务同时起不来，dependency failed", "下游同时报错并不证明根因相同", "沿依赖关系查找最早失败的共同单元"),
    card("service.access", "denied", "服务访问权限受限", "permission denied，权限拒绝，SELinux AVC", "只读挂载也能造成写入失败", "核对服务身份、目录权限和安全策略记录"),
    card("config.hostname", "hostname", "主机名配置错误", "电脑名非法，本机名称解析失败", "外部域名失败应单查 DNS", "对照本机地址对应的名称与主机名"),
    card("config.keyboard", "keyboard", "键盘布局不匹配", "密码输入错位，按键和字符不对应", "远程终端可能使用客户端布局", "确认本机控制台和预期键盘布局"),
    card("config.updates", "updates", "Ubuntu 软件源配置异常", "apt 更新失败，仓库地址无效", "解析失败或时钟漂移也会中断更新", "核对发行版代号、源地址和签名错误"),
    card("config.clock", "clock", "系统时间同步失败", "时间不准，NTP 不可用，证书尚未生效", "断网时无法确认时间服务器是否有效", "比对本机时间、时区与同步源"),
    card("config.logs", "logs space", "日志轮转异常", "logrotate 失败，旧日志堆积占满磁盘", "空间不足还可能来自其他大文件", "核对轮转策略、保留份数和日志目录用量"),
    card("config.console", "console", "控制台字符编码异常", "屏幕乱码，中文显示方块", "缺少字体也会显示方块", "核对终端字符集和字体支持"),
)
