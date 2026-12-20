"""运行中诊断卡。空证据码仅供手动检索。"""
from .model import card

CARDS = (
    card("disk.busy", "host.disks iowait host.blocked", "存储请求排队", "系统卡顿，磁盘繁忙，D 状态进程，await 高", "短时批量读写不等于磁盘损坏", "对齐连续延迟、等待进程和备份任务时段"),
    card("cpu.load", "cpu host.processes", "进程持续占用处理器", "CPU 飙高，系统响应慢，风扇转速高", "单核繁忙未必耗尽整机算力", "对齐进程增量、核心数与整机占用"),
    card("resource.stall", "host.psi hang", "资源争用造成停顿", "系统假死，PSI 高，任务长期等待", "一次负载高峰不表示持续死锁", "区分 CPU、内存与 I/O 等待窗口"),
    card('network.rx', 'rx_errors', '网卡接收错误累积', 'RX errors 丢包，CRC 校验错误', '累计计数非零不说明仍在发生', '对比同接口两个采样窗口和交换机端口错误'),
    card('network.tx', 'tx_errors', '网卡发送错误累积', 'TX errors 发包失败', '单次历史错误不足以证明链路异常', '对齐队列、驱动重置与发送错误增量'),
    card('network.dhcp', 'dhcp_timeout', '动态地址获取失败', 'DHCP 超时，没有 IPv4 地址', '静态配置的接口不依赖 DHCP', '核对租约、接口管理器和所在 VLAN'),
    card('network.mtu', 'mtu_path', '路径 MTU 不匹配', '小包正常大包失败，VPN 连接卡住', '应用超时也可能来自服务端', '对比隧道与外层接口 MTU'),
    card('memory.swap', 'swap_churn', '交换抖动', '系统卡死，频繁换页，swap in swap out', '交换区已用不等于正在频繁换页', '对齐换页增量、内存等待和工作集'),
    card('memory.leak', 'rss_growth', '进程内存持续增长', '运行越久越慢，RSS 单调上升', '缓存增长和正常预热可能相似', '按同一进程启动时间比较多轮负载与内存'),
    card('cpu.steal', 'steal', '虚拟机处理器被争用', '虚拟机卡顿，steal 时间高', '不能仅用来宾负载判断宿主超售', '核对时间窗口和宿主调度情况'),
    card('service.zombie', 'zombies', '僵尸进程持续堆积', 'Z 状态进程多，无法创建进程', '短暂退出等待回收属于正常现象', '核对父进程及持续时间'),
    card('service.fdglobal', 'fd_global', '全机文件表接近上限', 'ENFILE，多个应用都打不开文件', '单一进程达到上限不代表全机耗尽', '对比系统已分配文件句柄与全局上限'),
)
