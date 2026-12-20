"""静态配置和离线盘诊断卡。空证据码仅供手动检索。"""
from .model import card

CARDS = (
    card("disk.absent", "missing wait", "原机磁盘未接齐", "开机等待设备，找不到分区，UUID 无匹配", "救援机看不到原机全盘时无法排除缺盘", "对照原机盘数、控制器和虚拟盘连接"),
    card("disk.changed", "missing wait", "迁盘后仍引用旧分区", "换盘克隆重装后进紧急模式，fstab UUID 失配", "缺盘也会无匹配，单靠扫描不能改写", "确认原盘齐全后比对迁移前后的分区标识"),
    card("disk.clone", "identity", "副本与原盘身份冲突", "多个分区标识相同或根分区指错", "同名系统不一定是同一块盘", "用拓扑和卷标核对目标，暂停写入"),
    card("disk.protected", "protected", "引用受保护的系统盘", "故障系统指向救援盘或正在使用的分区", "设备编号会在重启后变化", "停止写入并核对当前根分区"),
    card("fstab.repeat", "duplicate", "挂载位置重复", "重复条目导致启动挂载顺序异常", "绑定挂载可能有意重复", "检查路径、类型与顺序"),
    card("fstab.syntax", "syntax", "挂载配置字段缺失", "fstab 行截断，无法解析", "没有读到文件不能认定语法错误", "逐行对照原始备份"),
    card("fstab.optional", "optional", "可选数据盘未接入", "外接盘缺失，nofail noauto", "可选项缺失未必阻塞启动", "核对该盘用途及依赖服务"),
    card("boot.loader", "boot.grub", "引导器引用失效", "GRUB 内核 initrd 文件丢失或路径错误", "独立启动分区未接入会造成假象", "先核对启动分区及默认引导项"),
    card("config.hostname", "hostname", "主机名配置错误", "电脑名非法，本机名称解析失败", "外部域名失败应单查 DNS", "对照本机地址对应的名称与主机名"),
    card("config.keyboard", "keyboard", "键盘布局不匹配", "密码输入错位，按键和字符不对应", "远程终端可能使用客户端布局", "确认本机控制台和预期键盘布局"),
    card("config.clock", "clock", "系统时间同步失败", "时间不准，NTP 不可用，证书尚未生效", "断网时无法确认时间服务器是否有效", "比对本机时间、时区与同步源"),
    card("config.logs", "logs space", "日志轮转异常", "logrotate 失败，旧日志堆积占满磁盘", "空间不足还可能来自其他大文件", "核对轮转策略、保留份数和日志目录用量"),
    card("config.console", "console", "控制台字符编码异常", "屏幕乱码，中文显示方块", "缺少字体也会显示方块", "核对终端字符集和字体支持"),
    card('boot.esp', 'esp', 'EFI 系统分区引用错误', '找不到 ESP，EFI 启动项丢失', '救援机固件模式可能不同', '核对 GPT 分区类型、EFI 文件路径和原机启动方式'),
    card('boot.initramfs', 'initramfs', '启动镜像缺少驱动', '更新内核后找不到磁盘，initramfs 缺模块', '镜像存在不保证含正确驱动', '对比启动项内核版本与镜像模块清单'),
    card('boot.overlay', 'overlay', '根目录被其他挂载覆盖', '挂载后目录内容消失，数据看似丢失', '不能直接判定文件已删除', '对照底层目录和挂载顺序'),
    card('service.mask', 'masked', '关键服务被屏蔽', 'systemd unit masked 启动失败', '管理员可能主动禁用服务', '核对屏蔽链接和变更记录'),
    card('service.override', 'override', '服务覆盖配置过期', '升级后旧 drop-in 覆盖默认参数', '供应商默认项未必是最终生效项', '核对主单元与覆盖文件优先级'),
)
