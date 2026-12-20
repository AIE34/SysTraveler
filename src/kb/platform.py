"""发行版或体系架构专属诊断卡。空证据码仅供手动检索。"""
from .model import card

CARDS = (
    card("config.updates", "updates", "Ubuntu 软件源配置异常", "apt 更新失败，仓库地址无效", "解析失败或时钟漂移也会中断更新", "核对发行版代号、源地址和签名错误"),
    card('x86.microcode', 'microcode', 'x86 微码加载异常', 'microcode update failed CPU 微码', '旧版本提示不必然影响启动', '核实 CPU 型号、内核和微码包'),
    card('x86.grub', 'bios_grub', '传统 BIOS 引导区缺失', 'x86 GPT BIOS boot 分区，GRUB rescue', 'UEFI 启动无需 BIOS 引导区', '核验原机启动方式与分区标识'),
    card('arm.dtb', 'dtb', 'ARM64 设备树不匹配', 'DTB 加载失败，板载网卡存储缺失', '使用 ACPI 的平台可能不依赖 DTB', '核对板型和内核选择的设备树'),
    card('arm.efi', 'arm_efi', 'ARM64 可移动介质启动路径错误', 'UEFI 找不到 BOOTAA64.EFI', '使用 U-Boot 脚本时不一定依赖此路径', '核对固件入口与程序架构'),
    card('deb.dpkg', 'dpkg', '软件包配置中断', 'dpkg was interrupted，依赖未配置完成', '仍有包管理任务时不能并发处理', '查看最近一次包事务与中断原因'),
    card('deb.lock', 'aptlock', '包管理器锁被占用', 'could not get lock，apt 正在运行', '存在锁文件不等于仍被锁定', '确认目标机当前锁持有者'),
    card('ubuntu.netplan', 'netplan', 'Netplan 配置解析失败', 'Ubuntu 网络配置 YAML 缩进报错', '生成成功仍可能由其他服务接管网卡', '对比渲染器与配置文件顺序'),
    card('rpm.repo', 'dnf', 'RPM 仓库元数据不可用', 'DNF failed to download metadata，repomd.xml', '网络和证书异常也会导致下载失败', '核对仓库发行版、架构和签名'),
    card('rpm.dracut', 'dracut', '启动镜像等待根卷', 'dracut initqueue timeout', '慢设备与卷组缺失需区分', '核对内核参数和根卷激活记录'),
    card('euler.kernel', 'vermagic', 'openEuler 内核模块版本不符', '升级后网卡失效，invalid module format', '模块签名拒绝也会导致加载失败', '比对目标内核与模块 vermagic'),
)
