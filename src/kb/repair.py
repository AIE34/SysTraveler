"""仅按已选诊断编号获取修复指引。没有执行入口，也不接受脚本或命令。"""
from casebook import eligible

# 诊断编号、必要前提、建议处理、验证方式。跨故障共用同一处理流程时集中维护。
GUIDES = (
    ("apk.index", "核实 Alpine 分支、目标架构和官方密钥来源，备份仓库配置",
     "区分镜像不可达、系统时间错误与签名异常，经批准后仅在独立副本恢复可信配置",
     "确认同一分支的索引下载与签名验证均通过，异常时还原配置"),
    ("pacman.lock zypp.lock", "确认目标发行版、事务持有者和最近更新状态，保留包数据库备份",
     "等待活动事务完成。异常中断时先在隔离副本核对事务记录和数据库一致性，不自动删除锁",
     "在目标原生环境核对事务已结束、数据库可读，未解决时保留日志并停止写入"),
    ("riscv.efi loong.efi", "核实原机架构、固件模式、启动项和介质来源",
     "只读比对标准文件名和机器码，经批准后仅在隔离介质副本使用匹配的厂商引导文件",
     "核对签名与固件策略，在匹配架构上单独试启动，失败时还原介质副本"),
    ("win.sequence", "确认设备已离线且有同一时间点的系统卷、EFI 分区及事务日志副本",
     "保留原始配置与日志。不要改写序号或清理日志，确认备份后仅在获批的隔离副本中由原生恢复工具评估",
     "重新核对副本头部及启动项并独立试启动。仍有不一致时停止写入，回到未改动的备份"),
    ("mac.folder", "确认目标磁盘身份和启动卷归属，先保留可读数据及独立备份",
     "若能进入系统，先核实默认启动磁盘。持续显示问号时在恢复环境核对磁盘可见性，仅在获批的隔离副本检查卷结构",
     "验证原机型可识别副本并能独立启动。出现读错时立即停止并保全原始介质"),
    ("mac.prohibitory", "核对机型、芯片、系统版本与构建的官方兼容范围，并验证备份可恢复",
     "在原生恢复环境核对启动卷。需要重新安装时只在获批且可还原的隔离目标上选择兼容版本",
     "按对应机型验证启动和数据完整性。失败时还原隔离副本，不关闭启动安全策略"),
    ("win.bcd win.loader", "确认系统卷和启动分区身份，保留独立备份与恢复密钥",
     "只读核对引导与系统文件。需要修复时，先获批准，在可还原副本中使用 Windows 恢复环境的启动修复",
     "以目标原有的启动模式验证副本，失败时还原副本。未解析 BCD 内容"),
    ("mac.volume mac.kernel", "确认机型、系统版本和卷组归属，并保留独立备份",
     "按机型进入 macOS 恢复，先核对启动卷。涉及写入时须另行审批，不降低启动安全策略",
     "在可还原的隔离环境验证启动，异常时停止并保留备份。目录线索不证明卷组完整"),
    ("disk.absent disk.protected disk.clone", "确认物理盘与副本身份", "恢复正确的设备连接并隔离重复副本，重新选盘", "根设备和启动分区唯一匹配"),
    ("disk.changed", "独立证据确认唯一启动分区，且仅启动挂载引用错误", "备份后仅更新对应的启动分区引用", "隔离启动后核对实际挂载"),
    ("fstab.repeat fstab.syntax fstab.optional", "已确认每条挂载用途", "对照备份恢复有效字段与必要的挂载顺序，保留可选设备策略", "检查语法并验证启动依赖"),
    ("boot.loader boot.initramfs rpm.dracut boot.root", "已核实目标内核与根卷", "在副本上恢复与目标内核匹配的引导配置和启动镜像", "以匹配的控制器试启动并确认根卷"),
    ("boot.emergency", "已找到本次最早失败的启动依赖", "先修复首个阻塞项，再评估下游服务", "启动进入预期目标且依赖正常"),
    ("boot.panic boot.init", "已保存崩溃记录和可回退版本", "用已知可启动的内核及匹配用户空间在副本上验证", "复现原启动参数并确认初始化完成"),
    ("boot.esp arm.efi x86.grub", "已确认原机固件模式和目标分区", "按该平台恢复备份中的引导文件或引导记录，不改救援机固件", "在相同固件模式下单独试启动"),
    ("boot.signature", "已核实受信任的发行版签名", "恢复厂商签名的内核、引导器与驱动组合，保留签名校验", "确认签名有效且模块加载"),
    ("boot.overlay", "已辨明底层数据与覆盖路径", "在独立副本调整挂载顺序并保留两侧文件", "核对实际可见目录和文件清单"),
    ("disk.space disk.inode disk.deleted", "已定位实际占用者并验证备份", "归档可迁移数据，协调持有旧文件的服务释放句柄", "复查可用块、inode 和新建文件能力"),
    ("disk.quota", "确认账户或项目额度并取得管理授权", "按存储策略归档超额数据或调整对应配额", "用原账户验证写入和剩余额度"),
    ("disk.readonly disk.fs disk.io", "已确认设备健康状态，原盘停止写入", "优先保全可读数据，仅在独立镜像上采用匹配文件系统的恢复流程", "只读复核文件和错误记录，出现新增介质错误时停止"),
    ("disk.raid disk.raid_member", "核对成员序列号、阵列级别和剩余冗余", "先保全数据，由存储管理员按阵列维护规程恢复故障成员，禁止猜测重建顺序", "核对同步完成和数据一致性"),
    ("disk.lvm disk.luks", "已确认物理卷清单或合法解锁介质", "补齐依赖卷并按原设计恢复映射，不初始化设备", "核对卷标识与只读可见性"),
    ("disk.swap", "确认原交换设备没有休眠恢复需求", "按原策略修正交换设备引用", "确认启用状态和容量"),
    ("disk.nfs", "确认远端导出与访问策略", "恢复服务端可达性和正确的客户端挂载依赖", "从原客户端验证共享可用"),
    ("disk.busy resource.stall cpu.load cpu.steal", "已对齐持续负载和具体任务", "调整冲突任务调度或资源分配，保留原限额", "同负载下复测等待时间与吞吐"),
    ("memory.oom memory.limit memory.swap memory.leak", "已区分系统压力和服务限额", "控制并发并修复异常内存增长，按容量复核限额", "同负载下内存趋稳且无新增终止事件"),
    ("hardware.thermal x86.microcode arm.dtb euler.kernel", "已核实硬件型号和对应系统版本", "保留可回退版本，按厂商支持矩阵恢复固件、内核与硬件配置，过温先停机检查", "冷启动后核对硬件枚举与错误记录"),
    ("network.link network.flap network.tx network.rx", "已确认受影响接口和备用管理通道", "按层排查线缆、端口和驱动，逐项恢复正确链路配置", "连续观察同一接口错误增量"),
    ("network.route network.dhcp network.mtu ubuntu.netplan", "确认接口归属并保留本地控制台", "恢复原网络配置，分阶段验证地址、网关和路径 MTU", "核对原目标连通性，异常时还原配置"),
    ("network.dns", "已确认基础网络正常", "在实际管理解析的服务中恢复可信解析源", "分别核对地址连通与域名解析"),
    ("network.conntrack", "已确认连接来源和容量瓶颈", "先限制异常连接增长，再按内存预算复核容量", "复查连接占用和新建连接成功率"),
    ("network.cert clock.sync", "已核对可信时间和证书身份", "恢复正确时间源或更新到期证书，保留证书校验", "核验时钟偏差和证书链"),
    ("network.ssh service.access", "已核对访问主体与预期授权", "恢复最小必要权限和认证配置，保留备用管理会话", "验证合法用户正常访问且未扩大授权"),
    ("service.failed service.chain service.loop service.mask service.override", "已确认服务预期状态和首次失败原因", "恢复上游依赖和有效配置，保留有意禁用的服务", "复查退出状态、下游依赖和业务响应"),
    ("service.port", "已查明合法监听者", "按既定端口分配修正重复绑定", "核对监听进程及客户端连接"),
    ("service.crash service.library", "已知最近可用的软件版本", "恢复同架构、同版本系列的软件包与依赖", "重复原请求并检查崩溃记录"),
    ("service.fd service.fdglobal service.zombie", "定位泄漏或未回收资源的进程", "先修复资源回收逻辑，再按容量复核限制", "相同流量下句柄和进程数量稳定"),
    ("deb.dpkg deb.lock rpm.repo", "确认无并发事务且来源可信", "恢复受信仓库和中断的包事务，不直接删除锁文件", "检查依赖一致性与仓库元数据"),
    ("guest.controller guest.serial guest.firmware guest.network guest.display guest.timeout", "仅限隔离副本", "按原机调整模拟总线、控制台、固件与加速配置，不回写原盘", "对照串口和启动状态复测"),
    ("boot.cmdline boot.grub_env", "已核实目标内核与默认启动项", "在副本或引导配置中恢复受信启动参数和有效环境块，保留回退项", "以恢复后的默认项试启动并核对内核参数"),
    ("disk.mount_opts disk.journal boot.crypttab", "已核对文件系统类型、挂载选项及加密映射", "在保全数据的前提下修正兼容选项或映射关系，不强行跳过日志恢复", "只读验证挂载或解锁并在副本复测启动"),
    ("auth.pam auth.sudoers auth.account", "已保留单用户或离线救援入口，绝不泄露凭据", "对照发行版默认模板恢复 PAM、sudoers 语法或账户状态，避免开放无密码权限", "验证合法账户可正常登录与提权"),
    ("security.mac euler.selinux", "已核对安全策略模式与文件安全上下文", "按策略修复文件标签或最小权限规则，不全局关闭强制访问控制", "在保持策略启用下复测服务访问"),
    ("network.firewall network.proxy network.conflict network.sockets rpm.network", "已保留本地管理通道并确认网络规划", "按最小放行原则修正防火墙、代理、地址规划或连接档案", "复测目标端口、外网及并发连接稳定性"),
    ("service.timeout service.env service.timer service.pids", "已核对服务依赖、环境文件与资源限额", "补齐缺失配置或合理调整超时与任务上限，不掩盖底层阻塞", "重新启动服务并核对正常就绪与限额余量"),
    ("hardware.gpu x86.nvme", "已核实硬件型号、固件存储模式与可回退内核", "恢复匹配的内核驱动组合或原机固件存储模式，保留文本控制台入口", "冷启动后核对硬件识别与显示或存储枚举"),
    ("disk.tmpfs memory.psi kernel.dstate clock.jump", "已对齐异常时段与占用进程或底层设备", "清理异常临时占用、缓解内存/存储阻塞或恢复时钟同步，不强行断电", "连续观测资源等待、阻塞任务与时钟偏差恢复"),
    ("config.hosts config.resolv config.ssh", "已核对目标主机命名、解析归属与远程访问策略", "对照备份恢复本机映射、有效解析配置或合法 SSH 配置，不削弱认证要求", "核对本机名解析、域名查询或安全远程登录"),
    ("rpm.db deb.sources ubuntu.snap", "已确认无并发包事务且备份现有元数据", "按对应发行版规程重建包索引、更新受信签名密钥或清理冗余挂载", "验证包查询、仓库更新与磁盘占用恢复正常"),
)
CONFIG = {
    "hostname": ("已确认主机命名策略", "从可信本机记录恢复有效名称", "核对名称与本机解析"),
    "keyboard": ("已确认实际键盘布局", "恢复正确的控制台布局", "本地验证符号按键"),
    "updates": ("已确认 Ubuntu 版本与套件", "恢复对应版本的官方签名源", "验证元数据更新和签名"),
    "clock": ("已确认时间服务归属", "恢复受信同步源", "联网后核对同步状态与偏差"),
    "logs": ("已核对日志保留要求", "恢复有效轮转配置", "核对下次轮转和日志保留量"),
    "console": ("已确认原控制台编码", "恢复适用的编码与字体", "验证本地字符显示"),
}
PLANS = {key: (pre, action, verify) for keys, pre, action, verify in GUIDES for key in keys.split()}
PLANS.update({"config." + key: values for key, values in CONFIG.items()})


def lookup(key, **context):
    """重新校验适用范围。关联 Skill 只供定位，运行时仍须独立复核目标和方案。"""
    if key not in {c.key for c in eligible(**context)}:
        raise ValueError("诊断编号不存在或不适用于当前范围")
    pre, action, verify = PLANS[key]
    skill = "repair.boot" if key == "disk.changed" else "repair.grub" if key == "boot.root" else None
    if key.startswith("config.") and key.partition(".")[2] in CONFIG:
        skill = "repair." + key.partition(".")[2]
    return dict(id=key, prerequisite=pre, guidance=action, verification=verify,
                related_skill=skill, advisory_only=True)
