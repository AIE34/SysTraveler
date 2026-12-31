"""将内核、服务与启动日志中的已知错误归类为诊断线索。

只收录有明确错误语义、能在真实日志文本中复现的措辞；正常启动提示、配置键名、
构建警告和无法证实来源的措辞不自动触发，相关卡片保持手动排查或补充探针。
"""

from collections import Counter
import re

# Linux blk_print_req_error 的设备、扇区和请求操作必须同时出现。
_BLOCK_REQUEST = (r" error, dev [a-z0-9_./!-]{1,64}, sector [0-9]{1,20} "
                  r"op 0x[0-9a-f]{1,8}:\((?:READ|WRITE)\) flags 0x[0-9a-f]{1,8}\b")

# Debian 13 systemd 257 serial output uses SGR colours and a line-clear prefix.
_SERIAL_STYLE = re.compile(r"\x1b\[[0-9;:]{0,48}[mK]")

SIGNALS = {
    # util-linux mount 的独立报错行。只收完整的 Linux UUID 或 FAT 卷号。
    "启动挂载找不到 UUID": (
        r"^mount: (?-i:/boot(?:/efi)?): can't find UUID="
        r"(?:[0-9a-f]{4}-[0-9a-f]{4}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.\s*$"
    ),
    "启动分区挂载依赖失败": (
        r"(?:^|\bsystemd\[1\]:\s+)(?:\[DEPEND\]\s+)?Dependency failed for "
        r"(?:boot\.mount - /boot|boot-efi\.mount - /boot/efi)\.?\s*$"
    ),
    "块设备介质错误": r"\bcritical medium" + _BLOCK_REQUEST,
    "块设备传输异常": r"\brecoverable transport" + _BLOCK_REQUEST,
    "块设备空间分配失败": r"\bcritical space allocation" + _BLOCK_REQUEST,
    # 启动参数只在明确解析失败或 root= 非法时触发；未知参数会交给用户态，属正常提示。
    "内核启动参数异常": r"root= is invalid|disabling rootwait|failed to parse kernel command line",
    # mount(8) 的 “wrong fs type, bad option, bad superblock” 同时涵盖坏超级块/缺 helper，不能归为选项不兼容。
    "挂载选项不兼容": r"unrecognized mount option|unknown mount option",
    "文件系统日志回放失败": r"jbd2:.{0,80}(?:recovery failed|error [-\d]+ while recovering)|xfs.{0,80}log recovery failed",
    # 只认 PAM 加载/配置错误；普通登录失败（pam_unix authentication failure）是用户输错密码，不报 PAM 配置异常。
    "PAM 认证异常": r"pam_\w+\([^)]+\):\s*(?:module is unknown|bad item)|unable to dlopen\([^)]*pam[^)]*\)|adding faulty module:[^\n]{0,80}pam|PAM[^\n]{0,20}(?:module is unknown|bad item)",
    # 同时覆盖 sudo 输出、MESSAGE-only 的 “parse error in /etc/sudoers” 与 visudo 行。
    "sudoers 语法异常": r"/etc/sudoers[^\n]{0,40}syntax error near line \d+|parse error in /etc/sudoers|syntax error near line \d+[^\n]{0,40}sudoers",
    # 去掉裸 faillock：pam_faillock 的常规计数/查询也会出现该词；/bin 只限定常见登录 shell。
    "账户锁定或登录异常": r"account (?:is )?locked due to|Consecutive login failures for user [^\n]{1,64} account temporarily locked|user account has expired|failed to execute /bin/(?:bash|sh|dash|zsh|fish): no such file",
    # 只认 AppArmor 实际拒绝或同时含 selinux 与 denied 的行；sealert 命令/提示本身不是拒绝。
    "强制访问控制拦截": r'apparmor="denied"|selinux[^\n]{0,80}denied',
    # 防火墙拦截：UFW/iptables 的放行/丢弃行格式不统一，规则清理告警又会误命中，保持手动（证据映射保留兼容旧历史）。
    "代理配置不可达": r"could not connect to proxy|proxyconnect tcp|failed to connect to [^\n]{0,60}\bproxy\b",
    "IP 地址冲突": r"IPv6 duplicate address [0-9a-fA-F:]+ used by [0-9a-fA-F:]+ detected|(?<!no )duplicate address detected|arp[^\n]{0,50}duplicate",
    "服务启动超时": r"start operation timed out",
    "服务标准流设置失败": (
        r"(?:^|\s)[^\s:]{1,240}\.service: (?:Main|Control) process exited, "
        r"code=exited,\s*status=(?:208/STDIN|209/STDOUT|222/STDERR)\s*$"
    ),
    "服务命名空间设置失败": (
        r"(?:^|\s)[^\s:]{1,240}\.service: (?:Main|Control) process exited, "
        r"code=exited,\s*status=226/NAMESPACE\s*$"
    ),
    "服务用户或组设置失败": (
        r"(?:^|\s)[^\s:]{1,240}\.service: (?:Main|Control) process exited, "
        r"code=exited,\s*status=(?:217/USER|216/GROUP)\s*$"
    ),
    "服务环境或程序缺失": (
        r"(?:^|\s)[^\s:]{1,240}\.service: (?:"
        r"(?:Main|Control) process exited, code=exited,\s*status=(?:203/EXEC|200/CHDIR)"
        r"|Failed to load environment files: (?:No such file or directory|Permission denied|Not a directory)"
        r")\s*$"
    ),
    # 只认 cron 单元/守护进程失败与 crontab 语法错误，不把 pam_unix(cron:session) 等会话行算进来。
    "定时任务执行异常": r"(?:cron\.service|anacron|crond)[^\n]{0,60}(?:failed|error)|bad minute|bad hour|bad day|error in crontab|systemd-timer[^\n]{0,40}(?:failed|error)",
    # 只认显卡驱动自身的加载/探测错误；模块 taint、未签名提示和显示管理器普通报错不算显卡驱动故障。
    "显卡驱动或显示异常": r"(?:nvidia|amdgpu|nouveau|i915)[^\n]{0,80}(?:probe of [^\n]{0,40} failed|failed to (?:load|initialize|probe|resume|bind)|\[drm\][^\n]{0,25}\*ERROR\*|error [-\d]+|conflict)",
    # 路径紧邻报错才触发，避免把根分区写满误报成 tmpfs。
    "内存临时目录写满": r"(?:/tmp|/run)[^\n]{0,30}no space left on device|no space left on device[^\n]{0,20}[\s(]/(?:tmp|run)\b|tmpfs[^\n]{0,40}(?:full|no space left)",
    # pthread_create 需带资源暂时不可用语义；内存不足（Cannot allocate memory）不走进程数超限。
    "进程或线程数超限": r"fork: retry: resource temporarily unavailable|cgroup: fork rejected by pids|pthread_create[^\n]{0,20}(?:failed|error)[^\n]{0,40}(?:Resource temporarily unavailable|EAGAIN)",
    # 内存回收颠簸：未找到可复现的内核/服务日志措辞，保持手动（证据映射保留）。
    # EADDRNOTAVAIL 只在连接/发送路径触发；bind() 绑定未配置 IP 的报错不算端口耗尽。
    "端口或连接队列耗尽": r"possible syn flooding|tcp: out of memory|(?:connect|connect\(\)|sendto|send|socket)[^\n]{0,40}Cannot assign requested address",
    # 去掉 sysctl 配置名 hung_task_timeout_secs，只认任务真正被报告阻塞。
    "任务长期不可中断阻塞": r"task [^\n]{1,80} blocked for more than \d+ seconds",
    # 系统时间大幅跳变：'Time has been changed' 为 debug 级高频正常消息，make clock skew 是构建警告，保持手动。
    "GRUB 环境块异常": r"invalid environment block|grubenv[^\n]{0,40}(?:corrupt|invalid)",
    "加密卷映射配置异常": r"failed to (?:parse|load|read) /etc/crypttab|crypttab[^\n]{0,80}(?:invalid|missing|malformed|not found|failed)|/etc/crypttab[^\n]{0,80}(?:error|invalid|failed)",
    # 去掉泛化的 unable to resolve host（wget 解析外网域名也会命中），只认本机名解析失败或 sudo 警告。
    "本机解析映射缺失": r"sudo:\s*unable to resolve host|unable to resolve host [^\s:]+: (?:Name or service not known|Temporary failure in name resolution|No such file or directory)",
    # 静态解析配置失效：resolv.conf 是文件状态而非日志事件，保持手动（证据映射保留）。
    # 行号告警只认真正的语法/支持错误；Deprecated/Unsupported 等不阻止 sshd 启动的提示不触发。
    "SSH 配置异常": r"sshd_config line \d+:[^\n]{0,40}bad configuration options?|bad configuration option:\s*\S+|terminating, \d+ bad configuration options|sshd[^\n]{0,40}bad configuration options?",
    # 正常 autorelabel 维护（更新策略或 touch /.autorelabel）不触发；只在 relabel 失败或标签错误时触发。
    "SELinux 上下文异常": r"selinux[^\n]{0,60}relabel[^\n]{0,60}(?:fail|error)|selinux[^\n]{0,60}(?:unlabeled_t|invalid context)",
    "RPM 数据库异常": r"error: rpmdb|rpmdb[^\n]{0,80}(?:corrupt|open failed|BDB\d+|failed)",
    # NetworkManager 自身消息在 MESSAGE-only 路径不含进程名；只认 nmcli 的档案/设备不匹配报错，不用泛化的 connection failed。
    "NetworkManager 配置冲突": r"No suitable device found for this connection|profile is not suitable for this device",
    # 去掉裸 signed-by：它是配置字段名，正常仓库配置文本也会出现。
    "APT 密钥异常": r"no_pubkey|expkeysig|the following signatures couldn.t be verified",
    # 去掉裸 loop device：snapd 正常操作也会提到 loop 设备。
    "Snap 挂载异常": r"snapd[^\n]{0,80}(?:mount failed|cannot mount|failed to mount)|snap-[^\n]{0,80}\.mount[^\n]{0,40}failed",
    # NVMe 控制器模式异常：vmd/nvme 措辞未经真实日志证实，保持手动（证据映射保留）。
    # 等待联网/显示管理器失败在原机与模拟副本都会出现，标签按事实命名；normalize 只在 simulation 作用域把
    # 它们落成 virt_network/virt_display，原机、离线与检查日志不会得到 guest.* 结论。
    "网络等待服务超时": r"(?:systemd-networkd-wait-online|NetworkManager-wait-online)(?:\.service|\[\d+\])?[^\n]{0,80}(?:timeout|timed out|Timeout|failed|Failed)|Timeout occurred while waiting for network connectivity|Timed out waiting for network connectivity",
    "显示管理器启动失败": r"(?:gdm|lightdm|sddm|xorg)\.service:[^\n]{0,50}Failed with result|(?:failed to start|Failed to start) (?:gdm|lightdm|sddm|xorg)|no screens found|(?:gdm|lightdm|sddm|xorg)[^\n]{0,80}failed to start|Gdm:[^\n]{0,80}Failed",
    # 模拟环境软件仿真超时：串口看不到可靠的 TCG 超时措辞，guest.timeout 保持手动（证据映射保留）。
    "传统引导分区缺失": r"no bios boot partition|no bios boot|gpt partition label contains no bios boot",
    "ARM 启动文件缺失": (
        r"(?:\bfailed to (?:load|open)\s*[:=]?\s*|\bnot found\s*:\s*)"
        r"""['"]?(?:[^\s,;'"<>]{0,160}[\\/])?bootaa64\.efi(?![\w.-])"""
        r"""|(?<![\w.-])bootaa64\.efi['"]?\s*(?:[:=-]\s*)?(?:was |is )?not found\b"""
    ),
    "模块版本冲突": r"version magic .{0,160}should be|invalid module format",
    # NetworkManager 启动协商时会输出 "timeout in 45 seconds"，这只是等待上限。
    "动态地址分配超时": (
        r"\bno dhcpoffers received\b|"
        r"\b(?:dhclient|dhcp(?:v?[46]|client|cd|d)?)\b[^\n;]{0,90}?"
        r"(?:\btimed out\b|\bno (?:lease|offers)\b|"
        r"(?<![\w.-])timeout\b(?!\s*(?:[=:]\s*\d|\d|in\b|of\b|set\b|value\b)))"
    ),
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
    # 按 apk-tools、pacman 和 libzypp 的错误格式匹配，路径或锁文件本身不是失败证据。
    "APK 索引签名异常": (
        r"\b(?:updating(?: and opening)?|opening(?: from cache)?)\s+"
        r"[^\s]{1,512}/APKINDEX(?:\.[0-9a-f]{8})?\.tar\.gz:\s*(?:UNTRUSTED|BAD) signature\s*$"
    ),
    "pacman 事务锁冲突": r"\bfailed to init transaction \(unable to lock database\)\s*$",
    "libzypp 事务锁冲突": (
        r"\bSystem management is locked by the application with pid [1-9][0-9]{0,9} "
        r"\([^()\r\n]{1,128}\)\.\s*$"
    ),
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
    # systemd-shutdown 正常卸载根目录前会输出这一行。
    "只读重挂载": r"remount(?:ing|ed)(?! '/' read-only with options ''\.\s*$).{0,256}read.only|read-only file system",
    # nvme_core.io_timeout 和 nvme 的 --timeout 参数只是配置，不是设备事件。
    "设备超时或重置": (
        r"\bnvme(?:\d+(?:n\d+)?)?\b[^;\n]{0,256}?"
        r"(?:\bresetting controller\b|\btimed out\b|"
        r"(?<![\w.-])timeout\b(?!\s*(?:[=:]\s*\d|\d|in\b|of\b|set\b|value\b)))"
        r"|\bata\d+: hard resetting link\b"
    ),
    "内核卡死": r"(?:soft|hard) lockup|blocked for more than \d+ seconds|rcu:.{0,256}detected stalls",
    "硬件异常": r"machine check events logged|hardware error:|critical temperature reached",
    "网络解析异常": r"could(?: not|n't) resolve host|temporary failure in name resolution|name or service not known",
    "网络不可达": r"network is unreachable|no route to host",
    "单元依赖失败": r"dependency failed for",
    "服务未能启动": r"(?:^|\bsystemd\[1\]:\s+)(?:\[FAILED\]\s+)?Failed to start [^\s:]{1,240}\.service(?:\.| - .{1,256})?\s*$",
    "启动异常": r"entered emergency mode|you are in emergency mode|gave up waiting for root file system",
    "权限拒绝": r"permission denied|avc:\s+denied",
}


def only_boot_mount_errors(text):
    """仅粘贴挂载错误时，EFI 挂载点无法说明目标架构。"""
    found = False
    for raw in text.splitlines():
        line = _SERIAL_STYLE.sub("", raw).strip()
        if not line:
            continue
        if not any(re.search(SIGNALS[key], line, re.I)
                   for key in ("启动挂载找不到 UUID", "启动分区挂载依赖失败")):
            return False
        found = True
    return found


def log_signals(lines):
    """按错误特征计数。匹配次数不等于独立故障数，也不能证明故障仍在持续。"""
    counts = Counter()
    for line in lines:
        if "\x1b[" in line:
            line = _SERIAL_STYLE.sub("", line)
        for signal, pattern in SIGNALS.items():
            if re.search(pattern, line, re.I):
                counts[signal] += 1
    return dict(counts)
