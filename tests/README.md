# tests

2026-12-19，v1.5.3 通过 83 项单测。openEuler 实测启动、服务与进程诊断。Ubuntu 副本 6 条 GRUB 引用均匹配，离线读取 ssh.service，整盘写计数保持 0。实验机可解析本机 journal 副本，Ubuntu 日志格式不兼容。临时镜像验证缺失 initrd 和挂载错误，哈希一致。

2026-12-19，v1.5.2 通过 73 项单测。openEuler 实测发现失败服务及解析异常。Ubuntu 模拟启动时进程榜首为 QEMU，短窗口 CPU 98.7%（单核口径）、RSS 589 MiB。观察到 systemd 阶段后退出，原盘写入计数保持 0。

2026-12-19，v1.5.1 通过 65 项单测。openEuler 实测 7 个本地挂载点、无失败单元、无 D 状态进程。该机无 /proc/pressure，PSI 数值分支仅用模拟输入验证。Ubuntu 副本离线评估通过，历史服务失败使用合成日志测试。

2026-12-18，v1.5.0 通过 59 项单测。openEuler 复核 Ubuntu 副本的三项挂载。另用 `bash tests/fstab_lab.sh` 创建 32 MiB 临时 ext4 文件，只读 loop 验证正常、必需挂载缺失和 nofail 缺失三种结果，前后 SHA-256 一致。该测试需要运行中的新版服务、e2fsprogs 和 losetup 的 sudo 权限。

2026-12-18，v1.4.0 通过 50 项单测。VMware 内的 openEuler 以 QEMU TCG 启动 Ubuntu 24.04.5 副本，串口出现登录提示。CLI 观测虚拟盘写入 7.4 MiB，原盘内核写入计数前后均为 0。分别验证返回和退出后无残留 QEMU。未验证 KVM、UEFI 或故障修复。

2026-12-18，v1.3.0 通过 44 项单测，模拟时钟验证 120 个样本上限和 30 分钟过期。openEuler 实测退出 CLI 后再次查看已有 2 个样本，覆盖 30 秒。验证本机静态检查、锁定项和 Ubuntu 副本重复评估，根分区写入计数保持 0。

2026-12-18，v1.2.0 通过 35 项单测。开发期间在 openEuler 客机采样 180 秒，共 36 个区间，CPU 平均 0.92%，内存平均 9.50%。测试期间另有开发操作，仅代表该窗口。部署后复测短采样及 Ubuntu 副本评估，三个挂载引用匹配，软驱 fd0 历史错误单列，根分区写入次数保持 0。

v1.1.0 通过 27 项单元测试。openEuler 上实测启停、重启、拒绝授权、普通用户扫描及 CLI 退出后服务继续运行。接入和移除只读 loop 设备后手动刷新，日志分别记录 added、removed。

v1.0.1 在 Windows 运行 21 项单元测试，并识别当前系统和两份 VMware 配置。openEuler 使用临时目录验证 Windows 标识、VMX 手选和编号确认，未实测裸 NTFS 分区读取。

仓库根目录运行 `python3 -B -m unittest discover -s tests -v`。测试使用模拟设备，不需要 root 或网络。

2026-12-17 在 VMware 的 openEuler 24.03 LTS SP3 上验证了系统盘保护、空白盘排除和 CLI 交互。另用 32 MiB 临时 ext4 文件放置模拟系统标识，绑定只读 loop 后执行选择、确认，前后 SHA-256 一致。

同日用 v1.0.2 完成 [Ubuntu 离线定位实验](../lab/README.md)。Ubuntu 24.04.5 原机脱离初始化光盘后独立启动。救援机正确识别其副本并按 UUID 复核，目标根分区未挂载，复核前后写入次数均为 0。未执行修复。
