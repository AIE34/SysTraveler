# SysTraveler · 系统旅人

**v1.7.1 · 系统检查与专业工具** 运行 `syst` 后选择模式。

- **1 用户模式** 本次检查与历史记录分开显示，有完整日期时标明日志时间。测试副本有唯一可用的修复方案时，只需决定是否修复。确认后自动备份、复查并验证启动。
- **2 专业模式** 按 1 诊断系统，按 2 选择并启动副本，按 3 进入故障注入。

原系统始终只读。当前可修复的故障是独立实验副本的 `/boot` UUID 失配。

[更新日志与版本规则](CHANGELOG.md) · [检测能力](skills/README.md) · [实验记录](tests/README.md)

## 快速开始

[构建并安装 syst](src/README.md)。依赖 Python 3.11 和 util-linux。扫描未挂载的 ext 分区还需要 e2fsprogs 的 `debugfs` 及设备读取权限。

```sh
syst start         # 启动后台监测
syst               # 交互选择，Q 只退出界面
syst host          # 主机详情
syst scan          # 即时扫描
syst check         # 当前 Linux 快速初筛
syst diagnose      # 启动耗时和失败单元详查
syst skills        # 查看内置检测能力
syst observe       # 本机采样 180 秒，每 15 秒一次
syst --json        # 结构化结果
syst status        # 服务状态
syst restart       # 重启
syst stop          # 停止后台监测
```

openEuler 上，普通用户交互启停时按提示授权，无需手写 sudo。服务每 60 秒检查一次设备，手动刷新立即重扫。启动基线及变化写入 `/var/log/syst/events.log`，单文件 1 MiB，保留 3 份轮转备份。默认不开机自启。服务未运行或无连接权限时，只按当前用户权限扫描。

专业模式下，黄色文字标出当前系统盘，绿色文字标出目标系统盘。整盘只有一个系统时可直接选整盘编号，多个系统时选根分区编号。系统标识不代表可启动。

输入编号核对并锁定目标，M 手选路径，S 指定搜索目录，R 刷新，Q 退出。默认不联网，`syst host --check-tls 主机名` 可测试指定主机的 TLS 443 握手。

```sh
syst scan --search /mnt/vms
syst --target /mnt/windows
syst --target '/mnt/vms/Test VM/test.vmx'
```

Linux 支持未挂载的 ext2/3/4、已只读挂载的 ext 和 XFS。Windows 目录按内核和引导文件或 SYSTEM 配置标识判断。未挂载的 NTFS 需要可选工具 `ntfsls`，单凭分区格式无法判断系统。当前系统盘保持保护，支持实时采样和静态检查。标识冲突和空白盘仅可查看。

默认搜索常用虚拟机目录。可手选 VMX、VBox、VMDK、QCOW2、VDI、VHD(X) 或 RAW。文件定位不验证内部系统、快照完整性或启动状态。

VMware 客机只显示自身可见的设备。Windows 宿主机可在仓库目录用 `python -I src host` 查看显示适配器，`python -I src scan` 定位宿主卷和 VMware 配置。显示适配器清单不代表推理能力。

## 专项诊断

结果页按 2 选择探测项目。服务、进程按编号选择，长列表用 11 和 12 翻页。离线服务清单包含历史记录及待核实的常用项。命令行支持 `--json`。

```sh
syst diagnose --unit dnf-makecache.service
syst diagnose --pid 1
syst diagnose --target /dev/disk/by-uuid/<根分区UUID>
syst diagnose --target /mnt/offline-root --unit ssh.service
```

本机可查失败时间、直接依赖、日志及 PID 的 CPU、内存变化、线程和文件描述符。离线核对 GRUB、内核与 initrd 引用，或读取指定单元主文件中的依赖声明。目标程序不会运行。

## 状态评估

`syst check` 按风险、线索、证据不足、已核对排序。先看失败服务、内核日志、网络与挂载状态，再结合约 1 秒的进程和整盘 I/O 快照判断。默认不主动联网，也不输出进程参数或原始日志。用 `syst check --json` 查看 CPU 和驻留内存各前五名、各盘计数差分结果及失败单元详情。

本机采样页每次查看会重新初筛，前台 observe 在采样结束时附带快照。离线检查读取目标配置与文本日志，虚拟启动只从本次串口记录提取异常线索。

挂载空间或 inode 使用率达到 95% 时提示风险。Linux PSI 的 some avg10 达到 10% 时提示等待线索。阈值用于初筛，缺失指标单独列出。

每种模式自动运行适用的检测 Skill。`syst skills --json` 列出证据来源和支持的模式。评估报告中的 `skills` 区分风险、线索、证据不足和已核对。挂载引用无匹配时先核对原机磁盘是否齐全。

```sh
syst observe --duration 180 --interval 15 --json > live.json
syst assess --target /dev/disk/by-uuid/<根分区UUID>
syst assess --target /mnt/offline-root --json > offline.json
```

确认目标后选择模式。实时和离线诊断先显示风险、线索和证据缺口。按 1 复诊，2 深入探测，3 进入根分区 UUID 一致的修复副本，4 展开证据。返回原目标时会重新诊断。

- 1 实时诊断，仅当前系统可用。每 15 秒一次，内存中保留最近 30 分钟，最多 120 个样本。服务运行时退出界面仍继续，停止或重启服务会清空。未连接服务时仅在本页采样。
- 2 离线诊断，其他 Linux 系统推荐。每次查看都会复核目标并重读证据。当前 Linux 系统也可选，只读配置和日志。
- 3 虚拟化采样，适用于独立、未挂载且只识别到一个 Linux 系统的整盘。选中 ext 根分区后按提示授权。按 1 查看启动阶段和最新采样，0 或 Q 停止并丢弃临时改动。

虚拟启动目前使用 x86_64 BIOS、VirtIO、1 核和 1 GiB 内存。需要 QEMU、qemu-img、setpriv、至少 1.5 GiB 可用内存及救援根分区 3 GiB 空闲。无 KVM 时尝试 TCG。无网卡，不能复现网络依赖。只在可信实验副本上使用。

界面显示 QEMU 进程开销、虚拟磁盘读写和串口启动线索。未配置串口时可能无法判定进度。模拟结果不能证明原机可启动。

`syst observe` 仍是独立的前台定时采样。虚拟机中采样只反映当前客机。

Linux 采样增加每个区间的 OOM 终止、换入换出页数和主缺页增量。CPU 使用相邻计数差，Linux 分列 I/O 等待和虚拟化偷取时间。内存使用率按总量减可用量估算。首末差按首个样本和最后一个样本计算，百分比指标以百分点表示。CPU 或内存达到 90%、I/O 等待达到 20% 时提示高值，连续至少两个区间且累计约 30 秒时提示持续偏高。这些是初始提示阈值，不能单独确定根因。

离线检查读取未挂载 ext 的状态、空闲块和 inode，按当前可见设备核对 fstab。目录模式跳过容量与设备匹配。检查 syslog、messages、kern.log、boot.log 的末尾 64 KiB，ext 单文件超过 8 MiB 时跳过。另查未压缩的 .1 日志。尝试用救援机 journalctl 读取不超过 8 MiB 的 system.journal，版本不兼容时保留缺口。暂不解析压缩轮转日志和 Windows 事件。不同日志可能重复收录同一事件。原机磁盘缺席、日志缺失和时间偏差都会影响判断，启动能力保留为未知。

## 手动修复实验

Linux 上运行 `syst`，选择 **2 专业模式**，再按 **3 故障注入** 进入独立的 demo 副本。按 **5** 注入已备份的 /boot 故障，按 **2 → 1** 找启动内核，按 **3** 选分区修复。交互写入时按 1 确认，0 取消，完成后自动复诊。按 **4** 隔离启动，验证登录提示及实际挂载。

首次使用需按[实验方案](doc/plan.md)准备 demo，并完成一次修复以生成故障备份。普通目标入口禁止注入。

已建立实验副本后，用 `syst repair --case demo` 查看失配行和分区清单。人工核对启动分区后再执行以下命令。把 `<UUID>` 换成该副本的实际值。

```sh
syst repair --case demo --uuid <UUID>
syst repair --case demo --uuid <UUID> --apply
syst repair --case demo --verify
```

第一条只预览。写入前需输入副本名确认，程序会备份配置并回读核对。用 `--rollback --apply` 可恢复修复前的故障配置。[复现实验](doc/plan.md)包含副本准备、故障注入和验证条件。

## 总体架构与后续设计

下图中的原盘修复、Agent 和检索仍在规划。外部资源按[清单](catalog/README.md)单独管理。

[后续实验方案](doc/plan.md) · [架构设计](doc/architecture.md) · [系统总图](doc/architecture.svg) · [Agent 与 RAG 详图](doc/agent-rag.svg)

![系统架构与救援路径](doc/architecture.svg)

## 开发环境

首版使用 x86_64 + openEuler 24.03 LTS SP3，核心用 Python 编写，当前 Skill 仅开放只读检测。先用 VMware 双盘模拟救援盘和目标盘，逐项验证 x86_64 Linux 发行版的兼容性。ARM64 留待后续扩展。

## 仓库导航

| 目录 | 用途 |
|---|---|
| [doc/](doc/README.md) | 设计方案与架构图 |
| [src/](src/README.md) · [src/skills/](src/skills/) | 核心引擎与内置只读检测器 |
| [lab/](lab/README.md) · [tests/](tests/README.md) | 故障复现与测试 |
| [builder/](builder/README.md) · [catalog/](catalog/README.md) | 救援盘构建规划与组件清单，权重和镜像不入库 |
| [scripts/](scripts/README.md) | 实验脚本入口与修复脚本规划 |

[源码许可 · 木兰宽松许可证第 2 版](LICENSE) · 文档许可 CC BY-SA 4.0
