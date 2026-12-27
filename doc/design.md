# SysTraveler（系统旅人）设计文档

> **项目名称**：SysTraveler · 系统旅人（`v3.2.7`）
> **开源协议**：源码采用木兰宽松许可证第 2 版（MulanPSL-2.0），文档采用 CC BY-SA 4.0
> **托管仓库**：<https://github.com/AIE34/SysTraveler>

---

## 一、背景、目标与开发思路

### 1.1 使用场景

SysTraveler 面向无法正常启动的 Linux 系统。工具可从外部救援环境运行，区分救援主机与目标设备，无网络或模型服务时仍可用本地规则和只读探针取证。若需要修改目标，先预览并确认，再核对变更结果。

### 1.2 要解决的核心问题

一台 Linux 主机开机卡在 `Failed to mount boot.mount` 并掉进 `emergency mode` 时，运维人员或普通用户往往只能对着红字终端手动排查：

- 救援系统能看到磁盘，却无法直接观测故障系统当时的运行状态；反过来，救援机本身网络正常、服务正常，也不能推断目标系统能够启动。
- 磁盘在重启后可能发生设备名漂移（本项目实验中 `/dev/sda` 与 `/dev/sdb` 曾在冷启动间对调），硬编码盘符极易误写甚至毁盘。
- 简单确定性配置错误（如 `/etc/fstab` UUID 失配、主机名非法）用规则脚本即可在毫秒级精确修复；但当用户只知道“登录不进去”等模糊症状、且多个服务分支同时可疑时，盲目遍历会耗尽排查预算。

SysTraveler 将自己定位为**可携带、默认只读、断网可用的 Linux 系统诊断与救援工具**：在 `x86_64` openEuler 24.03 LTS SP3 救援环境中运行，统一管理本机运行态、离线磁盘与隔离模拟启动三类证据源，并以**“脚本优先、AI 补位”**为核心原则连接人与系统工具箱。

### 1.3 从“通用 Agent”回归“工具箱编排”的演进过程

项目迭代经历了五个明确阶段，每一次转向均由实际测试结果驱动：

| 阶段 | 版本 | 核心工作与发现 | 引发的设计调整 |
|---|---|---|---|
| 基础感知与隔离 | `v1.0–v1.5` | 完成主机感知、目标发现、后台只读监测服务、实时采样、离线静态评估与 16 项检测 Skill 注册框架 | 严格分离救援机证据、目标离线证据与历史日志，拒绝混用 |
| 可验证修复闭环 | `v1.6–v1.12` | 打通 `/boot` UUID 修复、7 类配置故障独立盲测、工作副本与快照回滚、迁移/重装/空盘安装与统一 `Operation` 注册表 | 故障注入与修复逻辑彻底解耦，修复器只读当前磁盘证据，禁止读注入答案 |
| RAG 与 Agent 盲测 | `v2.0–v2.1` | 接入 BM25 + 向量混合检索、115 张故障卡、16 种只读探针与多轮 Agent。在等预算多分支盲测中发现：完整 Agent 仅 2/12（过早结束）、本地 1.5B 仅 0/12（协议违约），输给纯脚本 7/12 | 放弃“模型全面接管诊断”，改为**规则控流程与安全、模型只在多分支歧义处选编号和主动追问**；v2.1.10 完整 CLI 实测达到 22/24，保留规则命中的全部 9 例 |
| 产品化与通用救援 | `v2.2.x` | 主菜单恢复为「用户模式 / 专业模式 / 系统设置」，集成硬件分级推荐、多提供商 LLM/Embedding 自配置、校验下载、`direct` 真机单文件修复、`[13]` 交互串口终端与依赖环演示 | 移除 `VMware, Inc.` 硬编码，实现真正面向通用离线 Linux 盘（含双系统真机）的受控修复 |
| 跨平台与收口 | `v3.0.0` | 补充 XFS/Btrfs/单盘线性 LVM 只读发现与禁回放挂载、离线挂载引用规划器、八大发行版矩阵与六维度能力自检、`boot_health`、`uefi_lab`、多语言 ASCII 降级、`repair.grub` 与 UEFI 四阶段冷启动验收 | 精简主菜单为「用户模式 / 专业模式 / 系统设置 / 退出」，将能力自检与语言收入系统设置，移除重复的独立沙箱与暂不适配的 Windows 客户端原型 |

**关键设计理念**：*AI 真正应该解决的是工具之间的衔接，以及人与系统之间的信息差。* 模型本身**不具备执行任意 Shell 命令、指定磁盘路径或跳过审批的权限**；即使完全关闭 AI 与网络，SysTraveler 仍是功能完整的确定性救援工具。

### 1.4 技术选型取舍

| 维度 | 备选方案 | 最终选型 | 取舍依据 |
|---|---|---|---|
| 核心实现语言 | Go / Rust / Python | Python 3.11+（`zipapp` 单文件打包） | 零第三方重依赖，openEuler 24.03 自带 Python 3.11.6，便于审计与现场部署 |
| Agent 运行框架 | LangChain / DSH / 自研轻量循环 | 自研轻量状态机（借鉴 DSH 工具回传与 OpenAI Agents SDK 轮次约束） | 体积小、可离线、能从底层强约束工具编号与权限边界 |
| 检索基础设施 | 绑定单一向量库 / 通用 BM25 + 可选向量 | 内置 BM25 + 可选 OpenAI 兼容向量接口 + 按空间隔离的本地向量缓存 | 断网与无密钥时仍可用；兼容任意提供 `/embeddings` 的云端或本地回环服务 |
| 模型接入协议 | 绑定单一云厂商 SDK | 通用 OpenAI 兼容 HTTP/HTTPS 接口（支持阿里云百炼、DeepSeek、硅基流动、智谱、自建服务及本地回环服务） | **不绑定任何特定模型厂商**；测试阶段使用过阿里云百炼与本地 Vulkan `Qwen2.5-1.5B-Instruct`，但可随时切换任意兼容提供商 |
| 隔离试启动 | 直接在宿主挂载并修改 / QEMU | QEMU 只读基础盘 FD + 临时 QCOW2 覆盖层（`nobody` + `setpriv` + `-sandbox`） | 临时写入永不合并回原盘，关闭即释放，无网卡隔离 |
| 交互界面 | Web Dashboard / 纯 CLI | 无底色简洁 CLI（用户模式 / 专业模式 / 系统设置） | 适配救援环境低分辨率字符终端与 SSH 会话 |

---

## 二、总体架构

![SysTraveler 系统架构与救援路径](architecture.svg)

### 2.1 分层设计

```text
┌──────────────────────────────────────────────────────────┐
│ 用户交互层                                                │
│ 主菜单：用户模式 / 专业模式 / 系统设置（CLI + JSON 输出）    │
├──────────────────────────────────────────────────────────┤
│ 智能调度与检索层（可选）                                   │
│ 脚本模式（AI 关闭） | 本地 RAG + 小模型 | 联网 RAG + 商业模型 │
│ 通用 OpenAI 兼容接口（任意云端提供商或本地回环推理/向量）     │
├──────────────────────────────────────────────────────────┤
│ 证据与编排层                                              │
│ syst.evidence/1 → syst.overview/1 → 分层知识卡 → 探针调度   │
│ 多轮只读补查（上限 5 次）→ 分支主动追问 → 本地校验与反证分级  │
├──────────────────────────────────────────────────────────┤
│ 统一能力注册层（50 项：16 个只读检测器 + 34 个显式操作）     │
│ probe.*（只读专项）| repair.*（8 类配置/引导）| simulation/lab.* │
├──────────────────────────────────────────────────────────┤
│ 安全执行与审计层                                          │
│ 身份复核 → 备份/验空 → 显式确认 → 原子替换 → 回读复查/回退   │
│ 文件级备份（direct）/ 整盘校验备份（registered）/ audit.jsonl │
├──────────────────────────────────────────────────────────┤
│ 环境感知与目标访问层                                       │
│ HostContext（硬件/驱动/算力/网络）  TargetContext（盘/分区/OS）│
│ 当前系统 | 离线 ext4/XFS/Btrfs/单盘 LVM/目录 | VM 定位 | QEMU 临时写层 │
└──────────────────────────────────────────────────────────┘
```

### 2.2 两大核心上下文对象

所有检测器与修复 Skill 均通过两个解耦对象判定适用性，从源头杜绝“把救援机状态误当目标状态”：

- **`HostContext`（旅人当前环境）**：CPU 架构/线程/指令集（AVX/AVX2/AVX512）、可用内存、物理/虚拟显卡及驱动与显存、下载目录磁盘余量、系统磁盘工具可用性、网络接口与默认路由、本机回环模型清单。
- **`TargetContext`（被救援目标）**：目标类型（当前盘/离线分区/目录/副本）、设备号与容量、UUID/PARTUUID、文件系统、`os-release` 标识与架构、访问方式（`live` / `offline` / `local_static` / `simulation`）、受保护标记与启动健康度。

### 2.3 主菜单与三大运行方式

启动 `syst` 直接进入三项主菜单，默认关闭 AI（纯脚本安全起点）：

- **`[1] 用户模式`**：面向普通用户，隐去底层设备参数，只说明问题影响并引导确认修复。
- **`[2] 专业模式`**：面向运维人员，按系统盘选目标，提供实时/离线/模拟启动、证据与时间线、故障候选、联合诊断、专项探针、副本与空盘工具。
- **`[3] 系统设置`**：统一收归 AI 开关与部署方式、语言模型提供商配置、向量模型提供商配置、硬件检测与本地模型推荐、网络与 Wi-Fi、依赖校验下载与驱动引导、本地知识库管理、能力自检与终端语言切换。

三种运行方式共用同一套检测与写入限制，差别仅在于是否启用检索和模型辅助选路：

| 运行方式 | 网络与外发边界 | 检索 | 诊断与解释 |
|---|---|---|---|
| **脚本模式（AI 关闭）** | 零模型调用、零外发 | 关闭 | 规则初筛、手选专项探针、确定性修复 |
| **本地 RAG + 小模型** | 严格限制回环地址（`127.0.0.1` / `localhost` / `::1`） | 本地 BM25（可选本地回环向量） | 本地小模型辅助选路与追问，脚本汇总并保留只读建议 |
| **联网 RAG + 商业模型** | 进入会话时单次授权并复验 TLS；口述原文需另行单独授权 | BM25 + 任意 OpenAI 兼容 `/embeddings` | 任意 OpenAI 兼容 `/chat/completions` 辅助选路与综合解释，建议仍须本地校验 |

> **说明**：纯 RAG（无生成模型）不再单开主菜单入口，保留命令行 `--online` / `--baseline` 用于对照实验。

---

## 三、各核心模块设计方案

### 3.1 主机感知与本地模型推荐（`src/host.py`、`src/profiles.py`）

- 采集 `/proc/cpuinfo`、`/proc/meminfo`、`/sys/class/dmi/id`、`/sys/bus/pci/devices`、`/proc/net/route`、`debugfs`/`lsblk`/`findmnt` 可用性。
- 显卡识别显式区分虚拟显卡（如 `VMware SVGA II`）与物理独显；仅在存在物理 AMD（读取 sysfs `mem_info_vram_total`）或 NVIDIA 设备且安装 `nvidia-smi` 时读取只读显存。
- 检查**实际模型下载目录所在分区**的可用空间（避免误报 `tmpfs` `/tmp` 余量），结合架构、AVX2、内存与显存给出 `Q4_K_M` 量化模型分档推荐，明确区分**本项目已实测模型**（`Qwen2.5-1.5B-Instruct`）与**估算待实测档位**。

### 3.2 目标发现与后台监测服务（`src/storage.py`、`src/targets.py`、`src/service.py`）

- 整合 `lsblk`、`debugfs` 与 `os-release`，交叉核对整盘与分区拓扑、UUID、PARTUUID、标签与挂载点；对标识冲突、当前系统盘（`/`、`/var/log/syst`）标记保护。
- 支持整盘、分区、已挂载目录、`VMX`/`VMDK`/`QCOW2`/`VDI`/`VHD(X)`/`RAW` 虚拟磁盘文件定位（虚拟磁盘仅支持定位识别；Windows 分区仅做只读识别）及满足严格全零/512B/≥8 GiB 条件的**待验空盘**识别。
- `syst.service` 以只读方式按 60 秒周期检测设备变化并记录到 `/var/log/syst/events.log`（1 MiB × 3 份轮转），实时采样每 15 秒一次、内存保留 30 分钟（最多 120 样本）；客户端通过 Unix 套接字访问，默认不开机自启。

### 3.3 统一能力注册表（`src/skills/`）

所有检测与操作统一登记在 `REGISTRY` 中，当前共 **50 项能力**：

- **16 个只读检测 Skill**：下表汇总主要检测器及其边界（输出 `risk` / `clue` / `unknown` / `clear` 四态枚举）：

| Skill | 已能判断 | 边界 / 仍需核对 |
|---|---|---|
| `fstab.references` | 行号、挂载点、匹配设备与可选挂载 | 原机拓扑与正确 UUID |
| `ext.capacity` | 未挂载 `ext` 分区空闲块与 inode | 占用来源目录与进程 |
| `host.units` | 失败单元、退出状态及日志特征 | 失败时间与依赖 |
| `host.resources` / `processes` | 主机负载、CPU 增量、驻留内存排名 | 是否持续及业务用途 |
| `host.disks` / `readonly` | 整盘吞吐、平均等待、关键挂载属性 | 虚拟设备层次与只读策略 |
| `host.network` / `kernel` | 接口、路由、DNS 配置、内核警告 | 实际连通性与事件时间 |
| `host.mounts` / `blocked` / `psi` | 本地空间/inode、D 状态任务、10 秒 PSI | 占用来源、阻塞原因与设备 |
| `host.pressure` | 本机资源高值及持续时间 | 进程归属与业务负载 |
| `guest.boot` | 模拟启动阶段、紧急模式、内核崩溃 | 失败单元、引导配置与硬件差异 |

- **34 个显式操作 Operation**：
  - **16 项只读专项探针**（`probe.*`）：覆盖离线单元依赖、挂载与加密映射、GRUB/内核引用、关键配置、历史日志、模拟串口，以及本机网络、接口错包/连接跟踪、存储/RAID/LVM、资源压力、内核告警、包管理锁状态、安全策略开关、启动耗时、单元与进程详查。
  - **8 项通用配置与引导修复**（`repair.*`）：`boot`、`hostname`、`keyboard`、`updates`、`clock`、`logs`、`console`、`grub`，同时声明支持 `copy`、`workspace`、`registered` 与 **`direct`** 四种操作模式。
  - **10 项模拟/实验/维护操作**：`simulation.sample`、`verify.offline`、`experiment.inject`、`snapshot.save`、`snapshot.restore`、`disk.apply`、`disk.publish`、`lab.inject`、`lab.restore`、`lab.verify`。
- 注册时强校验风险级别、批准策略与适用模式，防止写操作被误列为只读探针；`REGISTRY.invoke()` 强制绑定可信上下文对象，拒绝外部反序列化对象或未声明参数。

### 3.4 多模式受控修复引擎（`src/remedies.py`、`src/treatment.py`、`src/repair.py`、`src/labdisk.py`）

- **证据驱动，不依赖注入历史**：`remedies.py` 仅根据当前文件系统配置与同盘分区线索推导最小修改方案；`boot` 修复要求根分区匹配、必需的 `/boot`（`ext4` 36 位 UUID）或 `/boot/efi`（`vfat` 8 位 UUID）引用失配、同盘唯一未被引用的对应分区且确实包含非空 `vmlinuz-*` 内核或 `.efi` 引导文件（`vfat` 分区仅允许只读核验）。
- **无主板厂商硬编码**：`labdisk.py` 不再检查 `sys_vendor == "VMware, Inc."`，分为两条并行安全路径：
  - **通用离线真机路径（`direct` 模式）**：无需提前登记或克隆 1 TB 整盘镜像，支持双系统真机（如 Windows + Ubuntu）。按身份令牌复核未挂载/非只读/非保护/同盘无重复 UUID 的 `ext4`/`XFS`/`Btrfs` 根分区或单盘线性已激活 LV，保存**文件级备份**至 root 私有目录 `/var/lib/syst/repairs/<根 UUID>/`（`0700`）并记录 `audit.jsonl`，专业模式写入前须**输入精确分区路径**（如 `/dev/nvme0n1p5`）确认。
  - **已登记实验盘路径（`registered` / `workspace`）**：保留整盘备份校验、控制器槽位校验、故障注入、撤销注入、快照回滚与整盘覆盖（`publish`）。
- **原子执行与可回退保证**：确认后重新挂载并重算 `Proposal`，若与用户确认的字节不完全一致即中止；写入时同目录建临时文件、`fsync` 后 `os.replace` 替换并同步目录；写后重挂只读回读并重跑规则复查，复查失败仅在当前内容仍等于本次写入内容时才自动回退原文件。

### 3.5 QEMU 隔离启动、内部采样与交互串口终端（`src/simulation.py`、`src/guest.py`、`src/workspace.py`）

- 降权至 `nobody` + `setpriv --no-new-privs --pdeathsig KILL` + `-sandbox on,...` + `RLIMIT_FSIZE=2 GiB`，基础盘以 `read-only=on` 文件描述符传入，临时 QCOW2 写层创建后即解除目录项链接，禁用网卡（`-nic none`）与宿主机图形（`-display none`）。
- **后台采样模式**：通过 QMP `ringbuf-read` 读取串口阶段（内核加载 / systemd / 登录提示 / emergency mode / Kernel panic）与会话令牌校验后的客机内部 CPU/内存/进程/异常服务指标，不可用时退回 QEMU 进程开销并明确区分来源。
- **交互串口终端（`[13] 模拟终端`）**：暂停后台采样后，经 Linux `pty` + `termios` raw 模式透传 QEMU `-serial stdio`，可在 `syst` 内直接登录待测系统排查故障，按 `Ctrl+]` 随时断开或客机 `sudo poweroff` 退出，临时写入自动丢弃并恢复后台采样。未登记的离线盘亦提供临时串口终端入口。
- **多分支服务依赖环演示（`[3] → [8]`）**：仅在模拟工作副本中创建未启用的 `portal.service` 及容器（`containerd.service`）、远程登录（`dropbear.service`，末跳回指形成三服务顺序环）、图形登录（`sddm.service`）三条依赖链并追加一条历史失败日志，用于直观对比脚本与 AI 语义选路；再次选择 `[8]` 可校验后逐字节还原。

### 3.6 分层证据、知识库与混合 RAG（`src/evidence.py`、`src/overview.py`、`src/casebook.py`、`src/kb/`、`src/retrieval.py`、`src/embedding.py`、`src/library.py`）

- **证据统一契约**：`syst.evidence/1` 记录 `source`、`scope`（`check`/`live`/`local_static`/`offline`/`history`/`simulation`）、时间、状态、原因码和 JSON Pointer 引用；`syst.overview/1` 汇总时间线（仅同 `boot_id` 且 5 分钟内做历史关联）与冲突提示。
- **分层故障卡与排查卡**：内置 **115 张故障卡**（通用 37、运行态 12、静态 18、模拟 3、平台特例 11 + 扩充 34），附口述示例、建议补问、分流说明与关联只读探针（114 张关联至少一项探针，配额卡保留人工核对）；先按 `os-release`、架构与模式过滤，再执行检索。**诊断卡与修复指引（`kb/repair.py`）物理分离**，知识卡文本不可授权修复。
- **混合检索与向量缓存**：BM25（中文双字 + 英文术语）与可选向量检索按 `0.45 * 词法相对分 + 0.55 * 向量余弦分` 合并；向量缓存按服务地址、模型名、修订标识、维度和预处理版本命名空间隔离，单条 SHA-256 校验与原子替换。个人卡片存 SQLite，永不上传至在线向量接口。
- **置信度与检索分分离**：仅当前非历史风险或多来源线索才可评为中/高；缺盘与旧标识、历史日志与当前异常一律保留“待核实”。

### 3.7 通用多提供商 LLM 接入、多轮选路与分支追问（`src/preferences.py`、`src/agent.py`、`src/dispatch.py`、`src/investigation.py`、`src/clarify.py`、`src/service_context.py`）

![证据、知识检索与探针调度](agent-rag.svg)

- **厂商无关的 OpenAI 兼容设计**：
  - 语言模型与向量模型独立配置，支持任意兼容 `/chat/completions` 和 `/embeddings` 的 HTTPS 云端服务（内置阿里云百炼、DeepSeek、硅基流动、智谱预设与自定义地址）或本地回环服务（如 `scripts/local_router.mjs` 封装的 `node-llama-cpp`、vLLM、llama-server、Ollama 等）。
  - 仅针对内置或阿里云域名附加专有参数 `enable_thinking: False`，其他提供商发送标准 OpenAI 请求体。
  - **密钥严格隔离**：语言模型密钥（`llm_key`）与向量密钥（`key`）分字段存储于 `0600` 权限私有文件，切换接口自动清除旧密钥，禁止跨端点复用。
- **混合选路与主动追问**：
  - 只读补查预算固定为 **5 次**、总预算 **120 秒**（等待用户追问不计入预算）。
  - 单一候选、唯一异常码或唯一功能类别由规则直接执行；选项在脱敏后完全相同或无额外区分线索时沿用规则顺序；存在语义歧义时才交由模型在候选整数编号中做选择。
  - 发现模型拿不准、相近现象或信息不足时，每轮最多触发 **1 次数字选项追问**（支持回车跳过），回答仅调整检查顺序、不作为故障证据。
  - 离线单一依赖链由本地自动连续读取，遇分支/闭环/预算耗尽停下；所有模型输出均经严格结构化校验，无效响应、超时或争议证据立即回退规则结论并暂停修复计划。
- **隐私脱敏**：向联网模型发送的仅限整数事实编号、受控状态/异常码、相对时间、数值指标、预设服务角色类别与内置卡片摘要；服务名、PID、设备路径、原始配置、日志原文、主机名与个人卡均留在本地。口述原文默认不外传，仅在单次明确同意或 `--share-symptom` 时临时附带于选路请求。

### 3.8 校验下载、驱动引导与维护工具（`src/downloads.py`、`src/net_menu.py`、`src/migrate.py`、`src/installer.py`、`src/blank.py`）

- **按需组件下载（`catalog/sources.json` 与 `src/downloads.py` 双端单测一致性校验）**：
  - 仅固定了官方/实测摘要（SHA-256 / SHA-512）的条目开放直接 HTTPS 下载：强制防降级重定向、先写 `.part`、核对磁盘余量、验摘要后原子落盘、失败/中断自动清理、篡改文件拒绝静默覆盖。
  - 未固定哈希的可选模型仅展示上游仓库说明，绝不伪造哈希或盲下未校验二进制。
  - RPM 工具（`qemu`、`qemu-img`）与网卡固件（`linux-firmware`）走用户确认后的 `dnf install`（禁止传入选项参数或关闭 GPG）。
  - 驱动页区分 VMware 虚拟显卡与物理 GPU，复用 `net_menu.setup_driver` 按本机已有内核模块绑定未识别网卡，不下载来历不明的 `.ko`。
- **迁移、重装与空盘安装**：支持 `ext4` 普通文件导出/校验/隔离恢复、基于已校验 Debian 13.6.0 ISO 的离线安装、以及经全盘验空（512B 扇区、≥8 GiB、全字节为零）+ 输入确认词 + 写后整盘回读校验的空盘安装。

### 3.9 关键代码实现详解

为便于审阅，以下按救援主链路说明核心模块的精确实现约束（均对应当前 `src/` 源码）：

1. **防盘符漂移的目标绑定令牌（`src/simulation.py` → `identity(row)`）**
   对 `["path", "disk", "device", "size", "uuid", "partuuid", "fs", "os"]` 八项属性做排序 JSON 序列化并计算 SHA-256 令牌。提权子进程（`syst --virtual-session`、`syst lab repair`）**不接受外部传入裸设备路径**，而是重新扫描 `discover(inventory())` 并要求令牌唯一命中；一旦冷启动盘符对调或分区变化即中止执行。
2. **启动期 Skill 契约校验与隔离分派（`src/skills/core.py` → `Registry`）**
   `Registry.__init__()` 在模块加载时强校验每个 `Operation` 的 `modes <= OP_MODES`（含 `host`/`copy`/`workspace`/`registered`/`direct` 与只读探针模式）、风险等级与批准策略、`action == "publish"` 绑定 `overwrite` 等不变量；`REGISTRY.invoke()` 强制比对 `context.mode == mode`，防止跨模式误调用或外部伪造参数。
3. **写前重算、原子替换与条件回退（`src/treatment.py` → `execute()`、`src/repair.py` → `atomic()`）**
   确认后立即调用 `recheck()` 与 `evaluate()` 重新生成 `Proposal`，要求与用户确认的 `before/after` 字节完全相等；随后先以 `<sha256>.before` 落盘备份并回读校验，再在目标同目录 `mkstemp` → `fchown/copystat` → `fsync` → `os.replace` 原子替换并 `fsync` 父目录。写后重挂只读回读并重跑规则复查；若失败，**仅当磁盘内容仍等于 `item.after` 时**才原子恢复 `item.before`，避免覆盖并发修改。
4. **去硬编码的通用真机修复（`src/labdisk.py` → `direct_target()` / `direct_folder()` / `direct_repair()`）**
   `registration()` 已移除 `sys_vendor == "VMware, Inc."` 限制。对于未登记的离线 Linux 盘（含双系统真机），`direct_target()` 复核未挂载、非只读、非受保护、同盘无重复 UUID 的 `ext4`/`XFS`/`Btrfs` 根分区或单盘线性已激活 LV；`direct_folder()` 校验 `/var/lib/syst/repairs/<根 UUID>/` 为 root 私有非符号链接目录（`0700`）；专业模式 `treatment.confirm(..., confirm_path=root["path"])` 要求输入精确分区路径确认写入。
5. **QEMU 降权隔离与交互串口终端（`src/simulation.py` → `console_command()` / `console()`）**
   基础盘以只读文件描述符传入 `-blockdev driver=raw,read-only=on`，上层挂载即创建即 `unlink` 的临时 `qcow2` 写层，搭配 `setpriv --no-new-privs --pdeathsig KILL`、`nobody` 用户、`-sandbox on,...`、`RLIMIT_FSIZE=2 GiB` 与 `-nic none`。`console()` 通过 `pty.openpty()` 与 `termios` raw 模式透传 `-serial stdio`，循环 `select` 拦截 `Ctrl+]`（`0x1d`）立即断开并在 `finally` 中恢复宿主机终端状态与回收 QEMU 进程。
6. **回环隔离、密钥绑定与歧义选路（`src/preferences.py`、`src/agent.py`、`src/dispatch.py`）**
   - `is_loopback_http()` 强制本地模型与本地向量仅允许 `http://127.0.0.1|localhost|::1` 且无凭据/查询串；`llm_key_for()` 在自定义 `llm_url` 时绝不复用向量密钥或环境变量。
   - `agent._complete()` 仅对内置或 `.aliyuncs.com` 域名附加 `enable_thinking: False`，其余服务使用标准 OpenAI 请求体。
   - `Selector.__call__()` 按 `parent_evidence` → `matches_symptom` → `failures` → `focused` 缩窄候选，唯一线索或完全无法区分的兄弟节点直接交由规则处理，仅在有语义歧义时调用模型并返回受限整数编号；`clarify.trigger()` 在模型主动请求或出现 `OVERLAPS`（如远程登录 vs 图形登录）且线索不足时发起单次数字选项追问。
   - `workspace_plan()` 与 `interactive()` 保持一致，进入联合诊断前先运行 `interview()` 并单独征求联网口述共享授权。
7. **防降级校验下载（`src/downloads.py` → `_HttpsOnlyRedirect` / `download_file()`）**
   下载仅允许固定了 `sha256`/`sha512` 摘要的条目；自定义重定向处理器拒绝任何非 `https://` 跳转或带凭据 URL；流式写入同目录 `.part` 临时文件，增量计算摘要并通过后才原子 `replace`，异常或中断即清理临时文件，已有但摘要不符的文件拒绝静默覆盖。

### 3.10 存储与快照校验机制

- **工作盘与快照隔离**：模拟工作盘位于 `/var/lib/syst/lab-target/simulation/disk.raw`，命名副本位于 `saved/`；退出默认清理临时工作盘和本轮快照，保留原盘恢复备份与审计记录。
- **整盘快照空间与校验**：保存要求可用空间 ≥ 整盘逻辑容量 + 512 MiB；回滚要求 ≥ 2 × 整盘容量 + 512 MiB（暂存校验副本 + 自动备份回滚前状态），全程比对大小与 SHA-256，校验或备份失败立即中止替换。
- **覆盖原盘保护**：仅限已登记测试盘，复核整盘摘要与复制基线一致、静态风险清空、输入指定确认词后才写入，并整盘回读核对。

### 通用包与跨平台边界

CI 构建一份 Python zipapp，再由各平台校验同一份归档并启动。`card_io.py` 校验个人卡字段、预览冲突，使用单个 SQLite 事务写入。`boot_inventory.py` 只查询目录元数据。`boot_health.py` 对 Linux 内核、救援镜像、GRUB 和 BLS 做静态配对，保留未核实的引用。详见[运行示例](usage.md#通用包与离线检查)。

### 3.11 3.0.0 扩展模块

> 以下为 `v3.0.0`新增与精简后的模块说明。

- **多文件系统与单盘 LVM（`src/linuxfs.py`）**：只读发现 XFS、Btrfs（含默认根子卷与 `@`）及单盘线性已激活 LVM LV，挂载强制 `nodev,nosuid,noexec` 与禁回放标志（`ext*: noload`、`xfs: norecovery`、`btrfs: nologreplay`）；扫描阶段禁止 LVM 激活或写入，多根子卷、多设备 Btrfs、脏日志及未激活/复杂 LVM 一律拒绝直接写入。
- **离线挂载引用规划器（`src/mount_plan.py`）**：为 `root`/`swap`/`data`/`boot`/`efi` 生成最小 `fstab` 修改，仅在同盘唯一分区且具备 `trusted: true` 的独立绑定证据（摘要与目标身份核对通过）时输出 `syst.mount_plan/1` 方案；缺证、跨盘、冲突或受保护目标一律拒绝猜测。已接入 `syst mount-plan [--input FILE]`（亦可独立执行 `python3 src/mount_plan.py [--input FILE]`）。
- **跨发行版兼容矩阵、能力自检与引导诊断（`src/platform_matrix.py`、`src/capabilities.py`、`src/boot_health.py`）**：覆盖 Ubuntu、Debian、openEuler、Rocky、RHEL、Fedora、Arch、openSUSE 八大发行版；六维度模型严格区分目标与救援机证据且绝不报告授权；`boot_health.py` 只读配对内核/initramfs/GRUB 与模块目录。
- **UEFI OVMF 独立变量副本启动封装（`src/uefi_lab.py`）**：使用只读 OVMF 代码与独立变量副本，按 `BootEvidence` 严格区分进程存活、登录提示与实际挂载证据。此前试作的独立 `sandbox_lab` 原型因与现有专业模式独立副本功能重复已移除。
- Windows 与 macOS 目标目录检查由 `boot_inventory.py` 单独处理，不进入 Linux 写入修复流程。
- **终端多语言与保守 ASCII 降级（`src/i18n.py`、`src/translations.py`）**：支持 `--lang auto|zh|en|ascii` 与系统设置中的 `[9] 语言 / Language`；Linux 控制台或非 UTF-8 终端自动降级为纯 ASCII 并禁用色码，仅包装人类可读终端输出，绝不污染机器 JSON、路径、命令或确认令牌。
- **跨发行版双表分离回归矩阵（`scripts/compat_matrix.py`）**：输出 `syst.compat.matrix/2`，强制拆分合成模拟表（`tables.synthetic`）与用户提供只读镜像表（`tables.image_qemu`）。

---

## 四、实现重点、安全边界与创新点

1. **脚本与 AI 职责严格分层（核心创新）**：确定性检查、停止条件、安全复核与执行始终由脚本掌握；模型仅在脱敏编号空间内做语义选路、分支追问与假设解释，即使模型完全失效也无缝退回确定性流程。
2. **故障注入与盲测修复彻底分离**：所有修复方案由当前磁盘证据独立推导；已验证的 `direct` 真机单文件修复同时兼容双系统笔记本与实验盘，摆脱硬件厂商硬编码。
3. **跨来源证据隔离与可证伪分级**：历史日志、离线配置、本机实时指标与模拟启动分别标注作用域；未知与未检查不得充当反证；配置回读通过与隔离启动通过分开记录。
4. **厂商无关与本地/离线可用**：无特定云厂商绑定，支持任意 OpenAI 兼容服务及回环小模型；断网无模型下仍具备完整救援闭环。
5. **最小权限与可回退执行**：QEMU 无网卡降权运行、文件级/整盘级备份校验、方案二次确认、原子写入、失败回退与全链路 `audit.jsonl`。

---

## 五、典型正确性问题与工程解决

以下汇总开发与实机部署中实际遇到的九类正确性问题、根因及机制级修复（均对应仓库源码、单测或真实部署记录）：

### 5.1 冷启动盘符漂移导致误写风险
- **现象**：VMware 救援机冷启动后，Ubuntu 测试盘与 openEuler 系统盘的设备名曾在 `/dev/sda` 与 `/dev/sdb` 间对调，按设备名传参存在误写风险。
- **根因**：Linux 块设备枚举顺序依赖控制器扫描时序，不能跨重启或跨进程充当目标身份。
- **解决**：`src/simulation.py` 的 `identity(row)` 对 `path/disk/device/size/uuid/partuuid/fs/os` 八项属性序列化并计算 SHA-256 令牌；提权子进程拒绝裸设备路径，重新扫描并要求令牌唯一命中，任何变化即中止。

### 5.2 完整 Agent 在多分支盲测中输给纯脚本（2/12 与 0/12 vs 7/12）
- **现象**：`v2.1.4`（`64a2ccf`）在种子 `741632` 等预算（最多 5 次读取、6 轮请求）12 例分支盲测中，纯脚本命中 `7/12`，云端 `qwen-plus` 完整 Agent 仅 `2/12`（10 例仍有预算却提前结束），本地 `Qwen2.5-1.5B-Instruct` 完整 Agent `0/12`。
- **根因**：将“何时停止、调哪个工具、如何给结论”全部交给模型时，强模型易过早收敛放弃分支，弱模型则破坏输出契约。
- **解决**：停止条件、证据核对与写入校验全部收归脚本，模型只在脱敏编号内选探针并在歧义时触发受限追问。改为仅选探针后本地 1.5B 升至 `7/12`；经 `v2.1.10`（`178e6a6`）引入规则保留与口述关联后，两组共 24 例完整 CLI 合成取证达 `22/24`（保留规则全部 9 例、净增 13 例、0 回退）。

### 5.3 历史报错与未检查证据被误作反证
- **现象**：早期容易将历史 `fd0` I/O 日志、未读取的依赖项或无关分支的失败混入当前结论，误判“已排除故障”或触发错误修复。
- **根因**：缺乏证据作用域约束与反证有效性边界。
- **解决**：`v2.1.2`（`ac498d6`）强化 `syst.evidence/1` 的 `scope` 隔离与跨项反证核对：未知与缺证不得充当反证，单链末端指向网络仅反驳“该链存在闭环”，不外推其他分支；单测覆盖非法引用、未知证据、跨项反证与整套修复拦截。

### 5.4 线性依赖链重复请求大模型
- **现象**：对于 `A → B → C` 无分支单链，每次读完单元仍请求模型选择下一个文件，增加无意义往返与时延。
- **根因**：调度器未区分“存在多分支竞争”与“唯一后继的确定性追踪”。
- **解决**：`v2.1.3`（`04f9e14`）在无分支且仅剩唯一未读依赖时由本地自动沿链追查，遇分支、闭环、缺文件或预算耗尽才交还调度。在同一批输入离线回放（固定选首个可用工具）中，补查次数同为 `30`，模拟模型请求由 **`43` 次降至 `22` 次**。

### 5.5 本地小模型输出格式违约
- **现象**：`v2.1.4` 主测抽查发现，本地 `Qwen2.5-1.5B-Instruct (Q4_K_M)` 在 12 例中全部首轮校验失败，将探针请求与最终答复混在一段输出中。
- **根因**：仅靠提示词无法让小参数量化模型稳定遵循严格 JSON 格式。
- **解决**：`scripts/local_router.mjs` 通过 `node-llama-cpp` 的 `createGrammarForJsonSchema()` 强约束输出为 `{"probe": <enum>, "clarify"?: <boolean>}`（`additionalProperties: false`、`temperature: 0`、`maxTokens: 40`），每请求新建并销毁 `session`/`sequence`；发生超时或异常时无缝回退规则顺序。

### 5.6 `VMware, Inc.` 硬编码阻断物理真机救援
- **现象**：早期 `src/labdisk.py` `registration()` 硬编码要求 `sys_vendor == "VMware, Inc."`，且修复前必须克隆登记整盘备份，物理双系统笔记本无法使用。
- **根因**：将实验环境防误写条件写成了产品逻辑前提。
- **解决**：`v2.2.1`（`41e9cc6`）移除厂商检查，新增与 `registered` 并行的 `direct` 通用离线单文件修复模式（同时在 `src/skills/core.py` 的 `OP_MODES` 登记契约）：按身份令牌、未挂载、非只读、非受保护与同盘无重复 UUID 复核 `ext4` 根分区，改用文件级备份（`/var/lib/syst/repairs/<根 UUID>/`，`0700`）+ `audit.jsonl` + 精确分区路径确认写入。

### 5.7 `/tmp` 误报 `tmpfs` 空间影响本地模型推荐
- **现象**：`v2.2.0` 部署至 openEuler 救援机后，在 `/tmp` 下查看硬件检测仅显示 `1.8 GiB` 可用空间，误报磁盘余量不足。
- **根因**：原探测逻辑读取当前工作目录（`tmpfs`），未指向实际下载落盘分区。
- **解决**：`src/profiles.py` 新增 `_model_disk_target()`，沿 `downloads.default_dir({"category": "model"})` 向上查找最近存在的挂载祖先目录再调用 `shutil.disk_usage()`；部署复测正确报告 `18.1 GiB 可用（/home/traveler/.local/share/syst/downloads/model）`。

### 5.8 客机 `var/log/syslog` 非 root 属主被校验误拒
- **现象**：Ubuntu 离线盘上的 `/var/log/syslog` 属主为客机 `syslog:adm`，复用仅允许 root 属主的 `private_file()` 会阻断 `[8]` 依赖环演示注入与还原。
- **根因**：混淆了“宿主机敏感配置目录（必须 root 私有）”与“待测客机常规日志文件”。
- **解决**：`src/workspace.py` 新增 `_guest_log()`，校验 `var/log` 为非符号链接目录、`syslog` 为单硬链接普通文件（`S_ISREG`、`st_nlink == 1`）且不超过 `16 MiB`，放宽属主限制的同时保留防链接与超大文件保护。

### 5.9 模拟工作区 `[12] 联合诊断` 漏接主动追问与口述共享
- **现象**：用户在 VMware 模拟工作区实测多分支依赖环时，发现 `[12]` 未提示输入故障现象，也未触发分支主动追问。
- **根因**：`src/agent.py` `workspace_plan()` 直接调用 `investigate()`，遗漏了专业模式 `[7]` 已接入的 `interview()`、`share` 单次授权与 `interactive=True`。
- **解决**：`v2.2.1`（`41e9cc6`）将 `workspace_plan()` 与 `interactive()` 对齐并补充单测回归；在含 `fd0` 历史日志的依赖环模拟用例中已验证触发 3 项数字追问，并在 4 次读取内定位 `cycle_length=3`。

---

## 六、功能测试、性能测试与同类项目对比

> **数据诚信声明**：以下均摘自仓库真实测试与历史日志。标注“测试环境使用阿里云百炼”仅代表该次实测所选用的 OpenAI 兼容端点，不代表架构绑定该厂商。

### 6.1 功能与回归验证摘要

| 测试项 | 验证环境与方法 | 结果 |
|---|---|---|
| 单元测试回归（`v3.0.0`） | Windows，`python -B -m unittest discover -s tests` | **631 / 631 通过**（跳过 1 项 Windows 符号链接测试；含模拟设备与临时镜像） |
| Ubuntu Live 隔离冒烟（`v3.0.0`） | 断网 VMware Ubuntu Server 24.04.5 Live 临时介质 | **13 / 13 通过**（XFS、Btrfs `@`、单盘线性 LVM、EFI 修复与 Linux 符号链接测试） |
| UEFI 四阶段冷启动闭环（`v3.0.0`） | 新建 1 GiB 独立虚拟盘（`C707-7421` → `C707-7420`） | `factory → broken → rescue → repaired` 全流程通过（`findmnt`/`blkid` 双重核验） |
| 跨发行版合成回归矩阵（`v3.0.0`） | `python -B scripts/compat_matrix.py` | 合成样本识别 **7 / 7**、自动修复 **6 / 6**、误修改 **0**；真实镜像表 `0 / 0`（未挂载镜像） |
| 本地可复现构建校验（`v3.0.0`） | `python -B scripts/package_local.py --build --verify --json` | **7 / 7 通过**（含清单、源码字节一致性、ZIP、版本、ASCII 帮助、`mount-plan` 与文档链接） |
| Skill 目录与文档链接（`v3.0.0`） | `syst skills --json` + 相对路径扫描 | **50 项能力**正常返回（`16` 检测 + `34` 操作，含 `repair.grub` 与 `direct` 模式），Markdown **0 断链** |
| 检测与检索回放 | 仓外 14 组开发样例重放（`replay.py`） | **14 / 14 通过**（无模型评估） |
| openEuler 救援机部署与硬件推荐（`v2.2.1`） | VMware openEuler 24.03 LTS SP3，2 vCPU，约 3.2 GiB 可用内存 | 服务 `active`；正确识别 `avx/avx2/avx512f`、`VMware SVGA II` 虚拟显卡及下载目录 18.1 GiB 余量，推荐已实测的 `Qwen2.5-1.5B-Instruct`；Ubuntu `/dev/sda1` 无演示单元冲突 |
| 独立副本 `/boot` 修复与启动验证（`v2.2.0`） | Ubuntu 24.04.5 10 GiB 独立副本 | 随机错误 UUID 精准定位至 `fstab` 第 2 行，预览只改一行、备份写回一致；QEMU 临时层出现串口登录提示且 `/boot` ext4 UUID 与分区表一致 |
| 本地量化小模型试推理（`v2.2.0`） | Windows，Vulkan，`Qwen2.5-1.5B-Instruct (Q4_K_M)` | 清单校验与合成选路试推理通过；救援机未部署权重 |

### 6.2 检查开销对照（`v2.2.0` 实测）

在 openEuler 24.03 LTS SP3（Python 3.11.6、util-linux 2.39.1）运行 `tests/compare_cli.py /usr/local/bin/syst`，目标为含随机 UUID `fstab` 的新建临时目录，预热 1 次后交替测量 10 次墙钟时间（含进程启动与输出，不含联网与修复）：

| 检查命令 | 最短 / 中位 / 最长（ms） | 行为与结果 |
|---|---:|---|
| `findmnt --verify --tab-file` | 2.4 / 2.5 / 3.5 | 直接报缺源并返回 1 |
| `syst assess --baseline --json` | 175.5 / 193.0 / 213.4 | 识别 `/boot`，因缺目标设备清单保留未知 |
| `syst assess --json`（本地默认配置） | 195.5 / 206.3 / 265.5 | 保留未知，未命中误报候选 |

单项挂载校验显然是 `findmnt` 更快；`syst` 额外完成目标发现、全套检测器执行与结构化报告序列化。

### 6.3 语义选路与分支追问对照（`v2.1.10 / v2.1.11` 实测）

每例固定最多 **5 次**只读探测，必须实际读取到闭环才计为命中。样本为两批各 12 例人工构造的多分支服务依赖场景（测试时选用的在线兼容接口为阿里云百炼 `qwen-plus`）：

| 对照条件 | 原组（12 例） | 追加组（12 例） | 合计命中 | 相对规则 |
|---|---:|---:|---:|---|
| 纯规则选路 | 4 / 12 | 5 / 12 | **9 / 24（37.5%）** | 基线 |
| 在线模型（隐藏口述） | 4 / 12 | 未测 | — | 无口述时无新增命中 |
| 在线模型（允许读口述） | 11 / 12 | 11 / 12 | **22 / 24（91.7%）** | **+13 例，0 回退** |

在 `v2.1.11` 开启分支主动追问且**全部跳过**时，24 例严格命中 19 例、未确定 3 例、最终解释回退 2 例；对原两例漏检单独提供正确模拟补答后，均在 4 次读取内定位闭环（该补答对照不计入跳过总分）。完整数据见 [tests/README.md](../tests/README.md) 与 [doc/evaluation.md](evaluation.md)。

### 6.4 与同类项目对比分析

| 对比维度 | SystemRescue | Rescuezilla | witty-diagnosis-agent（社区） | SysTraveler（本项目） |
|---|---|---|---|---|
| 典型定位 | 通用救援 Live 工具集 | 图形化磁盘克隆与备份恢复 | 运维诊断 Skill + Agent（偏在线主机） | 离线/在线通用 Linux 诊断与受控修复 |
| 无 AI / 断网可用性 | 完全可用 | 完全可用 | 依赖大模型/服务配置 | **完全可用**（AI 关闭即纯脚本） |
| 目标与救援证据分离 | 由操作者人工区分 | 面向整盘镜像 | 主要面向运行态 | **代码级双上下文与作用域隔离** |
| 自然语言补问与语义选路 | 无 | 无 | 有 Agent 规划 | **规则控预算 + 歧义处受限选路与追问** |
| 任意模型提供商切换 | 不适用 | 不适用 | 按配置适配 | **OpenAI 兼容双模型独立配置 + 回环隔离** |
| 修复前备份、复查与隔离验证 | 提供底层工具手工操作 | 整盘镜像级 | 审批与修复脚本 | **单文件原子备份/回退 + 内置 QEMU 临时写层与串口终端** |
| 跨发行版/多架构成熟度 | 高 | 高 | 面向 openEuler 生态 | 初级（当前仅验证 `x86_64` openEuler/Ubuntu/Debian） |

> 说明：SystemRescue 与 Rescuezilla 依据官方公开文档整理，`witty-diagnosis-agent` 依据公开仓库 README 整理，未在同机做速度或成功率横向实测；实测性能对照仅覆盖 `findmnt`。

---

## 七、构建、部署与测试示例

### 7.1 构建与安装（openEuler 24.03 LTS SP3）

环境要求：`x86_64` Linux、Python 3.11+、`systemd`、`util-linux`、`e2fsprogs`（`debugfs`）；模拟启动与安装另需 `qemu`/`qemu-img`、`setpriv` 及至少 1.5 GiB 可用内存。

```sh
python3 -B -m unittest discover -s tests
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
sudo install -m 0755 dist/syst /usr/local/bin/syst.next
sudo mv -f /usr/local/bin/syst.next /usr/local/bin/syst
sudo install -m 0644 packaging/syst.service /etc/systemd/system/syst.service
sudo systemctl daemon-reload
syst --version
syst start
```

### 7.2 两种验证流程

1. **虚拟机联网验证（对照规则与模型选路）**：
   - 在模拟工作区读取演示副本 → `[3] → [2]` 注入主机名故障 → `[13] 模拟终端` 登录检查 `hostname` → `Ctrl+]` 返回 → `[4]` 或 `[12]` 修复 → `[13]` 复核。
   - `[3] → [8]` 注入多分支服务依赖环 → 联网 `[12]` 联合诊断输入模糊现象“登录不进去”，展示主动追问、选路差异与 4 次查环（对比纯脚本盲查）。
2. **真机离线流程（仅用脚本）**：
   - 在带独立 `ext4` `/boot` 分区的 Linux 笔记本上备份 `/etc/fstab` 后改错 `/boot` UUID，开机进入 `emergency mode`；插入救援盘启动 `syst`（脚本模式），选目标盘 → `[4] 故障修复` → 输入精确分区路径确认写入 → 关机拔盘验证正常启动。
3. **UEFI 与 GRUB 隔离验收（`v3.0.0`）**：
   - 使用 `scripts/efi_coldboot.py --prepare` 在新建 1 GiB 独立虚拟盘上按 `factory → broken → rescue → repaired` 四阶段冷启动验收 `/boot/efi`（`vfat`）UUID 失配修复；单根分区 `grub.cfg` `root=UUID=` 失配可由 `repair.grub` 最小化恢复。

---

## 八、第三方来源、依赖与开源许可披露

| 来源 / 组件 | 用途 | 许可 / 声明 |
|---|---|---|
| 本项目自研源码 | 核心引擎、CLI、Skill 注册表、适配器与测试 | 木兰宽松许可证第 2 版（MulanPSL-2.0），见 [LICENSE](../LICENSE) |
| 本项目文档 | 设计、手册、架构图与说明 | CC BY-SA 4.0 |
| [Prometheus Operator Runbooks](https://github.com/prometheus-operator/runbooks) | 8 项节点排障主题参考（重写为自编卡，未复制告警表达式） | Apache-2.0，对照表见 [catalog/README.md](../catalog/README.md) |
| [node_exporter](https://github.com/prometheus/node_exporter) / [Ansible service_facts](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/service_facts_module.html) | 本机分项采集思路参考 | Apache-2.0 / GPL-3.0（仅借鉴思路，未引入源码） |
| [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/architecture.md) / [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/running_agents/) | 工具结果回传与轮次限制架构参考 | 未引入第三方 Agent 框架依赖 |
| openEuler 24.03 LTS SP3 / Ubuntu 24.04.5 / Debian 13.6.0 / QEMU 8.2.0 | 运行、测试与隔离启动环境，均不随仓分发 | 适用各上游发行版许可；校验摘要见 [sources.json](../catalog/sources.json) |
| Qwen GGUF 模型 / `node-llama-cpp@3.22.4` | 可选本地小模型推理（仓外按需部署，不随仓分发） | Apache-2.0 / MIT |

仓库中不包含任何系统镜像、模型权重、第三方二进制、个人文件或 API 密钥。

---

## 九、当前局限与后续演进

- **架构与系统支持**　通用包与救援环境分别验证。Windows、macOS、Linux x64 / ARM64 运行基础检查，完整救援依赖 Linux 工具。ARM64 隔离启动、Windows / macOS 写入修复、复杂 LVM 和多设备 Btrfs 仍待验证。
- **离线日志与诊断深度**：openEuler `systemd 255`（`-ZSTD`）无法直接解析部分 Ubuntu 压缩 `system.journal`，目前仍主要依赖文本日志；单元静态依赖分析尚未展开 drop-in、别名与屏蔽链接。
- **真机与评测完善**：后续应补充真实物理机多发行版与 UEFI 裸机修复实测、独立来源的留出语义故障集，以及更大规模的本地量化模型（如 `Qwen3-4B-Instruct-2507`）端到端对比数据。
