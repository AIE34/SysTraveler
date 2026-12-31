# <img src="doc/brand/avatar.png" alt="" width="42" align="absmiddle"> SysTraveler · 系统旅人

> **项目名称**：SysTraveler（系统旅人） · `v3.14.3`
>
> **适用故障**：针对 `x86_64` Linux 无法开机（如 `fstab` UUID 失配掉入 `emergency mode`、`grub.cfg` `root=UUID=` 失配停在 `(initramfs)`、引导配对异常）、服务多分支依赖冲突、离线配置错配等故障。
>
> **适用环境**：核心救援端运行于 `x86_64` openEuler 24.03 LTS SP3 等兼容 Linux 环境（Python 3.11+、`systemd`、`util-linux`、`e2fsprogs`）；断网无大模型即可完成确定性诊断与受控修复，联网或部署本地小模型后补充混合 RAG 与受限选路/追问。Windows、macOS 和 ARM64 可用通用包进行基础自检和知识卡管理。Windows 和 macOS 目标修复尚未开放。
>
> **结果边界**：默认只读、证据按本机/离线/历史/模拟严格隔离；涉及历史实测的数据均明确标注对应版本边界（`v2.2.0` / `v2.2.1` / `v2.1.10` / `v2.1.11`）。
>
> **版本里程碑**：`v0.1.0` 仓库骨架 → `v1.0.2` 主机感知 → `v1.4.0` QEMU 隔离启动 → `v1.5.0` Skill 框架 → `v1.6.0` `/boot` 修复闭环 → `v1.9.0` 统一注册表 → `v1.12.0` 空盘安装 → `v2.0.0` 混合检索 → `v2.1.10` 混合选路 → `v2.1.11` 主动追问 → `v2.2.0` 设置与下载重构 → `v2.2.1` `direct` 修复与串口终端，并完善设计文档 → `v3.0.0` 多文件系统诊断 → `v3.1.0` 个人知识卡交换 → `v3.2.0` Windows 与 macOS 启动文件检查

[设计文档](doc/design.md)　[使用手册](doc/usage.md)　[实测与对比](doc/evaluation.md)　[更新日志](CHANGELOG.md)　[维护计划](doc/roadmap.md)

**当前版本** `v3.14.3` · [报告查卡](doc/usage.md#从离线日志报告查卡) · [修复证据对比](doc/usage.md#修复证据对比) · [FAT32 演练](doc/usage.md#fat32-实验卷演练) · [启动文件恢复演练](doc/usage.md#启动文件恢复演练) · [生成规则](doc/usage.md#从报告生成个人规则) · [批量规则](doc/usage.md#批量核对个人规则) · [自定义报告规则](doc/usage.md#自定义报告规则) · [脚本清单预览](doc/usage.md#预览个人脚本清单) · [版本索引](doc/versions.md) · [个人卡导入导出](doc/usage.md#管理本地诊断卡)

## 完成情况

针对 Linux 主机无法开机（如 `fstab` UUID 失配掉入 `emergency mode`）或服务多分支异常，工具按“选盘 → 取证 → 定位 → 确认修复 → 独立验证”执行闭环，并严格区分本机运行态、离线目标盘与模拟启动三类证据。

| 能力模块 | 当前状态 | 关键实现与边界 |
|---|---|---|
| 主机感知与目标发现 | 已完成 | CPU/AVX/内存/显卡（区分虚拟与物理 GPU）/下载目录余量探测；整盘、分区、VM 文件定位与待验空盘识别 |
| 只读监测与证据分层 | 已完成 | `syst.service` 60 秒轮巡 + 15 秒实时采样；`syst.evidence/1` 与 `syst.overview/1` 分离本机/离线/历史/模拟作用域 |
| 统一能力注册表 | 已完成 | `16` 个只读检测 Skill + `34` 个显式操作（专项探针、`8` 类配置/引导修复、模拟/实验维护） |
| 通用受控修复与回退 | 已完成 | 证据独立推导（不读注入答案）；支持 `registered` 整盘校验与 `direct` 离线单文件备份修复；原子替换与条件回退 |
| 多文件系统与挂载规划 | 已实现 | 新增 XFS、Btrfs（含子卷/`@`）、单盘线性已激活 LVM 的只读发现与禁回放挂载；离线挂载引用规划器 `src/mount_plan.py`（已接入 `syst mount-plan`，要求可信绑定证据） |
| QEMU 隔离验证与终端 | 已完成 | 降权只读基础盘 + 临时 QCOW2 写层（无网卡、退出丢弃）；`[13]` `pty` 交互串口终端与 `[8]` 依赖环演示；新增 `uefi_lab.py`（OVMF 独立变量副本启动封装）；独立 `sandbox_lab` 已移除，统一走专业模式独立副本流程 |
| 跨发行版自检与兼容矩阵 | 已实现 | 17 个发行版的只读探测（含 Alpine 样本）、六维度能力自检（`syst capabilities`）、离线引导配对诊断 `boot_health.py` 与双表分离回归脚本 `scripts/compat_matrix.py` |
| Windows / macOS | 部分支持 | 通用包提供基础自检、个人卡管理和已挂载目录检查。尚未支持目标系统写入修复 |
| 多语言与 ASCII 降级 | 已实现 | 新增 `--lang`（`auto`/`zh`/`en`/`ascii`）与系统设置内语言切换；Linux 虚拟控制台保守降级纯 ASCII，不改动 JSON、路径与确认令牌 |
| 混合 RAG 与受限选路 | 已完成 | 内置故障卡（与修复指引物理分离）；BM25 + 可选向量缓存；规则控停止与安全，模型仅在歧义处选编号与追问 |
| 多提供商与校验下载 | 已完成 | 通用 OpenAI 兼容 LLM / Embedding 独立配置与密钥隔离；本地严格回环；组件验摘要/`dnf` 验签 |
| 迁移、重装与空盘安装 | 已完成 | `ext4` 普通文件导出/校验恢复、Debian 13.6.0 离线重装、严格验空（全零/512B/≥8 GiB）与写后整盘回读 |

### 验证摘要

| 验证项 | 版本与环境 | 结果 |
|---|---|---|
| 单元测试回归 | `v3.2.7`，Windows，`python -B -m unittest discover -s tests` | 共 653 项，652 项通过，1 项跳过 |
| Ubuntu Live 隔离冒烟 | `v3.0.0`，断网 VMware Ubuntu Server 24.04.5 Live 临时介质 | **13 / 13 通过**（含 XFS、Btrfs `@`、单盘线性 LVM、EFI 修复与 Linux 符号链接测试） |
| UEFI 四阶段冷启动闭环 | `v3.0.0`，新建 1 GiB 独立虚拟盘（`C707-7421` → `C707-7420`） | `factory → broken → rescue → repaired` 全流程通过 |
| 检测与检索回放 | `v2.2.1`，仓外 `14` 组开发样例（无模型） | **14 / 14 通过** |
| `/boot` UUID 修复闭环 | `v2.2.0`，openEuler 救援机 + Ubuntu 24.04.5 10 GiB 独立副本 | 精准定位并仅改 `fstab` 第 2 行，QEMU 串口确认登录提示与挂载 |
| 语义选路与追问对照 | `v2.1.10 / v2.1.11`，`24` 例人工多分支依赖（5 次读取上限） | 纯规则 **9/24** → 在线混合（读口述）**22/24**（`+13`，0 回退） |
| 单项挂载校验时延 | `v2.2.0`，openEuler，`tests/compare_cli.py`（10 次中位） | `findmnt` 2.5 ms；`syst assess --baseline` 193.0 ms（含全套扫描） |
| 本地量化小模型试推理 | `v2.2.0`，Windows Vulkan，`Qwen2.5-1.5B-Instruct (Q4_K_M)` | JSON Schema 约束与合成选路通过（救援机未部署权重） |

**操作边界**　保护当前系统盘。故障注入、撤销注入与整盘覆盖仅用于已登记实验盘。空盘安装需独立验空确认。虚拟机文件先定位，再用独立副本验证。ARM64 可运行基础检查，现有隔离启动仍要求 Linux x86_64。

## 核心设计

1. **脚本控安全、AI 补歧义**：停止条件、证据核对、写入审批与回退始终由确定性脚本掌握；模型不执行任意命令，仅在脱敏编号空间内做选路与单次追问，失效即退回脚本。
2. **双上下文与防漂移绑定**：`HostContext`（救援机）与 `TargetContext`（待救援目标）解耦；目标跨进程由 8 项属性 SHA-256 令牌绑定，阻断冷启动盘符对调误写。
3. **双路径修复与无网卡隔离**：去除 `VMware, Inc.` 硬编码，兼容实验盘整盘校验与离线 `direct` 单文件修复（文件级备份 + 精确路径确认 + 写后回读）；试启动在降权 QEMU 临时层中完成。
4. **厂商无关与离线可用**：任意 OpenAI 兼容端点均可独立接入语言/向量模型，密钥分字段 `0600` 隔离，本地推理强约束回环地址；完全断网无模型仍保留完整救援闭环。

## 快速开始

用 `syst boot-files <系统目录>` 检查 Windows 或 macOS 的已挂载目录。可追加 `--efi <EFI分区根目录>` 检查 Windows 启动管理器与 BCD，或用 `--json` 导出结果。仅核对固定路径下的文件大小，不解析注册表、挂载卷或判断能否启动。

运行 `syst settings --status` 查看检索模式、模型选路和密钥配置，追加 `--json` 可供脚本读取。百炼默认接口可读取 `DASHSCOPE_API_KEY`。自定义接口需单独配置密钥。检测到密钥并不会自动启用联网功能。

手动查卡可用 `syst search "winload.exe" --system windows`。默认只查全文。加 `--local` 可将原始查询和符合条件的内置卡文本交给已配置的本机回环向量服务，失败时回退全文检索，不转云端。`--online` 会向配置的接口发送原始查询，请先移除敏感信息。两者互斥，均不能用于 `--plan`。

先运行 `syst capabilities --brief` 查看主机和目标。自动候选只供参考，使用 `--target` 明确指定目标。去掉 `--brief` 查看完整证据。

从 [Portable checks](https://github.com/AIE34/SysTraveler/actions/workflows/portable.yml) 选择对应提交，下载 `SysTraveler-portable`，解压后按 `SHA256SUMS` 核对内部 ZIP，再解压内部 ZIP。需要 Python 3.11 或更高版本，包内不含 Python、QEMU 或磁盘工具。

| 环境 | 查看能力 | 创建个人卡模板 |
|---|---|---|
| Windows | `py -3 -X utf8 syst capabilities --brief` | `py -3 -X utf8 syst cards template my-card.json` |
| Linux / macOS | `python3 -X utf8 syst capabilities --brief` | `python3 -X utf8 syst cards template my-card.json` |

### Linux 救援端

在 `x86_64` openEuler 24.03 LTS SP3 上准备 Python 3.11+、`systemd`、`util-linux` 与 `e2fsprogs`；模拟启动另需 `qemu`/`qemu-img` 与 `setpriv`。首次部署见[安装说明](src/README.md)，终端执行 `syst`。

```sh
python3 -B -m unittest discover -s tests
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
syst --version
```

1. **启动与选择**　主菜单精简为 **1 用户模式**、**2 专业模式**、**3 系统设置**、**0 退出**（能力自检与语言切换均收归系统设置），默认关闭 AI，直接以脚本模式运行。
2. **按需配置 AI 与硬件**　在系统设置中开关 AI、切换本地/联网部署、独立配置兼容提供商，查看硬件检测与 `Q4_K_M` 分档推荐。
3. **诊断、修复与验证**　先看初筛与补查证据，预览变更并确认写入；写后回读复查，区分配置通过与隔离启动通过。完整命令参数见[使用手册](doc/usage.md)。

| 运行方式 | 适用场景 | 诊断方式 |
|---|---|---|
| 脚本模式（AI 关闭） | 断网、无模型或只看确定性结果 | 规则初筛和手选专项探针 |
| 本地 RAG + 小模型 | 本机已部署兼容回环服务 | 本地全文或可选本地向量检索，小模型选择只读检查，脚本汇总 |
| 联网 RAG + 商业模型 | 有网络和密钥，允许发送脱敏证据 | 全文与向量检索，任意 OpenAI 兼容模型辅助选路和综合解释 |

## 目录结构

```text
SysTraveler/
├── src/          核心引擎、CLI、多语言、设备识别、多文件系统、能力自检与 UEFI 启动封装
├── scripts/      本地回环模型选路适配器与跨发行版回归矩阵脚本
├── catalog/      外部组件、镜像与开源来源校验清单
├── packaging/    systemd 只读监测服务单元
├── tests/        单元测试、盲测脚本与验证记录（隔离临时目录/内存模拟）
├── lab/          VMware 救援环境及测试盘准备说明
├── builder/      构建打包说明
└── doc/          设计文档、使用手册、实测与对比及架构图
```

## 文档与资源

| 资源 | 说明 |
|---|---|
| **[设计文档](doc/design.md)** | 使用场景、架构、核心代码、典型正确性问题与测试对比 |
| [使用手册](doc/usage.md) | 安装部署、主菜单、专业/用户流程、CLI 参数速查、能力自检、回归矩阵与打包校验说明 |
| [实测与对比](doc/evaluation.md) | 当前与历史版本验证记录、`findmnt` 时延对照、语义选路盲测与同类工具横向对比 |
| [维护计划](doc/roadmap.md) | 分批任务、验收条件和测试进度 |
| [更新日志](CHANGELOG.md) | 按版本倒序的用户可见变更记录 |
| 图解与子目录说明 | [系统架构图](doc/architecture.svg) · [证据与诊断图](doc/agent-rag.svg) · [文档索引](doc/README.md) · [源码导航](src/README.md) · [检测与修复清单](skills/README.md) · [外部资源](catalog/README.md) · [实验环境](lab/README.md) · [测试记录](tests/README.md) |

## 来源与许可

源码按[木兰宽松许可证第 2 版（MulanPSL-2.0）](LICENSE)发布，文档按 CC BY-SA 4.0 发布。参考的开源项目（Prometheus Operator Runbooks、node_exporter、Ansible、DSH、OpenAI Agents SDK 等）详见[设计文档 8 节](doc/design.md#八第三方来源依赖与开源许可披露)与[外部资源清单](catalog/README.md)。仓库不包含系统镜像、模型权重、第三方二进制或 API 密钥。
