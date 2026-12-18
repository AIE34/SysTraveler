# 系统架构

v1.7.1 启动时选择模式。用户模式自动选择本机或离线检查，分开展示本次结论与历史异常。测试副本中只有一个合适的启动分区且已核对内核时，才询问是否修复。默认不写入。

专业模式按编号进入系统诊断、启动副本或故障注入。从系统诊断进入副本选择时，先按根分区 UUID 过滤，再复核选中的副本。故障注入仅在专业模式中对 demo 副本开放。两种模式共用写入前复核、备份、审计与验证逻辑。

[系统总图](architecture.svg) · [项目方案](plan.md)

## 先认清主机和目标

专业模式选择系统盘或手选路径，确认根分区后按实际挂载关系推荐检测模式。虚拟磁盘和配置文件目前仅可定位。

| 目标 | 检测方式 | 结果 |
|---|---|---|
| 正在运行的系统 | 1 实时诊断（推荐），2 离线诊断可读配置与日志 | 每 15 秒更新，保留最近 30 分钟 |
| 其他 Linux 根分区或目录 | 2 离线诊断（推荐），1 实时诊断锁定 | 每次查看复核目标并重读证据 |
| 独立离线 Linux 系统盘 | 3 虚拟化采样，QEMU 使用 KVM 或 TCG | 分开记录模拟启动与原机证据 |

实验中两块盘的 `sda` 和 `sdb` 曾在重启后对调。识别时要交叉核对 UUID、设备拓扑和挂载关系。无法排除救援盘或确认目标身份时，禁止写入。

## 隔离虚拟启动

独立会话复核目标后独占只读打开整盘。低权限 QEMU 通过文件描述符访问只读 raw 基础盘和临时 QCOW2 层。覆盖层文件大小上限 2 GiB，关闭会话即丢弃，没有合并入口。30 分钟无操作自动结束。

每 15 秒采集 QEMU 进程开销。QMP 提供虚拟盘计数和串口数据。串口登录提示、紧急模式、内核崩溃仅作为模拟环境证据。客机内进程指标和原机启动能力需单独验证。

<a id="contracts"></a>

## 检测 Skill

本机检查参考 [Ansible service_facts](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/service_facts_module.html) 的服务状态采集和 [node_exporter](https://github.com/prometheus/node_exporter) 的分项采集。CLI 用当前用户权限调用 systemctl、df、ps，并读取 [内核 PSI](https://www.kernel.org/doc/html/latest/accounting/psi.html)。缺项单列，离线系统不运行这些命令。

探针读取目标数据，注册表按模式选择内置检测器。结果包含判断、证据和建议复核项。单项失败标为证据不足，其他检测继续。当前仅开放 `detect`，后续修复需独立审批。

| Skill | 已能判断 | 还需核对 |
|---|---|---|
| fstab.references | 行号、挂载点、匹配设备和可选挂载 | 原机拓扑与正确 UUID |
| ext.capacity | 未挂载 ext 分区空闲块与 inode | 哪些目录和进程消耗空间 |
| host.units | 失败单元、退出状态及日志特征 | 失败时间与依赖 |
| host.resources / processes | 主机负载、CPU 增量、驻留内存排名 | 是否持续及业务用途 |
| host.disks / readonly | 整盘吞吐、平均等待、关键挂载属性 | 虚拟设备层次与只读策略 |
| host.network / kernel | 接口、路由、DNS 配置、内核警告 | 实际连通性与事件时间 |
| host.mounts | 本地空间和 inode 使用率 | 占用来源 |
| host.blocked | D 状态进程名和 PID | 是否持续阻塞 |
| host.psi | 10 秒资源等待比例 | 具体进程和设备 |
| host.pressure | 本机资源高值及持续时间 | 进程归属和业务负载 |
| guest.boot | 模拟启动阶段、紧急模式、内核崩溃 | 失败单元、引导配置及硬件差异 |

进程按 PID 和启动时刻配对，CPU 按单核计算。默认复核前三个可查询的失败单元（仅尝试列表前三项），每项和内核各取本次启动最近 120 条可见记录，内核限警告及以上。日志命中不代表故障仍在发生。单进程 CPU 或磁盘忙碌达 90%，或至少 5 次读写的平均等待达 50 ms，仅提示复查。

## 专项诊断

本机使用 systemd-analyze、systemctl、journalctl 和 /proc。默认详查最多五个失败单元，按 Requires 和 Requisite 核对直接失败依赖。服务耗时可重叠。PID 快照前后复核启动时刻。

离线通过 fstab 定位同盘独立 ext 启动分区，复核 UUID 后用只读 debugfs 检查 GRUB 静态引用。多系统、符号链接、动态变量、BLS 和固件配置需人工复核。单元诊断仅解析常用目录主文件，无法确定启用状态与完整依赖图。

## 模块接口

| 对象 | 记录什么 |
|---|---|
| `HostContext` | 架构、驱动、可用算力、网络策略和受保护设备 |
| `TargetContext` | 目标身份、系统版本、访问方式、运行状态和启动健康度 |
| `Skill` | 已注册的 ID、模式、来源与只读检测入口 |
| `Evidence` | 目标、来源、时间、观测结果及局限 |
| `Decision` | 下一步、技能 ID、参数、证据和待确认项 |
| `Result` | 修改内容、备份位置、检查结果和独立启动验证状态 |

## Agent 与 RAG

![推理、检索和证据补采流程](agent-rag.svg)

**推理和检索分别选择。** 轻量 Agent 可调用本地或在线模型。检索共用文档、案例和技能描述，按模型版本、维度和查询模板区分向量索引。断网时可用本地向量，没有模型时保留全文检索、规则和菜单。

在线推理与在线向量化分别授权，只发送允许外发的脱敏内容。证据不足时，Agent 可限次调用只读探针或询问用户。

候选方案包括自研 Python 状态机或 [DSH](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/architecture.md)，以及 [Qwen3 本地推理](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507)、[本地向量](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B)和[在线向量](https://help.aliyun.com/en/model-studio/embedding-interfaces-compatible-with-openai)。选型待实测。

## 副本修复

手选副本 → 读取 GPT 和分区签名 → 复用 fstab 检测器 → 人工指定启动分区 → 预览与确认 → 备份及原子替换 → 重新读取 → QEMU 临时层内检查登录提示和实际挂载。回滚需要再次确认。

## 目标盘写入规划

模型只能建议已注册的技能。比如发现 `/data` 的 UUID 缺失，应先确认数据盘是否已移除，不能直接删除挂载项。

执行前展示差异和风险，获批后复核目标、文件摘要和技能版本，再备份并运行固定脚本。复核或备份失败立即停止。验证失败时按已批准的预案恢复或转人工，中断后不自动重放写操作。
