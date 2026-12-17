# 系统架构

v1.0 实现主机感知与 Linux 系统候选定位。下文的技能、推理、修复流程均为规划。

[系统总图](architecture.svg) · [项目方案](plan.md)

## 先认清主机和目标

救援系统启动后，并行检查本机资源和可救援的系统。用户可以从扫描结果选择目标。手动选择虚拟磁盘文件、通过 SSH 诊断运行中的系统属于后续扩展。

实验中两块盘的 `sda` 和 `sdb` 曾在重启后对调。识别时要交叉核对 UUID、设备拓扑和挂载关系。无法排除救援盘或确认目标身份时，禁止写入。

从外置盘启动后，原系统通常处于停止状态。能否正常启动要单独验证。

<a id="contracts"></a>

## 模块接口

| 对象 | 记录什么 |
|---|---|
| `HostContext` | 架构、驱动、可用算力、网络策略和受保护设备 |
| `TargetContext` | 目标身份、系统版本、访问方式、运行状态和启动健康度 |
| `Skill` | 适用条件、参数、风险、探针、执行与验证入口 |
| `Evidence` | 目标、来源、时间、观测结果及局限 |
| `Decision` | 下一步、技能 ID、参数、证据和待确认项 |
| `Result` | 修改内容、备份位置、检查结果和独立启动验证状态 |

## Agent 与 RAG

![推理、检索和证据补采流程](agent-rag.svg)

**推理和检索分别选择。** 轻量 Agent 可调用本地或在线模型。检索共用文档、案例和技能描述，按模型版本、维度和查询模板区分向量索引。断网时可用本地向量，没有模型时保留全文检索、规则和菜单。

在线推理与在线向量化分别授权，只发送允许外发的脱敏内容。证据不足时，Agent 可限次调用只读探针或询问用户。

候选方案包括自研 Python 状态机或 [DSH](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/architecture.md)，以及 [Qwen3 本地推理](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507)、[本地向量](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B)和[在线向量](https://help.aliyun.com/en/model-studio/embedding-interfaces-compatible-with-openai)。选型待实测。

## 谁能修改目标盘

模型只能建议已注册的技能。比如发现 `/data` 的 UUID 缺失，应先确认数据盘是否已移除，不能直接删除挂载项。

执行前展示差异和风险，获批后复核目标、文件摘要和技能版本，再备份并运行固定脚本。复核或备份失败立即停止。验证失败时按已批准的预案恢复或转人工，中断后不自动重放写操作。
