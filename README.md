# SysTraveler · 系统旅人

从外置盘启动 openEuler，在命令行中选择需要救援的 Linux 系统。工具先只读诊断，再由用户确认修复方案。断网或没有大模型时，仍可通过规则和菜单操作。

**v0.1 正在设计中，尚无功能代码。** 第一项任务是用模拟目录检查 `fstab`，无需联网、模型或真实磁盘。

[项目方案与验收样例](doc/plan.md) · [架构设计](doc/architecture.md) · [系统总图](doc/architecture.svg) · [Agent 与 RAG 详图](doc/agent-rag.svg)

![系统架构与救援路径](doc/architecture.svg)

## 开发环境

首版使用 x86_64 + openEuler 24.03 LTS SP3，核心用 Python 编写，Skill 可调用受控 Shell 脚本。先用 VMware 双盘模拟救援盘和目标盘，逐项验证 x86_64 Linux 发行版的兼容性。ARM64 留待后续扩展。

## 仓库导航

| 目录 | 用途 |
|---|---|
| [doc/](doc/README.md) | 设计方案与架构图 |
| [src/](src/README.md) · [skills/](skills/README.md) | 核心引擎与诊断修复技能 |
| [lab/](lab/README.md) · [tests/](tests/README.md) | 故障复现与测试 |
| [builder/](builder/README.md) · [catalog/](catalog/README.md) | 救援盘构建与组件清单，权重和镜像不入库 |
| [scripts/](scripts/README.md) | 辅助脚本 |

[源码许可 · 木兰宽松许可证第 2 版](LICENSE) · 文档许可 CC BY-SA 4.0
