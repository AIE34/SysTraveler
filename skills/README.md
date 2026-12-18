# 检测能力

v1.7.1 内置 15 个只读 Skill。实现和注册表在 [src/skills/](../src/skills/)，运行 `syst skills --json` 可查看适用模式和证据来源。

| 入口 | 检测内容 | 实现 |
|---|---|---|
| `syst check` | 失败单元、挂载容量、阻塞进程、资源等待 | [基础检查](../src/skills/health.py) |
| `syst check` | 主机、进程、磁盘、只读挂载、网络、内核日志 | [通用初筛](../src/skills/triage.py) |
| `syst observe` | 资源高值、持续时间与 OOM 事件 | [实时采样](../src/observe.py) |
| `syst assess --target` | fstab 引用、ext 容量和 GRUB 引用 | [挂载](../src/skills/fstab.py) · [引导](../src/skills/boot.py) · [容量](../src/skills/__init__.py) |
| 交互模式 3 | 隔离虚拟机的启动阶段 | [虚拟启动](../src/simulation.py) |

初筛发现异常后，用 [专项诊断](../README.md#专项诊断) 查看服务、进程或引导文件。检测结果区分风险、线索、证据不足和已核对。修复与回滚仍在规划。
