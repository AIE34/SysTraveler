# Skill 清单

v3.0.0 注册 50 项能力，其中 16 个检测器和 34 个显式操作。实现和注册表在 [src/skills/](../src/skills/)，运行 `syst skills --json` 可查看适用模式和证据来源。

| 入口 | 检测内容 | 实现 |
|---|---|---|
| `syst check` | 失败单元、挂载容量、阻塞进程、资源等待 | [基础检查](../src/skills/health.py) |
| `syst check` | 主机、进程、磁盘、只读挂载、网络、内核日志 | [通用初筛](../src/skills/triage.py) |
| `syst observe` | 资源高值、持续时间与 OOM 事件 | [实时采样](../src/observe.py) |
| `syst assess --target` | fstab 引用、ext 容量和 GRUB 引用 | [挂载](../src/skills/fstab.py) · [引导](../src/skills/boot.py) · [容量](../src/skills/__init__.py) |
| 交互模式 3 | 隔离虚拟机的启动阶段 | [虚拟启动](../src/simulation.py) |

初筛发现异常后，用 [专项诊断](../doc/usage.md#专项诊断) 查看服务、进程或引导文件。检测结果区分风险、线索、证据不足和已核对。

## 显式操作

| 类型 | ID | 范围 |
|---|---|---|
| 本机探测 | `probe.startup`、`probe.service`、`probe.process` | 单元名或 PID 由适配器校验 |
| 通用修复 | `repair.boot`、`repair.grub`、`repair.hostname`、`repair.keyboard`、`repair.updates`、`repair.clock`、`repair.logs`、`repair.console` | 可信副本、模拟系统、已登记测试盘和通用离线 `ext4`/受控 `xfs`/`btrfs` 分区（`direct`；当前不适配 Windows） |
| 模拟系统 | `simulation.sample`、`verify.offline`、`experiment.inject` | 临时启动、复查和故障实验 |
| 快照与覆盖 | `snapshot.save`、`snapshot.restore`、`disk.apply`、`disk.publish` | 回滚保留现状，原盘覆盖另行确认 |
| 测试盘 | `lab.inject`、`lab.restore`、`lab.verify` | 注入、精确撤销和启动验证 |

只读检测和显式操作分开调度。目录中的系统范围供筛选，具体是否可执行由本地适配器核实。修复入口只接受已知 ID，参数中不能传入任意命令、目标路径或修改内容。
