# SysTraveler · 系统旅人

**v1.1.0 · 只读监测服务与 CLI** 查看主机环境，定位 Linux、Windows 系统目录、虚拟机配置和磁盘文件。不挂载、修改或修复目标盘。

[更新日志](CHANGELOG.md)

## 快速开始

[构建并安装 syst](src/README.md)。依赖 Python 3.11 和 util-linux。扫描未挂载的 ext 分区还需要 e2fsprogs 的 `debugfs` 及设备读取权限。

```sh
syst start         # 启动后台监测
syst               # 交互选择，Q 只退出界面
syst host          # 主机详情
syst scan          # 即时扫描
syst --json        # 结构化结果
syst status        # 服务状态
syst restart       # 重启
syst stop          # 停止后台监测
```

openEuler 上，普通用户交互启停时按提示授权，无需手写 sudo。服务每 60 秒检查一次设备，手动刷新立即重扫。启动基线及变化写入 `/var/log/syst/events.log`，单文件 1 MiB，保留 3 份轮转备份。默认不开机自启。服务未运行或无连接权限时，只按当前用户权限扫描。

黄色文字标出当前系统盘，绿色文字标出目标系统盘。整盘行汇总识别到的 OS，输入根分区编号确认目标。系统标识不代表可启动。

输入编号查看详情，M 手选路径，S 指定搜索目录，R 刷新，Q 退出。默认不联网，`syst host --check-tls 主机名` 可测试指定主机的 TLS 443 握手。

```sh
syst scan --search /mnt/vms
syst --target /mnt/windows
syst --target '/mnt/vms/Test VM/test.vmx'
```

Linux 支持未挂载的 ext2/3/4、已只读挂载的 ext 和 XFS。Windows 目录按内核和引导文件或 SYSTEM 配置标识判断。未挂载的 NTFS 需要可选工具 `ntfsls`，单凭分区格式无法判断系统。当前系统盘、标识冲突和空白盘仅可查看。

默认搜索常用虚拟机目录。可手选 VMX、VBox、VMDK、QCOW2、VDI、VHD(X) 或 RAW。文件定位不验证内部系统、快照完整性或启动状态。

VMware 客机只显示自身可见的设备。Windows 宿主机可在仓库目录用 `python -I src host` 查看显示适配器，`python -I src scan` 定位宿主卷和 VMware 配置。显示适配器清单不代表推理能力。

## 后续设计

下图包含尚未实现的修复、Agent 和检索分支。外部资源按[清单](catalog/README.md)单独管理。

[后续实验方案](doc/plan.md) · [架构设计](doc/architecture.md) · [系统总图](doc/architecture.svg) · [Agent 与 RAG 详图](doc/agent-rag.svg)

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
