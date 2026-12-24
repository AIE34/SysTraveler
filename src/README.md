# 安装与源码导航

## 在 openEuler 上安装

在仓库根目录执行以下命令。需要 x86_64 Linux、Python 3.11 或更高版本、systemd 和 util-linux。首次安装需要管理员权限，服务默认允许 wheel 组连接。

```sh
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
sudo install -m 0755 dist/syst /usr/local/bin/syst.next
sudo mv -f /usr/local/bin/syst.next /usr/local/bin/syst
sudo install -m 0644 packaging/syst.service /etc/systemd/system/syst.service
sudo systemctl daemon-reload
syst --version
syst start
syst scan
```

升级前请结束 1.12.0 及更早版本的长任务。按上面步骤构建后在同目录替换文件，服务已运行时将 `syst start` 改为 `syst restart`。从 1.12.1 起，Linux 进程通过 `/proc/self/fd` 保留启动时的程序包，不能直接覆盖原文件内容。

在终端运行 `syst`，核对运行条件再选盘。脚本模式无需模型依赖。详见[菜单说明](../doc/usage.md)。

## 按需准备的依赖

| 功能 | 所需工具和条件 |
|---|---|
| 本机诊断 | systemctl、journalctl、GNU df、procps 的 ps |
| 离线识别 | ext 文件系统使用 e2fsprogs 的 debugfs。未挂载 NTFS 可选用 ntfsls |
| 模拟启动 | QEMU、qemu-img、setpriv，至少 1.5 GiB 可用内存和 3 GiB 救援根分区空间。持久副本和快照另计 |
| 离线安装 | 另需 openssl、cpio、[已校验的 ISO](../catalog/README.md) 和至少 2 GiB 可用内存。空盘安装至少预留 9 GiB，重装需预留整盘容量加 1 GiB，备份和迁移包另计 |
| 空盘识别 | lsblk 提供 PTTYPE、LOG-SEC、DISK-SEQ，内核支持 BLKGETDISKSEQ。缺少所需列时不显示空盘入口 |

## 从哪里读代码

| 模块 | 实现 |
|---|---|
| 交互与服务 | [命令入口](__main__.py) · [多语言与 ASCII 降级](i18n.py) · [界面译文](translations.py) · [用户模式说明](simple.py) · [后台监测](service.py) · [运行方式与推荐](profiles.py) · [系统设置](preferences.py) · [组件下载](downloads.py) · [网络设置](net_menu.py) |
| 主机与选盘 | [主机信息](host.py) · [块设备](storage.py) · [多文件系统与 LVM](linuxfs.py) · [目录与虚拟磁盘](targets.py) |
| 兼容与自检 | [八大发行版矩阵](platform_matrix.py) · [六维度能力自检](capabilities.py) · [离线引导配对诊断](boot_health.py) |
| 运行状态 | [初筛](check.py) · [资源采样](observe.py) · [进程与磁盘](probes.py) · [专项诊断](diagnose.py) |
| 离线证据 | [离线检查](offline.py) · [引导文件](bootfiles.py) · [服务依赖](unitfiles.py) · [历史日志](history.py) · [日志特征](symptoms.py) |
| 联合诊断 | [证据筛选、云端兼容调用和多项审批](agent.py) · [探针选择与多轮取证](investigation.py) |
| 执行修复 | [方案生成](remedies.py) · [挂载引用规划器](mount_plan.py) · [备份、复查与恢复](treatment.py) · [独立副本](repair.py) · [登记盘](labdisk.py) |
| 模拟与启动封装 | [工作副本](workspace.py) · [副本管理](saved_systems.py) · [隔离启动](simulation.py) · [UEFI OVMF 封装](uefi_lab.py) · [客机采样](guest.py) · [快照](snapshots.py) · [应用单项修复](selective.py) |
| 资料与安装 | [操作入口](maintenance.py) · [迁移](migrate.py) · [安装器](installer.py) · [空盘检查](blank.py) |

配套脚本见[跨发行版回归矩阵](../scripts/compat_matrix.py)。新增只读检查时，在 `skills/` 编写返回 `Finding` 的函数，通过[注册表](skills/__init__.py)声明唯一 ID、运行模式和证据来源，并测试正常、异常和证据不足三种情况。修改系统的操作需在[操作清单](skills/operations.py)中另行注册，明确确认、验证与回滚方式。

[使用手册](../doc/usage.md) · [正式设计文档](../doc/design.md) · [实测与对比](../doc/evaluation.md) · [VMware 环境](../lab/README.md) · [测试记录](../tests/README.md)
