# 核心引擎

`__main__.py` 负责终端与 JSON，`host.py` 读取主机信息，`storage.py` 识别设备、保护系统盘并复核候选。

`observe.py` 采样本机资源，`offline.py` 分析目标证据。`service.py` 负责本地扫盘、经清单复核的设备评估和本机滚动采样，手选目录由客户端读取。`simulation.py` 负责可选的隔离启动。openEuler 24.03 LTS SP3 使用发行版的 qemu、qemu-img 和 util-linux。普通用户确认后通过 sudo 调用固定路径 `/usr/local/bin/syst`，升级时需同步替换该文件。

`check.py` 负责 Linux 快照，依赖系统提供的 systemctl、GNU df 和 procps 的 ps。`probes.py` 读取进程、整盘、网络及 journalctl 数据，`symptoms.py` 共享日志特征。初筛规则见 `skills/health.py` 和 `skills/triage.py`。

`diagnose.py` 负责本机专项诊断。`bootfiles.py`、`skills/boot.py` 和 `unitfiles.py` 分别负责启动文件定位、引用核对与单元依赖。`history.py` 在 /dev/shm 私有临时目录通过 journalctl 读取日志副本，最多抽查 120 条警告及以上记录。

扩展检测时在 `skills/` 下编写接收采集数据并返回 `Finding` 的函数，在 `skills/__init__.py` 显式注册唯一 ID、名称、模式和证据来源，并补正常、异常、缺证测试。仅打包可信代码，目标盘的脚本和插件不会加载。

以下为 openEuler 管理员首次安装步骤，默认允许 wheel 组连接。升级前先等安装、迁移和模拟会话结束，再替换程序并运行 `syst restart`。长任务运行中替换 zipapp 会使旧进程无法继续加载模块。

```sh
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
sudo install -m 0755 dist/syst /usr/local/bin/syst
sudo install -m 0644 packaging/syst.service /etc/systemd/system/syst.service
sudo systemctl daemon-reload
syst start
syst
```

`repair.py` 单独处理实验副本的挂载、手动修改、回滚和启动验证。首次准备实验故障用 tests/repair_lab.py，测试盘的登记、备份和还原预检见 tests/prepare_labdisk.py。

`simple.py` 把检查结果转换成用户能直接理解的问题描述，原始证据保留在专业模式。

`snapshots.py` 在已锁定的实验副本内保存整盘快照，校验并回滚，独立于 fstab 文件备份。

`labdisk.py` 只操作已登记的 VMware Ubuntu 盘。复核整盘身份与备份，确认后才修改选定的故障配置。

`workspace.py` 管理模拟系统的持久副本、检测、故障实验、快照和覆盖。实时采样通过 `simulation.py` 在临时写层启动。

`remedies.py` 根据现有配置提出修复方案。`treatment.py` 管理备份、确认、复查和失败恢复。`skills/operations.py` 注册操作及适用范围。

`migrate.py` 使用根分区内的用户文件和配置清单生成私有迁移包。`installer.py` 需要 Linux x86_64、QEMU、setpriv、openssl、cpio 和 util-linux。空盘安装使用稀疏镜像，至少预留 9 GiB 安装空间，重装按整盘容量另留 1 GiB。还需备份及迁移包空间和至少 2 GiB 可用内存，安装器只获得校验过的只读 ISO 和新建的虚拟盘。


`maintenance.py` 处理选定系统的迁移与重装。模拟环境只交换目录。VMware 登记盘需独立备份、输入盘名确认并回读整盘。


`blank.py` 实现专业模式的空盘安装。需要 lsblk 提供 PTTYPE、LOG-SEC、DISK-SEQ，内核支持 BLKGETDISKSEQ。缺少这些列时保留只读扫盘，关闭空盘入口。升级后重启监测服务以刷新设备字段。
