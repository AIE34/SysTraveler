# VMware 救援环境与验证步骤

[QEMU 中的 ext4 /boot 修复与回滚](qemu-fstab.md)

[镜像来源](../catalog/sources.json) · [测试记录](../tests/README.md) · [实测与对比](../doc/evaluation.md)

1. Ubuntu 24.04.5 独立启动后记录根分区 UUID，关机、建立快照并制作独立副本。原盘与副本 UUID 相同，避免同时接入。
2. openEuler 24.03 LTS SP3 救援机保留 40 GiB 系统盘与 24 GiB 空白盘，接入 10 GiB Ubuntu 副本。救援机保留仅主机网卡，联网测试另加 NAT 网卡。
3. 执行 `syst start` 和 `syst scan`，按 UUID 核对目标。确认当前系统盘受保护，目标盘未挂载。
4. 用 `syst diagnose --target /dev/disk/by-uuid/<根分区UUID>` 核对挂载和引导文件。追加 `--unit ssh.service` 查看离线依赖。
5. 运行 `syst`，锁定测试副本后选 3。记录串口阶段和虚拟盘读写，按 0 返回，核对原盘写入计数与进程清理。

客机内的 `syst check` 检测当前救援系统。模拟启动结果只代表隔离环境。

## 测试盘故障实验

仅使用可丢弃的 VMware Ubuntu 测试盘，确保原 Ubuntu 虚拟机关闭，测试盘未挂载且未被其他机器使用。需要 GPT、独立 ext4 启动分区和原始 `LABEL=BOOT` 配置。先确认测试根分区与 UUID，并在救援盘预留至少两倍目标盘容量加 1 GiB。

```sh
sudo unshare -m python3 -I tests/prepare_labdisk.py <根分区> <根文件系统UUID>
```

准备脚本在救援盘 `/var/lib/syst/lab-target` 新建独立备份，将备份还原到另一临时镜像，逐字节比对源盘，校验摘要和启动配置。全部通过后登记，拒绝覆盖已有目录。备份只反映登记时的状态，保存在同一 VMware 宿主机，不能抵御宿主存储损坏。

专业模式选 Ubuntu，按 5 更多工具 → 故障实验 → 1 选故障，确认后按 2 检查，按 4 根据现场证据修复，或按 5 更多工具 → 故障实验 → 2 原样撤销注入。启动故障可能导致无法开机。其他六项只验证配置恢复。若配置另有改动，停止写入。按 3 进入模拟系统。快照仅回滚副本，7 会单独请求覆盖原盘。

在已登记的救援机上，运行 `sudo unshare -m python3 -I tests/exercise_faults.py` 可在临时还原的镜像中逐项验证六类配置故障。

## 独立故障盲测

仅在已登记的救援机中，使用已安装的 1.9.0 运行 `sudo unshare -m python3 -I tests/blind_image.py`。脚本复制实验镜像到临时目录后独立构造七种异常，逐一检出、修复并重新挂载检查。最后在无网卡的 QEMU 临时写层等待串口登录提示。脚本自动确认只适用于临时镜像。

## 数据迁移实验

在救援机上执行 `sudo unshare -m python3 -I tests/migrate_image.py`。脚本只使用两个临时 ext4 镜像，完成迁移后重挂并校验摘要，另测跳过链接和拒绝被修改的迁移包。

## 重装实验

按 [介质清单](../catalog/README.md) 准备 ISO。执行 `sudo unshare -m python3 -I tests/install_image.py`，全程使用临时虚拟盘。先离线安装并验证串口登录，再构造含测试文档的旧系统副本，验证交换后旧盘摘要不变，随后恢复文件并重挂复核。此脚本不会使用现有实验副本作为覆盖目标。

`sudo unshare -m python3 -I tests/maintenance_image.py` 使用临时 GPT 镜像验证模拟系统交换、资料导入和重入。该测试替代了安装器与启动检查，实际安装由 `tests/install_image.py` 单独验证。测试均不写已登记原盘。

## 空盘安装实验

`sudo unshare -m python3 -I tests/blank_image.py` 只写入本次创建的临时 loop 设备。默认用 64 MiB 测试数据验证写入和回读。可依次传入 syst 包路径和已验证的 Debian 镜像目录，追加写入后的隔离启动验证。测试仅替代设备候选匹配和输入确认，正式菜单不接受 loop 设备。
