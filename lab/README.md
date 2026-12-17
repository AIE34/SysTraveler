# VMware 离线定位实验

使用[镜像清单](../catalog/sources.json)中的 x86_64 系统。两台虚拟机都使用仅主机网络。

1. Ubuntu 24.04.5 独立启动，记录根分区 UUID。正常关机后复制完整虚拟盘，再为原机建立干净快照。
2. openEuler 24.03 SP3 救援机保留 40 GiB 系统盘和 24 GiB 空白盘，接入 10 GiB Ubuntu 副本，保存关机快照。
3. 在救援机执行 `sudo syst scan`，按 UUID 核对候选，再用 `sudo syst --target /dev/disk/by-uuid/<UUID>` 复核。检查救援盘受保护、空白盘不可选，目标根分区未挂载且写入计数不变。

本实验验证 VMware 提供的块设备。直接解析 VMDK、修复故障及修后启动需另测。原机和副本具有相同的文件系统 UUID，不要同时接入同一台救援机。
