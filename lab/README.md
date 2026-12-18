# VMware 双盘实验

[镜像来源](../catalog/sources.json) · [测试记录](../tests/README.md) · [故障对照方案](../doc/plan.md)

1. Ubuntu 24.04.5 独立启动后记录根分区 UUID，关机、建立快照并制作独立副本。原盘与副本 UUID 相同，避免同时接入。
2. openEuler 24.03 LTS SP3 救援机保留 40 GiB 系统盘与 24 GiB 空白盘，接入 10 GiB Ubuntu 副本。两机使用仅主机网络。
3. 执行 `syst start` 和 `syst scan`，按 UUID 核对目标。确认当前系统盘受保护，目标盘未挂载。
4. 用 `syst diagnose --target /dev/disk/by-uuid/<根分区UUID>` 核对挂载和引导文件。追加 `--unit ssh.service` 查看离线依赖。
5. 运行 `syst`，锁定测试副本后选 3。记录串口阶段和虚拟盘读写，按 0 返回，核对原盘写入计数与进程清理。

客机内的 `syst check` 检测当前救援系统。模拟启动结果只代表隔离环境。
