# QEMU 中的 ext4 /boot 修复与回滚

在 Debian 13 amd64 的干净测试环境中，以普通用户运行。预留 2 GiB 空间和 640 MiB 客机内存。脚本使用本机的 Python 3.13 标准库、blkid、xz、ldd 和常规 GNU 工具。仅使用受信任的 Debian 软件包，脚本会执行解包目录内的程序。

准备一个独立目录，将 qemu-system-x86、qemu-system-common、qemu-system-data、seabios、busybox-static、mount、fdisk、kmod、cpio、e2fsprogs、libc6、linux-image-amd64 对应的单个内核包及依赖用 dpkg-deb -x 解包到同一目录。若缺少 modules.dep，先用该目录中的 depmod -b 指定解包目录并指定内核版本。路径不要包含空格。

```sh
bash lab/qemu-fstab.sh --run /path/to/extracted-debian
```

脚本在 /tmp 新建私有目录，结束后保留镜像、审计、串口日志和校验材料供复核。仅在客机挂载和写入生成的测试副本。无网络、无主机盘直通，无需宿主 root。不要直接运行镜像中的 init。复核完成后可自行删除本次输出目录。

目标盘是合成 GPT 镜像，含 64 MiB 根分区和 32 MiB 启动分区。QEMU 通过 -kernel 直接加载 Linux，由 initramfs 切换到目标根并运行最小 init。该测试覆盖启动时按 fstab 挂载 /boot，未覆盖 UEFI、GRUB、systemd、完整发行版登录、ARM 或物理机启动。

## 2026-12-29 验证

QEMU 10.0.13 TCG，Linux 6.12.122+deb13-amd64，客机 Python 3.13。v3.8.29 手工演练后，用本脚本复跑 v3.8.30。串口和镜像同时满足下表才算通过。

| 顺序 | 客机入口 | 观测 |
| --- | --- | --- |
| 1 | 原盘只读启动 | mount 找不到 33333333-3333-4333-8333-333333333333 |
| 2 | syst repair --case demo --uuid 22222222-2222-4222-8222-222222222222 | 预览前后整盘摘要相同，再加 --apply 并输入 demo，仅更换 /boot UUID |
| 3 | 提取修复副本只读启动 | /proc/mounts 中 /dev/vda2 挂在 /boot，ext4 只读，内核文件非空 |
| 4 | syst repair --case demo --rollback | 预览不改变镜像，经 --apply 确认，复核两组开始和完成审计的摘要 |
| 5 | 提取回滚副本只读启动 | 再次报告原 UUID 找不到，排除其他原因造成的启动失败 |

原始 fstab、备份和回滚结果逐字节相同，SHA-256 为 `e7c5129593351f03753ee74a14edf28fbc3eb55e0b1901a31128a1e067d442cc`。修复后为 `44a358226174987f15ac44614883888b232d27d338defdaa8a7ecd85afb59bb9`。两次写入后各自比对 32 MiB 启动分区，内容未变。根分区的文件系统元数据可能变化。
