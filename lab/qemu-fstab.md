# QEMU 中的 启动分区挂载引用 修复与回滚

在 Debian 13 amd64 的干净测试环境中，以普通用户运行。预留 2 GiB 空间和 640 MiB 客机内存。脚本使用本机的 Python 3.13 标准库、blkid、xz、ldd 和常规 GNU 工具。仅使用受信任的 Debian 软件包，脚本会执行解包目录内的程序。

准备一个独立目录，将 qemu-system-x86、qemu-system-common、qemu-system-data、seabios、busybox-static、mount、fdisk、kmod、cpio、e2fsprogs、libc6、linux-image-amd64 对应的单个内核包及依赖用 dpkg-deb -x 解包到同一目录。若缺少 modules.dep，先用该目录中的 depmod -b 指定解包目录并指定内核版本。路径不要包含空格。

```sh
bash lab/qemu-fstab.sh --run /path/to/extracted-debian
```

脚本在 /tmp 新建私有目录，结束后保留镜像、审计、串口日志和校验材料供复核。仅在客机挂载和写入生成的测试副本。无网络、无主机盘直通，无需宿主 root。不要直接运行镜像中的 init。复核完成后可自行删除本次输出目录。

默认 ext4 模式的目标盘是合成 GPT 镜像，含 64 MiB 根分区和 32 MiB 启动分区。QEMU 通过 -kernel 直接加载 Linux，由 initramfs 切换到目标根并运行最小 init。该测试覆盖启动时按 fstab 挂载 /boot，未覆盖 UEFI、GRUB、systemd、完整发行版登录、ARM 或物理机启动。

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

## v3.8.32 验证 EFI 挂载引用

同一工具目录另需 Debian 的 ovmf、grub-common、grub-efi-amd64-bin、mtools、dosfstools 及依赖。以普通用户运行以下命令。

```sh
bash lab/qemu-fstab.sh --run /path/to/extracted-debian efi
```

在 64 MiB FAT32 EFI 系统分区中放置 BOOTX64.EFI、内核和压缩 initramfs。三次目标启动各用全新 OVMF 变量副本，通过固件加载 GRUB 2.12 和盘内内核，检查 /sys/firmware/efi。两次救援启动仍直接加载内核，客机按只读方式检查 FAT32，写入仅针对副本根分区配置和案例记录。

2026-12-29 用 QEMU TCG x86_64、OVMF 2025.02、Debian Linux 6.12.122 和打包版 syst 验证。初始启动时 /boot/efi 引用了不存在的 C707-7421。预览、确认修复为 C707-7420 后重新引导，验证 /dev/vda2 在 /boot/efi 只读挂载且 BOOTX64.EFI 非空。回滚后重现原 UUID 缺失。两次预览均未修改镜像，备份与回滚配置和原始配置逐字节相同，两份输出的整个 EFI 分区均与输入一致。

此处引导器本身完好。验证不涉及改写引导器、Secure Boot、系统服务或物理机固件。

## v3.8.33 ARM64 ext4 演练

主机仍为 Debian 13 amd64，在主机工具目录追加 qemu-system-arm。另建只放 ARM64 软件包的目录，将 Debian arm64 的 linux-image-6.12.122+deb13-arm64、busybox-static、mount、fdisk、util-linux、python3.13-minimal、libpython3.13-stdlib 及其依赖解包到此。使用主机版 depmod；此处的解包目录内模块位于 usr/lib/modules。

```sh
depmod -b /path/to/arm64/usr 6.12.122+deb13-arm64
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64 /path/to/arm64
```

可指定绝对路径 TMPDIR 存放临时文件。QEMU TCG 使用 virt 机器、串口 ttyAMA0，直接加载 ARM64 内核。根分区和 /boot 各 64 MiB，救援和目标环境均运行 AArch64 用户空间，五次启动逐次检查 uname -m。2026-12-29 在该环境中执行打包版预览、修复和回滚，三次目标挂载依次为原 UUID 缺失、正确挂载、原 UUID 缺失，配置摘要与 x86_64 ext4 记录一致，启动分区内容保持不变。没有测试板级固件、设备树、真实 ARM 硬件或发行版完整登录。

## v3.8.34 ARM64 EFI 演练

在 ARM64 ext4 演练的基础上，主机工具目录追加 qemu-efi-aarch64、grub-common、dosfstools、mtools 及依赖，ARM64 目录追加 grub-efi-arm64-bin。

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64-efi /path/to/arm64
```

2026-12-29 使用 AAVMF 2025.02、GRUB 2.12、Linux 6.12.122+deb13-arm64 和 96 MiB FAT32 EFI 分区。三次目标启动均使用新固件变量副本，加载 BOOTAA64.EFI，检查 UEFI 和 aarch64 证据。两次救援启动直接加载 ARM64 内核。原始挂载失败，经确认修复后只读挂载成功，回滚后再现原 UUID 缺失。两次预览镜像不变，核对备份、审计及整个 EFI 分区。另复跑 x86_64 EFI 模式。

从 ARM64 与 x86_64 演练的 FAT 镜像中分别导出实际引导程序至同一 EFI/BOOT 目录，在打包版上运行 `syst boot-files ROOT --efi ESP --architecture --json`，两个文件均返回 `match` 且 `authorized` 为 false。未验证签名、Secure Boot、厂商固件或真机。

## v3.8.44 Debian 13 systemd 与串口登录提示

沿用上面的 amd64 主机工具，预留 4 GiB。另在空目录中准备 Debian 13 amd64 基础包及依赖。使用与目标一致的受信任 APT 源和已更新的索引。以下命令用空的状态文件解析依赖，避免漏掉宿主已安装的软件包。只下载，不安装。不要混用其他来源的 deb。

```sh
base=$(mktemp -d)
mkdir -p "$base/debs/partial"
touch "$base/status"
apt-get -o Dir::State::status="$base/status" -o Dir::Cache::archives="$base/debs" \
    -o Debug::NoLocking=1 -y --download-only --no-install-recommends install \
    '?essential' systemd-sysv systemd udev login util-linux mount passwd e2fsprogs dbus
bash lab/qemu-fstab.sh --run /path/to/extracted-debian debian "$base/debs"
```

脚本解包基础用户空间，创建 320 MiB ext4 根分区。三次目标启动均使用独立的 QEMU 临时写层，启动前后核对原始镜像摘要。直接加载内核与救援 initramfs 后切换至 systemd，交由 fstab 生成器和 udev 处理挂载。测试服务在 getty 前输出 findmnt 三列结果。应急路径关机，正常路径在串口登录提示后关机。修复及回滚仍在两个隔离的救援客机内通过打包版 syst 操作案例副本。

检查原始和回滚串口中设备超时行的 UUID 尾部及 boot.mount 依赖失败。修复后须出现正确的 /boot、UUID、ext4 和 syst-lab 登录提示，拒绝服务失败记录。检查备份、审计、分区及预览的条件同上。该环境未执行包安装后脚本，未输入口令、验证登录会话、发行版安装器、盘内引导链或真机。

2026-12-29 在 QEMU 10.0.13 TCG、Linux 6.12.122+deb13-amd64、systemd 257.13 和 95 个 Debian 13 基础包上完成五次启动。初测 D-Bus 启动失败，调整客机文件创建权限后重测，D-Bus 正常启动，findmnt 输出预期的三列并出现串口登录提示。回滚后重现原设备超时。原始、备份和回滚 fstab 的 SHA-256 均为 `48225b1bd7daf560615d26c34cb3c56c1e54d31d71179301c1eda0386639f25b`，修复后为 `67352b6085e1e873b84010741e669842dcee57cf50c2ec0189ab0cec6eda506c`。实验临时屏蔽了硬件数据库更新服务以控制仿真耗时。

## v3.8.46 Debian 13 ARM64 串口验证

按 v3.8.33 准备 AArch64 内核和救援环境。另用 Debian 13 arm64 的受信任索引准备 v3.8.44 所列基础包，使用独立的空状态文件、缓存目录及 `-o APT::Architecture=arm64`。目标基础包目录与救援工具目录分开。

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64-debian /path/to/arm64 /path/to/arm64-base-debs
```

QEMU virt 的救援和目标系统逐次检查 aarch64 标记。修复后的串口还须包含 Debian 的 ttyAMA0 横幅，拒绝混入 amd64 的 ttyS0 记录。采用 320 MiB 根分区和 64 MiB 启动分区，直接加载内核。硬件、原厂固件和登录认证留待独立验证。

2026-12-29 使用 QEMU 10.0.13 TCG、Linux 6.12.122+deb13-arm64、systemd 257.13 和 95 个 ARM64 基础包完成五次启动。打包版 syst 在 AArch64 救援环境中完成预览、修复及回滚。修复后显示预期的 /boot、UUID 和 ext4，出现 ttyAMA0 登录提示。回滚后重现设备超时及 boot.mount 依赖失败。预览和目标试启动均未更改输入镜像。两次写入后的启动分区逐字节保持不变，四份 fstab 的摘要与上述 amd64 记录一致。

## v3.8.54 Debian 13 amd64 盘内 UEFI 引导

将 v3.8.32 的 OVMF、GRUB 和 FAT 工具加入 v3.8.44 的主机工具目录。准备同版本的 Debian 基础包及依赖，确认主机工具目录内的 mke2fs 和 debugfs 可用。普通用户从仓库根目录运行以下命令。

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools debian-efi /path/to/amd64-base-debs
```

三次目标启动均从全新的固件变量副本开始，QEMU 不指定外部内核。OVMF 从 64 MiB EFI 分区加载 BOOTX64.EFI，GRUB 从同一分区加载内核和实验 initramfs。客机先检查 /sys/firmware/efi，再切到 320 MiB 根分区启动 systemd。目标启动使用临时写层并核对输入摘要。此处故障只涉及 fstab 的 /boot/efi 引用，引导器本身完好。

两个救援客机仍直接加载内核。打包版 syst 预览后经确认把 C707-7421 改为 C707-7420，回滚时核对备份及审计记录。两次操作的完整 EFI 分区都须与原始分区逐字节一致。登录提示仅表示已到 getty，未验证用户认证、发行版安装器生成的 initramfs、Secure Boot 或实体机。

2026-12-30 在 QEMU 10.0.13 TCG、OVMF 2025.02、GRUB 2.12、Linux 6.12.122+deb13-amd64 和 Debian 13 基础用户空间完成五次启动。原始与回滚副本均等待 /dev/disk/by-uuid/C707-7421 超时并报告 boot-efi.mount 依赖失败。修复后 findmnt 返回 `/boot/efi C707-7420 vfat`，随后 ttyS0 出现登录提示。三次目标启动输入摘要不变，救援预览未改盘，EFI 分区、备份、审计复核通过。

原始、备份和回滚 fstab 的 SHA-256 均为 `4adf1c96494481b3f5361e245e3438fb0285c63d7607eb31c138ee7265e298eb`，修复后为 `1abaef85f5a12f99a7026a458f1e3479d1c0f2323856fe76924174759e66b247`。将三份目标串口日志分别作为临时 boot.log 交给打包版 probe.offline_logs，两次故障均命中历史线索 boot_dependency，修复日志未命中。两行彩色依赖错误用 syst search 查询均首选 boot.mount。

## v3.8.55 Debian 13 ARM64 盘内 UEFI 引导

按 v3.8.34 准备 AAVMF 与 GRUB 工具，按 v3.8.46 准备 ARM64 救援环境及 Debian 基础包。在 amd64 主机上以普通用户从仓库根目录运行。

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64-debian-efi /path/to/arm64 /path/to/arm64-base-debs
```

目标从 96 MiB EFI 分区的 BOOTAA64.EFI、内核和实验 initramfs 启动。除 amd64 盘内引导的验证条件外，逐次检查五个客机的 aarch64 标记，修复后须有 ttyAMA0 横幅。只覆盖 QEMU virt，不代表原板固件或原生硬件。

2026-12-30 实测通过。AAVMF 从 BOOTAA64.EFI 加载 GRUB，进入 Debian 13，内核为 6.12.122+deb13-arm64。初始与恢复后均等待 C707-7421 超时并出现 boot-efi.mount 依赖失败。修复后看到 `/boot/efi C707-7420 vfat` 和 ttyAMA0 登录提示，未登录。两次预览保持副本摘要不变，备份与回滚后的 fstab 和原件一致，EFI 分区两次逐字节比较通过。打包版离线探针在初始及回滚日志识别 boot_dependency，查卡首项均为 boot.mount，修复后未报信号。

## v3.8.68 复核挂载证据

2026-12-30，v3.8.67 在 x86_64 最小 EFI 客机用 6.12.122 内核复测通过。重建环境后，v3.8.68 用 QEMU 10.0.13 和 6.12.117+deb13-amd64 内核重新运行 `efi` 模式。两次预览不改盘，确认修复后成功挂载，回滚后再次报告 `mount: /boot/efi: can't find UUID=C707-7421.`。EFI 分区逐字节一致。原始、备份及回滚 fstab 的 SHA-256 均为 `968fba5c8ae5f3ba39686cf90c43113b6e0df658a6f0dd6a5193cd35cc8766c5`。只验证最小客机，未复用上轮日志。

## v3.8.69 Debian 13 独立 /boot 与 EFI 分区

沿用 amd64 Debian 基础包、OVMF 和 GRUB 工具，使用普通用户执行。

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools debian-split-efi /path/to/base-debs
```

目标是实验生成的 GPT 镜像。第一分区为 320 MiB ext4 根，第二分区为 64 MiB EFI 系统分区，第三分区为 96 MiB ext4，挂在 /boot。ESP 只放 BOOTX64.EFI。GRUB 按第三分区 UUID 加载带版本的内核与实验 initrd.gz。三次目标引导均通过盘内文件，救援客机仍直接加载内核。修复及回滚后分别逐字节比较两个启动分区。

2026-12-30 在 QEMU 10.0.13 TCG、Debian 13 amd64、6.12.117+deb13-amd64 验证。原始与回滚启动都先成功挂载 /boot，再等待 C707-7421 超时并发生 boot-efi.mount 依赖失败。打包版修复后，findmnt 分别报告 /boot 的 ext4 UUID 和 /boot/efi 的 C707-7420 vfat，出现 ttyS0 登录提示。仅验证挂载引用，不修复 GRUB 本身，未执行登录认证。

验证时首轮在五次客机关机后，摘要命令误选了 kernel/efi 目录。改为单列内核与 initrd 后，在同一实验目录重跑摘要与验收阶段通过。原始、备份和还原配置的 SHA-256 均为 `7c4817a6e1606785a4449262bef1bc3c35239496fb28fa494db810401574468c`。打包版历史日志探针及离线查卡在故障和回滚日志检出 boot_dependency 和 boot.mount，修复日志无告警。

### ARM64 三分区盘内引导

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64-debian-split-efi /path/to/arm64 /path/to/arm64-base-debs
```

2026-12-30 在 QEMU 10.0.13 TCG virt、AAVMF、Debian 13 arm64、6.12.117+deb13-arm64 上验证。根分区 320 MiB，ESP 与独立 ext4 启动分区各 96 MiB。AAVMF 从 ESP 加载 BOOTAA64.EFI，GRUB 从独立启动分区加载内核和 initrd。救援客机直接加载内核，使用打包版 CLI 预览、确认写入、再次预览并回滚。

原始和恢复启动均挂载 /boot 后等待 C707-7421 超时。修复后 findmnt 确认 /boot 对应第三分区 ext4、/boot/efi 对应 C707-7420 vfat，出现 ttyAMA0 登录提示。修复与还原后两个启动分区均与初始镜像逐字节相同。未测试登录认证或物理 ARM 板。

### 父挂载失败，ESP 引用正确

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools debian-parent-efi /path/to/amd64-base-debs
```

与 amd64 三分区实验使用相同的 OVMF 和盘内 GRUB 布局。只在根分区 fstab 中把 /boot 的 ext4 UUID 写错，保持 /boot/efi 的 C707-7420 不变。2026-12-30 在 Debian 13 amd64、6.12.117+deb13-amd64、QEMU 10.0.13 TCG 下，启动时 systemd 等待父设备超时，同时出现 boot.mount 和 boot-efi.mount 依赖失败。

救援客机中打包版 `syst repair --case demo --uuid 22222222-2222-4222-8222-222222222222` 仅预览，确认后仅改动父挂载引用。修复后的目标引导报告两个正确的 UUID 和文件系统，出现 ttyS0 登录提示。回滚后再现两条依赖失败。前后比对两个启动分区的原始字节及备份、审计摘要。未验证用户登录或实体机。

### ARM64 父挂载故障

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64-debian-parent-efi /path/to/arm64 /path/to/arm64-base-debs
```

2026-12-30，QEMU 10.0.13 TCG virt、AAVMF、GRUB、Debian 13、6.12.117+deb13-arm64。三分区布局与 ARM64 ESP 失配用例一致。完整 UUID 来自生成的副本和分区清单，串口中的截断名称只作超时佐证。原始和回滚引导均在 /boot 的设备超时后发生父子挂载依赖失败。修正 /boot 后两个实际挂载点、UUID 和类型匹配，串口到达 ttyAMA0 登录提示，未认证。仅在 QEMU 验证。

## v3.9.0 同一案例的证据

每次运行生成随机编号，写入实验 fstab 的注释和五段串口日志的首行。注释随配置备份和恢复，因此同一场景不同运行的配置摘要会不同。旧版文档中的固定摘要仅用于对应的旧记录。目录内保留以下文件即可离线执行[修复证据对比](../doc/usage.md#修复证据对比)，不必复制镜像。

- `baseline.log`、`fix.log`、`fixed.log`、`back.log`、`restored.log`
- `bootroot/etc/fstab`、`fixed.fstab`、`restored.fstab`、`original.bak`
- `audit.jsonl`、`evidence.sha256`

本地保存这些材料。对外仅分享命令输出的脱敏结论。对比工具不会重读分区字节，分区不变由实验脚本在每次写入后单独比对。

ARM64 TCG 的 `arm64-debian-split-efi` 场景曾在 30 秒内未识别正常的父设备。该场景现在给两个设备各 90 秒等待时间，单次目标启动上限 300 秒。如果日志同时包含父挂载依赖失败，仍须保留为证据不足，不能用子挂载失败代替单独的 ESP 故障。

## ARM64 U-Boot 与 extlinux

在最小 ARM64 演练环境的主机工具目录追加解包 Debian 的 u-boot-qemu（含 usr/lib/u-boot/qemu_arm64/u-boot.bin）。ARM64 文件目录需包含 util-linux 的 blkid、fdisk 的 sfdisk、mount、busybox-static、Python 3.13、库和已运行 depmod 的单一内核。使用未压缩的 ARM64 Image，实验文件名为 vmlinuz-版本号。

```sh
bash lab/qemu-fstab.sh --run /path/to/host-tools arm64-uboot /path/to/arm64
syst repair-report compare /path/to/retained-workspace --json
```

三次目标启动使用 QEMU virt、U-Boot 和只读 GPT 副本，不传 -kernel、-initrd 或 -append。盘内第二分区为 128 MiB ext4，标记为可启动。U-Boot 先尝试 EFI 管理器和 fw-cfg，未找到后回退到 virtio 第二分区。判据要求日志依次包含 U-Boot 版本、第二分区的 extlinux 菜单与启动方式、同版本内核与 initrd 的读取、实验启动参数、内核移交和客机标记。只有修复与回滚使用直接加载的救援内核。

运行后用 `syst capabilities --target DIR --json` 检查独立的目标目录副本时，将该实验的 kernel 目录内容放在副本的 boot 目录。菜单内的路径相对于这个启动分区。只读检查不能确认固件实际选择了哪一项。仅覆盖实验固件、最小 init 和挂载，不验证实体板、Secure Boot、systemd 或登录。

## RISC-V 64 位最小客机

在上面的 amd64 工具目录中额外解包 Debian 13 的 qemu-system-riscv 和 opensbi，保留 usr/share/qemu 下的固件链接。独立的 riscv64 目录解包同发行版的 linux-image-6.12.117+deb13-riscv64、busybox-static、python3.13、fdisk、mount、util-linux、libblkid1 及其依赖。用工具目录的 depmod 生成客机模块索引，不能使用宿主模块目录。

```sh
T=/path/to/host-tools
G=/path/to/riscv64
LD_LIBRARY_PATH="$T/usr/lib/x86_64-linux-gnu" "$T/usr/sbin/depmod" -b "$G/usr" 6.12.117+deb13-riscv64
bash lab/qemu-fstab.sh --run "$T" riscv64 "$G"
```

virt 机型、rv64 CPU 和 OpenSBI，QEMU 直接加载 Image 及救援 initramfs。根与 /boot 各为 64 MiB 的 ext4。目标的最小 init 执行真实挂载，救援阶段保留两次整盘 SHA-256 核对，单次救援上限 420 秒。启动与救援的五份日志均需出现来自 uname 的 SYST-RISCV64。仅覆盖该虚拟平台上的挂载修复，不涉及板卡固件、盘内引导程序、systemd 或登录。

## RISC-V OpenSBI 和 U-Boot

在上述 RISC-V 客机工具目录再解包 u-boot-qemu 2025.01-3+deb13u1，使用 qemu-riscv64_smode/u-boot.bin。

```sh
bash lab/qemu-fstab.sh --run "$T" riscv64-uboot "$G"
```
目标启动时，QEMU 提供 OpenSBI 和 S 模式 U-Boot。后者从第 2 个分区读取 extlinux.conf、vmlinux 和 initrd.img。此分区为 128 MiB，设置 GPT LegacyBIOSBootable 属性。两次救援仍由 QEMU 直接加载内核与救援 initramfs。证据对比核对三次目标启动中的 OpenSBI、U-Boot、virtio 0:2、菜单、同版本内核与 initrd、串口参数、内核进入点和客机标记。仅覆盖此 QEMU virt 配置和最小 init。

## RISC-V Debian 13 systemd

沿用 riscv64 客机工具目录和主机工具目录。另用配置为 riscv64 的隔离 Debian 13 APT 索引，按上文 Debian 13 systemd 的空状态文件和下载清单准备基础包，确认 deb 仅含 riscv64 或 all。不要把宿主依赖混入客机。预留 4 GiB。

    bash lab/qemu-fstab.sh --run "$T" riscv64-debian "$G" "$base/debs"

QEMU virt 直接加载内核和救援 initramfs，通过 switch_root 启动 systemd。使用临时写层，检查三次目标启动前后镜像摘要。两次救援在独立客机中预览，确认后只改案例副本。单阶段限时 420 秒。五次启动均要求 RISC-V 客机标记。修复前与回滚后要看见错误 UUID 超时和 boot.mount 依赖失败，修复后要求 findmnt 给出正确的 /boot、UUID 及 ext4，串口 ttyS0 到达登录提示。没有验证密码、会话、包安装脚本或实体硬件。
