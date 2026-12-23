# Ubuntu 启动故障复现与修复

在可信 Ubuntu 24.04 云镜像的独立副本上，只改变 `/boot` 的 UUID。错误组应出现挂载依赖失败，修复组需同时出现串口登录提示和正确的实际挂载。

[演示视频](demo.mp4)摘录本次独立副本的实际输出，省略等待时间。视频从已校验的镜像副本开始，不包含故障状态的试启动。下面给出从只读克隆开始的完整复现步骤。

## 准备与注入

在 x86_64 openEuler 实验机安装本版 syst、util-linux、QEMU 和 qemu-img。使用带独立 ext4 启动分区、原始 `LABEL=BOOT` 配置及串口输出的 GPT 测试盘。救援根分区预留整盘容量加 4 GiB。以下准备命令从仓库根目录执行，先核实盘符。

```sh
syst scan
sudo python3 -I tests/repair_lab.py demo --clone "${ROOT_DEVICE:?请先核对并设置目标根分区设备路径}"
sudo python3 -I tests/repair_lab.py demo --inject
sudo python3 -I tests/repair_lab.py demo --boot
```

克隆只读打开源盘，拒绝已占用或受保护的盘。后两步只接触 `/var/lib/syst/cases/demo`。注入脚本在副本内增加一次性启动服务，用 findmnt 将挂载证据写到串口。出现紧急模式时启动测试返回 1，须核对报错内容。

## 检测与修复

1. `syst repair --case demo` 显示风险时返回 1。核对失配行和副本分区，确认哪个分区保存了启动文件。
2. `syst repair --case demo --uuid <UUID>` 预览差异。确认仅替换一处引用，再加 `--apply` 并输入副本名。
3. `syst repair --case demo --verify` 先重新检查 fstab，再通过无网卡的 QEMU 临时写层启动。仅静态匹配或仅出现登录提示均不足以通过。
4. 重现故障时，用 `syst repair --case demo --rollback --apply` 恢复修复前的配置。当前文件与备份记录不符时停止。备份和 `audit.jsonl` 保存在副本目录。

## 边界

只对受信实验盘执行。挂载使用内核 ext4 驱动，私有挂载空间无法隔离恶意文件系统。本例不写原盘，不处理缺失数据盘、可选挂载、加密卷或多系统冲突。
