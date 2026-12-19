# 外部资源与安装介质

[外部资源清单](sources.json)只记录来源和校验信息。基础检测可离线使用。虚拟启动需要 QEMU 和 qemu-img，清单包含实验机所用版本。实验机基础镜像可按需从上游获取，下载后核对 SHA-256。

镜像、模型、驱动、知识库和第三方工具保存在仓库外。未定的版本不预填，后续按架构、系统版本、许可和校验值逐项确认。清单不会自动执行下载或安装。

## Debian 13.6 amd64 最小安装

使用 [Debian 官方归档](https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/) 中的 `debian-13.6.0-amd64-netinst.iso`。[官方校验清单](https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/SHA512SUMS) 对应的 SHA-512 固定在 [installer.py](../src/installer.py)。ISO 仅存救援机 `/var/lib/syst/images/`，使用相同文件名，目录和文件由 root 管理。请通过可信渠道获取并验证镜像。更换版本需重新验证分区及安装流程。
