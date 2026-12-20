# 外部资源与安装介质

[外部资源清单](sources.json)只记录来源和校验信息。基础检测可离线使用。虚拟启动需要 QEMU 和 qemu-img，清单包含实验机所用版本。实验机基础镜像可按需从上游获取，下载后核对 SHA-256。

镜像、模型、驱动、外部知识库和第三方工具保存在仓库外。未定的版本不预填，后续按架构、系统版本、许可和校验值逐项确认。清单不会自动执行下载或安装。

## Debian 13.6 amd64 最小安装

使用 [Debian 官方归档](https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/) 中的 `debian-13.6.0-amd64-netinst.iso`。[官方校验清单](https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/SHA512SUMS) 对应的 SHA-512 固定在 [installer.py](../src/installer.py)。ISO 仅存救援机 `/var/lib/syst/images/`，使用相同文件名，目录和文件由 root 管理。请通过可信渠道获取并验证镜像。更换版本需重新验证分区及安装流程。


## 运维知识来源

当前随包提供[自编故障卡](../src/casebook.py)，未打包第三方文档或告警库。下列项目均标注 Apache-2.0，供后续筛选和追溯。

- [Prometheus Operator Runbooks](https://github.com/prometheus-operator/runbooks) 提供故障含义和排查步骤。以 [inode 耗尽](https://runbooks.prometheus-operator.dev/runbooks/node/nodefilesystemalmostoutoffiles/) 为例，先分清文件数量和数据块，再核对对应挂载点。离线单次读数不能用于预测耗尽时间。
- [node_exporter](https://github.com/prometheus/node_exporter) 的 [node-mixin](https://github.com/prometheus/node_exporter/tree/master/docs/node-mixin) 提供主机告警规则。引用时应核对指标单位、持续窗口和采集前提。没有连续采样的离线盘不能套用在线告警结论。

新增外部材料时记录上游版本、路径、许可证和变更。每张卡保留一种可检验的原因、常见说法、报错关键词、排除条件与只读检查。第三方原文不作为项目自编内容发布。
