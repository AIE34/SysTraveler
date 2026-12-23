# 外部资源与安装介质

[外部资源清单](sources.json)记录来源、版本与校验信息，其中 `components` 与客户端[下载模块](../src/downloads.py)保持一致。脚本模式无需额外模型。本地方式可按需获取 GGUF 模型并另备 [推理适配器](../scripts/README.md)，联网方式需在系统设置配置语言模型与向量模型服务。虚拟启动需要 QEMU 和 qemu-img，Linux 下优先通过 `dnf` 验签安装。实验机基础镜像可按需获取并自动核对 SHA-256 / SHA-512。

镜像、模型、驱动、外部知识库和第三方工具保存在仓库外。仅固定了官方/实测摘要的条目开放直接 HTTPS 下载校验；未固定摘要的模型仅给出上游获取说明；驱动页区分 VMware 虚拟显卡与物理 GPU，不会自动下载或安装来历不明的 `.ko` 模块。清单不会在启动时自动下载或安装。

## Debian 13.6 amd64 最小安装

使用 [Debian 官方归档](https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/) 中的 `debian-13.6.0-amd64-netinst.iso`。[官方校验清单](https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/SHA512SUMS) 对应的 SHA-512 固定在 [installer.py](../src/installer.py)。ISO 仅存救援机 `/var/lib/syst/images/`，使用相同文件名，目录和文件由 root 管理。请通过可信渠道获取并验证镜像。更换版本需重新验证分区及安装流程。


## 运维知识来源

当前随包提供[自编故障卡](../src/casebook.py)，未打包第三方文档或告警库。下列项目均标注 Apache-2.0，供后续筛选和追溯。

- [Prometheus Operator Runbooks](https://github.com/prometheus-operator/runbooks) 提供故障含义和排查步骤。以 [inode 耗尽](https://runbooks.prometheus-operator.dev/runbooks/node/nodefilesystemalmostoutoffiles/) 为例，先分清文件数量和数据块，再核对对应挂载点。离线单次读数不能用于预测耗尽时间。
- [node_exporter](https://github.com/prometheus/node_exporter) 的 [node-mixin](https://github.com/prometheus/node_exporter/tree/master/docs/node-mixin) 提供主机告警规则。引用时应核对指标单位、持续窗口和采集前提。没有连续采样的离线盘不能套用在线告警结论。

### 已整理的节点排障资料

以下条目基于 Prometheus Operator Runbooks 的排查主题重新编写，保留可核查的上游链接。没有复制告警表达式或把连续监控的阈值用于离线判定。

| 上游主题 | 案例编号 | 需要核对的区别 |
|---|---|---|
| [可用文件数](https://runbooks.prometheus-operator.dev/runbooks/node/nodefilesystemalmostoutoffiles/) 和 [可用空间](https://runbooks.prometheus-operator.dev/runbooks/node/nodefilesystemalmostoutofspace/) | disk.inode、disk.space | 文件数量与数据块 |
| [阵列降级](https://runbooks.prometheus-operator.dev/runbooks/node/noderaiddegraded/) | disk.raid | 降级、同步和单盘错误 |
| [时钟未同步](https://runbooks.prometheus-operator.dev/runbooks/node/nodeclocknotsynchronising/) | clock.sync | 配置异常与上游不可达 |
| [文件描述符上限](https://runbooks.prometheus-operator.dev/runbooks/node/nodefiledescriptorlimit/) | service.fdglobal | 全机文件表与单进程限制 |
| [连接跟踪容量](https://runbooks.prometheus-operator.dev/runbooks/node/nodehighnumberconntrackentriesused/) | network.conntrack | 新连接受阻与带宽拥塞 |
| [接收错误](https://runbooks.prometheus-operator.dev/runbooks/node/nodenetworkreceiveerrs/) 和 [发送错误](https://runbooks.prometheus-operator.dev/runbooks/node/nodenetworktransmiterrs/) | network.rx、network.tx | 历史累计和当前增量 |

新增外部材料时记录上游版本、路径、许可证和变更。每张卡保留一种可检验的原因、常见说法、报错关键词、排除条件与只读检查。第三方原文不作为项目自编内容发布。
