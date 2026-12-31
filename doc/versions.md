# 版本编号调整对照

## v3.8 系列按主题查找

下表覆盖 v3.8.1 至 v3.8.81，每个修订号按主要用途归入一行。可在[逐版更新日志](../CHANGELOG.md)搜索完整版本号。表内节点标出能力发生变化的位置，旧版安装包、标签和提交号保持原样。

| 主题 | v3.8 的修订号 | 关键节点 |
|---|---|---|
| Linux 发行版与启动诊断 | 7–10、15–16、21–23、48、70、81 | .8–9 扩大发行版矩阵，.21 加入 SLES，.23 核对 Armbian，.81 核对 GRUB 与 BLS 实际引用 |
| 副本修复与启动验证 | 29–34、43–46、54–56、58、66–69、71、74、78 | .30 首次打包版 QEMU 回归，.33 扩展 ARM64，.44 引入 systemd，.54–55 串联盘内 UEFI，.69 与 .71 验证三分区，.74 与 .78 区分父挂载故障 |
| Windows、macOS 与可移动介质 | 19、35–37、49–50、53、59–60、77、79 | .36 核对 BCD 根单元，.37 读取二进制版本声明，.50 与 .53 校验 Mach-O 与 PE，.77 与 .79 加入托管文件头和内存演练检查 |
| 个人卡与声明式规则 | 6、11–12、14、18、24、28、39–41、57、73 | .11 比较 Linux 目录报告，.12 生成规则模板，.24 绑定个人卡摘要，.28 比较历史日志，.73 复核配对结论 |
| 故障卡与历史信号 | 1、4、26–27、38、47、61 | .26 与 .38 区分服务身份和命名空间异常，.27 区分块请求错误，.47 与 .61 补充启动挂载证据 |
| 检索、模型与证据排序 | 5、13、20、25、42、62、65、72、76、80 | .13 支持本机向量服务，.42 区分当前与历史证据，.76 处理多行挂载错误，.80 隔离默认模型缓存 |
| 打包、交互与语言 | 2–3、17、51–52、63–64、75 | .17 增加启动文件简报，.51 提供下一步指引，.64 适配窄屏，.75 标明 BIOS 验证范围 |

从 v3.9.0 开始，同一能力的代码、反例、文档和跨平台验证按可交付范围合并。新增独立入口或能力升次版本并归零修订号，维护和修复继续升修订号。

## 2026-12-26 编号对照

2026-12-26 统一 `v3.0.0` 之后的版本号。`v3.0.0`、`v3.0.1` 和 `v3.1.0` 保持不变。个人卡交换从 `v3.1.0` 开始，独立的 Windows / macOS 引导文件检查从新版 `v3.2.0` 开始。

**旧版与新版的 `v3.2.0`、`v3.2.1` 指向不同提交。** 请结合原提交号确认来源。旧包保留原编号和校验值，建议重新下载对应新版本。旧克隆里的本地标签可能仍指向原提交，可用 `git ls-remote --tags origin` 核对。

| 原编号 | 现编号 | 原提交 | 变更 |
|---|---|---|---|
| v3.2.0 | [v3.1.1](https://github.com/AIE34/SysTraveler/tree/v3.1.1) | [`9b1dbf2`](https://github.com/AIE34/SysTraveler/commit/9b1dbf2447c151b90436b4354f9dc85c49d1b90e) | 提供通用 Python 包和跨平台同包验收 |
| v3.2.1 | [v3.1.2](https://github.com/AIE34/SysTraveler/tree/v3.1.2) | [`6286b42`](https://github.com/AIE34/SysTraveler/commit/6286b427e8684e318d39e0a29261e2914156dac7) | 指定目标定位失败时禁止改用其他候选 |
| v3.3.0 | [v3.1.3](https://github.com/AIE34/SysTraveler/tree/v3.1.3) | [`7c92de8`](https://github.com/AIE34/SysTraveler/commit/7c92de8190fb6e37bd0522a347beddacfd7d8d44) | 增加自检简洁视图并区分自动候选与指定目标 |
| v3.4.0 | [v3.1.4](https://github.com/AIE34/SysTraveler/tree/v3.1.4) | [`f255c34`](https://github.com/AIE34/SysTraveler/commit/f255c3480f607831532bbfcd596d9f43314dc802) | 增加离线 RAG 与模型配置自检 |
| v3.5.0 | [v3.2.0](https://github.com/AIE34/SysTraveler/tree/v3.2.0) | [`d3d9815`](https://github.com/AIE34/SysTraveler/commit/d3d98150a73e8b795106eabed5a33f4a16e94e56) | 只读核对 Windows 和 macOS 系统与引导文件 |
| v3.5.1 | [v3.2.1](https://github.com/AIE34/SysTraveler/tree/v3.2.1) | [`e56a7d8`](https://github.com/AIE34/SysTraveler/commit/e56a7d899b326dab4a7a38434eda33c438b72c6d) | 减少 ARM64 EFI 启动日志误报并补充知识卡反例 |
| v3.5.2 | [v3.2.2](https://github.com/AIE34/SysTraveler/tree/v3.2.2) | [`d94b3ec`](https://github.com/AIE34/SysTraveler/commit/d94b3ec5d57962f59fe6c744c01f0e7dfe31f1c1) | 修复跨平台读取 Windows 和 EFI 目录时的大小写漏检 |
| v3.5.3 | [v3.2.3](https://github.com/AIE34/SysTraveler/tree/v3.2.3) | [`81b5380`](https://github.com/AIE34/SysTraveler/commit/81b5380435ad6c5e24338283a4471eb45852d279) | 优化个人卡导入预览与平台字段匹配 |
| v3.5.4 | [v3.2.4](https://github.com/AIE34/SysTraveler/tree/v3.2.4) | [`174a052`](https://github.com/AIE34/SysTraveler/commit/174a052d99fa552851927d783bc4690293cf0c14) | 修正 dracut 救援镜像和内核配对误报 |
| v3.5.5 | [v3.2.5](https://github.com/AIE34/SysTraveler/tree/v3.2.5) | [`6b69bfe`](https://github.com/AIE34/SysTraveler/commit/6b69bfe583b4849a8272087045bad0bc4a61e0a3) | 修正 GRUB 引号、注释和多镜像参数解析 |
| v3.5.6 | [v3.2.6](https://github.com/AIE34/SysTraveler/tree/v3.2.6) | [`8d02a3f`](https://github.com/AIE34/SysTraveler/commit/8d02a3f2e066f4ed1292158746b70e5cadbe95a9) | 纠正 BLS 配置证据不足时的正常误判 |
| v3.5.7 | [v3.2.7](https://github.com/AIE34/SysTraveler/tree/v3.2.7) | [`6ddf667`](https://github.com/AIE34/SysTraveler/commit/6ddf667cdcdb9673af183430640150cab38f6ffd) | 避免空配置及截断 GRUB 路径导致引导健康误判 |
