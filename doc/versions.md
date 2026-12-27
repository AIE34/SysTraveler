# 版本编号调整对照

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
