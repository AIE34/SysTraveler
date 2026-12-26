# 通用包与救援端构建

在仓库根目录使用 Python 3.11 或更高版本运行 `python scripts/package_local.py --build --verify`。默认目录为 `dist/3.2.7-local`。重复构建请使用新的 `--suffix`，避免覆盖既有产物。

解压分发包后，Windows 运行 `py -3 -X utf8 syst --version`，Linux 和 macOS 运行 `python3 -X utf8 syst --version`。包中不含 Python、模型、QEMU 或磁盘工具。完整救援端的安装方式见[源码说明](../src/README.md)，外部依赖见[资源清单](../catalog/README.md)。
