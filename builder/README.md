# 构建与制盘

当前 CLI 使用 Python zipapp 打包，见[构建与安装](../src/README.md)。构建产物为 `dist/syst`，可通过 `python3 -I dist/syst --version` 核对版本。

v3.0.0 交付源码、构建步骤与可复现本地打包脚本（`scripts/package_local.py`），部署到已有 openEuler 环境。包内保留 Python 模块与内置知识，模型服务独立部署；当前不适配 Windows。构建前运行 `python3 -B -m unittest discover -s tests`，构建后核对 `syst --version` 和 `syst skills --json`。外部依赖见[资源清单](../catalog/README.md)。
