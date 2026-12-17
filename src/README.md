# 核心引擎

`__main__.py` 负责终端与 JSON，`host.py` 读取主机信息，`storage.py` 识别设备、保护系统盘并复核候选。

在 Linux 仓库根目录打包单文件命令。仅打包干净的源码目录，安装前先检查内容。

```sh
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
sudo install -m 0755 dist/syst /usr/local/bin/syst
sudo syst
```
