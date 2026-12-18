# 核心引擎

`__main__.py` 负责终端与 JSON，`host.py` 读取主机信息，`storage.py` 识别设备、保护系统盘并复核候选。

`observe.py` 采样本机资源，`offline.py` 分析目标证据。`service.py` 负责本地扫盘、经清单复核的设备评估和本机滚动采样，手选目录由客户端读取。以下为 openEuler 管理员首次安装步骤，默认允许 wheel 组连接。升级后运行 `syst restart`。

```sh
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
sudo install -m 0755 dist/syst /usr/local/bin/syst
sudo install -m 0644 packaging/syst.service /etc/systemd/system/syst.service
sudo systemctl daemon-reload
syst start
syst
```
