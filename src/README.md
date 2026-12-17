# 核心引擎

`__main__.py` 负责终端与 JSON，`host.py` 读取主机信息，`storage.py` 识别设备、保护系统盘并复核候选。

`service.py` 管理 systemd 服务。后台仅接受本地固定扫盘请求，手选路径留在客户端。以下为 openEuler 管理员首次安装步骤，默认允许 wheel 组连接。

```sh
mkdir -p dist
python3 -m zipapp src -p '/usr/bin/python3 -I' -o dist/syst
sudo install -m 0755 dist/syst /usr/local/bin/syst
sudo install -m 0644 packaging/syst.service /etc/systemd/system/syst.service
sudo systemctl daemon-reload
syst start
syst
```
