# tests

v1.0.1 在 Windows 运行 21 项单元测试，并识别当前系统和两份 VMware 配置。openEuler 使用临时目录验证 Windows 标识、VMX 手选和编号确认，未实测裸 NTFS 分区读取。

仓库根目录运行 `python3 -B -m unittest discover -s tests -v`。测试使用模拟设备，不需要 root 或网络。

2026-12-17 在 VMware 的 openEuler 24.03 LTS SP3 上验证了系统盘保护、空白盘排除和 CLI 交互。另用 32 MiB 临时 ext4 文件放置模拟系统标识，绑定只读 loop 后执行选择、确认，前后 SHA-256 一致。未验证真实第二套系统的启动或修复。
