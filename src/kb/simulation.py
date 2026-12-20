"""隔离模拟启动诊断卡。空证据码仅供手动检索。"""
from .model import card

CARDS = (
    card('guest.controller', 'virt_controller', '虚拟控制器与原机不一致', '模拟启动找不到 virtio 硬盘', '不能由副本失败推断原机硬盘损坏', '比较模拟总线和原机驱动'),
    card('guest.serial', 'silent', '模拟启动串口无输出', 'QEMU 黑屏，串口没有登录提示', '缺失控制台输出不说明无法启动', '检查 console 参数和虚拟机运行状态'),
    card('guest.firmware', 'virt_firmware', '模拟固件模式不匹配', 'QEMU no bootable device，UEFI 与 BIOS 不匹配', '不能据此认定启动分区损坏', '核对模拟固件和原机分区方案'),
)
