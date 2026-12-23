"""隔离模拟启动诊断卡。空证据码仅供手动检索。"""
from .model import card

CARDS = (
    card('guest.controller', 'virt_controller', '虚拟控制器与原机不一致', '模拟启动找不到 virtio 硬盘', '不能由副本失败推断原机硬盘损坏', '比较模拟总线和原机驱动',
         user_phrases=('原机能认盘，模拟启动却找不到硬盘',), questions=('原机使用的硬盘接口与模拟环境一样吗？',),
         probes=('probe.simulation',),
         route='先核对模拟总线和镜像内驱动；若仅副本失败，不据此修改原盘'),
    card('guest.serial', 'silent', '模拟启动串口无输出', 'QEMU 黑屏，串口没有登录提示', '缺失控制台输出不说明无法启动', '检查 console 参数和虚拟机运行状态',
         user_phrases=('模拟启动一直黑屏也看不到登录提示',), questions=('之前同一副本能看到串口输出吗？',),
         probes=('probe.simulation',),
         route='先确认虚拟机是否仍运行，再核对控制台输出位置；无串口输出不等于启动失败'),
    card('guest.firmware', 'virt_firmware', '模拟固件模式不匹配', 'QEMU no bootable device，UEFI 与 BIOS 不匹配', '不能据此认定启动分区损坏', '核对模拟固件和原机分区方案',
         user_phrases=('模拟启动说没有可启动的设备',), questions=('原机使用哪种启动方式？',),
         probes=('probe.simulation',),
         route='先核对虚拟固件和原机启动方式，匹配后再查启动分区，不改原机固件'),
    card('guest.network', 'virt_network', '模拟环境网络隔离导致服务等待', '隔离 QEMU 无外网，network-online 超时', '隔离副本断网属于安全策略，不能推断原机网络故障', '区分隔离网络等待与原机核心启动失败',
         user_phrases=('模拟启动时一直卡在等网络连接',), questions=('这次模拟启动是不是特意断开了外网？',),
         probes=('probe.simulation',),
         route='隔离副本无外网时不要把联网服务超时归因给原机网络，只核对核心挂载与本地服务'),
    card('guest.display', 'virt_display', '模拟环境图形界面未启动', '虚拟显卡或无头串口导致桌面管理器退出', '文本串口已出现登录提示说明底层系统已启动', '区分图形显示服务退出与系统启动失败',
         user_phrases=('模拟启动进不了桌面，只看到文字终端',), questions=('串口终端里能看到登录提示吗？',),
         probes=('probe.simulation',),
         route='串口已就绪时优先核对核心服务和修复项，不把虚拟显卡差异当成原机桌面损坏'),
    card('guest.timeout', 'virt_slow', '模拟环境无硬件加速导致启动超时', '无 KVM 回退软件仿真，开机极慢触发超时', '软件仿真慢于原机不代表原机卡死', '核对宿主机虚拟化加速状态和串口进度',
         user_phrases=('模拟启动慢得像卡死，一直在等启动任务',), questions=('宿主机有没有开启硬件虚拟化加速？',),
         probes=('probe.simulation',),
         route='无 KVM 加速时优先核对串口是否仍在推进，不把软件仿真超时直接当原机死锁'),
)
