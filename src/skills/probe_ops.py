"""只读专项探针实现。严格隔离本机、离线目标与模拟报告，不执行写盘或任意命令。"""
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import time
from typing import Callable


@dataclass(frozen=True)
class StaticTarget:
    """只接受本地绑定的目标读取器，模型或上层不能指定设备或任意路径。

    reader(相对路径) 返回文本；缺失、非普通文件或超限返回 None，可抛 OSError。
    rows/target/filesystem 来自本次已锁定的扫描，供挂载与根引用核对。
    copy=True 表示读取挂载的工作副本，不视为原盘当前状态。
    """
    reader: Callable
    mode: str = "offline"
    rows: tuple = ()
    target: str = ""
    filesystem: dict | None = None
    copy: bool = False

    def __post_init__(self):
        if not callable(self.reader):
            raise ValueError("静态目标未绑定可调用的读取器")
        if self.mode not in ("offline", "local_static"):
            raise ValueError("静态目标仅支持 offline 或 local_static 模式")
        if (not isinstance(self.rows, (list, tuple))
                or not all(isinstance(row, dict) for row in self.rows)):
            raise ValueError("静态目标的设备清单必须是记录序列")
        object.__setattr__(self, "rows", tuple(self.rows))
        if self.target is None:
            object.__setattr__(self, "target", "")
        if not isinstance(self.target, str):
            raise ValueError("静态目标的目标路径必须为文本")
        if self.filesystem is not None and not isinstance(self.filesystem, dict):
            raise ValueError("静态目标的文件系统摘要必须为映射或空")
        if type(self.copy) is not bool:
            raise ValueError("副本标记必须为布尔值")
        if self.copy and self.mode != "offline":
            raise ValueError("工作副本仅属于离线静态目标")


@dataclass(frozen=True)
class SimulationTarget:
    """只绑定已生成的隔离模拟启动报告，不触发重启或写回原盘。

    报告必须声明 mode=simulation；只读取白名单字段，不保留串口原文或任意附加键。
    """
    report: dict
    mode: str = "simulation"

    def __post_init__(self):
        if self.mode != "simulation" or not isinstance(self.report, dict):
            raise ValueError("模拟目标未绑定有效报告")
        if self.report.get("mode") != "simulation":
            raise ValueError("模拟目标仅接受 mode=simulation 的已生成报告")
        # 浅拷贝顶层映射，避免绑定后被替换键；嵌套值只按白名单读取并复制。
        object.__setattr__(self, "report", dict(self.report))


def _safe_read(path, limit=256 * 1024):
    """有界读取本机小文件；不可读或超过上限返回 None，避免把未知当成空或零。"""
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as stream:
            text = stream.read(limit + 1)
    except OSError:
        return None
    if len(text) > limit:
        return None
    return text.strip()


def _read_int(path, limit=256 * 1024):
    """读取十进制整数；不可读、超限或非纯数字返回 None，由调用方标记缺口。"""
    text = _safe_read(path, limit)
    if text is None or not re.fullmatch(r"[+-]?\d+", text):
        return None
    return int(text)


# 本机探针只读的系统路径与扫描上限；集中定义便于核对并用临时目录覆盖边界分支。
_SYS_BLOCK = Path("/sys/block")
_SYS_THERMAL = Path("/sys/class/thermal")
_SYS_NET = Path("/sys/class/net")
_DPKG_UPDATES = Path("/var/lib/dpkg/updates")
_YUM_REPOS = Path("/etc/yum.repos.d")
_LOCK_FILES = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock")
_MAX_ENTRIES = 256
_MAX_BLOCK_ENTRIES = 512
_MAX_THERMAL_ZONES = 64


def _require_host(context):
    """本机探针只接受未绑定其他目标的调用，防止离线或模拟对象被误当作本机。"""
    if context is not None:
        raise ValueError("本机探针不接受其他目标")


def _pct_known(value):
    """只有数值型百分比才算已知；None、字符串等未知值不按 0 处理。"""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _pct_alert(row, key, threshold=95):
    """百分比未知（None 或非数值）时不触发告警，也不按 0 处理。"""
    value = row.get(key)
    return _pct_known(value) and value >= threshold


def _boot_journal(command, journal, *, filters=(), keep=None, scope):
    """读取本次启动有界日志并只保留特征计数。

    复用 probes.journal 的每次最多 120 行上限；读取失败由调用方捕获。返回 None 表示
    没有采集到任何日志行，此时信号数属于未知而不是零。只保留正整数计数，不返回原文。
    """
    logs = journal(command, *filters)
    if not isinstance(logs, dict):
        raise ValueError("日志结果格式异常")
    signals, lines = logs.get("signals"), logs.get("lines")
    if (not isinstance(signals, dict) or not isinstance(lines, int)
            or isinstance(lines, bool) or lines < 0):
        raise ValueError("日志结果字段缺失")
    if lines == 0:
        return None
    kept = {}
    for name, count in signals.items():
        if keep is not None and name not in keep:
            continue
        if (not isinstance(name, str) or not isinstance(count, int)
                or isinstance(count, bool) or count < 0):
            raise ValueError("日志计数格式异常")
        if count > 0:
            kept[name] = count
    return {"scope": scope, "lines": lines, "signals": kept}


def _dm_info(root=None):
    """从 sysfs 有界统计设备映射器设备数及 LUKS/LVM 类型。

    只读取 /sys/block/dm-*/dm/uuid 的类型前缀，不返回卷名或 UUID 明文；返回
    (设备数, 类型计数, 缺口)。无法在界限内确定时用缺口表示，不按 0 处理。
    """
    root = Path(root) if root is not None else _SYS_BLOCK
    devices = []
    try:
        for index, entry in enumerate(root.iterdir()):
            if index >= _MAX_BLOCK_ENTRIES:
                return None, None, "too_many"
            if entry.name.startswith("dm-"):
                if len(devices) >= _MAX_ENTRIES:
                    return None, None, "too_many"
                devices.append(entry)
    except OSError:
        return None, None, "unavailable"
    kinds = {"crypt": 0, "lvm": 0, "other": 0}
    for device in devices:
        uuid = _safe_read(device / "dm" / "uuid")
        if uuid is None:
            return len(devices), None, "unavailable"
        if uuid.startswith("CRYPT-"):
            kinds["crypt"] += 1
        elif uuid.startswith("LVM-"):
            kinds["lvm"] += 1
        else:
            kinds["other"] += 1
    return len(devices), kinds, None


def _present_locks(paths):
    """用 lstat 统计锁文件存在性；不存在计为否，其他读取错误返回 None（未知）。"""
    present = 0
    for path in paths:
        try:
            Path(path).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return None
        present += 1
    return present


def _interface_mtus(root=None):
    """有界读取非回环接口 MTU；返回 (映射, 未知接口, 缺口)。"""
    root = Path(root) if root is not None else _SYS_NET
    devices = []
    try:
        for index, entry in enumerate(root.iterdir()):
            if index >= _MAX_ENTRIES:
                return {}, [], "too_many"
            devices.append(entry)
    except OSError:
        return {}, [], "unavailable"
    mtus, unknown = {}, []
    for device in sorted(devices, key=lambda item: item.name):
        # /sys/class/net 还可能含 bonding_masters 等属性文件，不是网络接口。
        if device.name == "lo" or not device.is_dir():
            continue
        mtu = _read_int(device / "mtu")
        if mtu is not None and 0 < mtu <= 65536:
            mtus[device.name] = mtu
        else:
            unknown.append(device.name)
    return mtus, unknown, ("partial" if unknown else None)


def _listen_scope(proto, address):
    """/proc/net/tcp{,6} 监听地址的绑定范围分类，只返回类别，不返回地址和端口。

    x86_64 上内核按主机字节序输出 32 位字：IPv4 127/8 的末字节为 7F，IPv6 ::1 为
    末组 01000000；全零为通配地址。无法解析的地址归入 unknown，不猜成通配或回环。
    """
    host = address.partition(":")[0]
    if proto.endswith("tcp6"):
        if not re.fullmatch(r"[0-9A-Fa-f]{32}", host):
            return "unknown"
        if host == "0" * 32:
            return "wildcard"
        return "loopback" if host == "0" * 24 + "01000000" else "specific"
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", host):
        return "unknown"
    if host == "00000000":
        return "wildcard"
    return "loopback" if host.endswith("7F") else "specific"


_SOCKSTAT_KEYS = ("sockets_used", "tcp_inuse", "tcp_orphan", "tcp_timewait",
                  "tcp_alloc", "tcp_mem", "udp_inuse")
_SOCKSTAT6_KEYS = ("tcp6_inuse", "udp6_inuse")


def _sockstat_counts(text):
    """解析 /proc/net/sockstat{,6} 的白名单计数器，只返回已知数值。

    TCP 的 tw 记为 timewait；mem 是内核计数器原值，单位随协议/内核版本而异，不做换算。
    非白名单协议行、未知字段和非纯数字值都忽略，避免把未知当作 0 或泄漏原始文本。
    """
    counts = {}
    for line in (text or "").splitlines():
        head, separator, rest = line.partition(":")
        if not separator:
            continue
        fields = rest.split()
        values = {}
        for index in range(0, len(fields) - 1, 2):
            key, raw = fields[index], fields[index + 1]
            if re.fullmatch(r"\d{1,12}", raw):
                values[key] = int(raw)
        name = head.strip()
        if name == "sockets" and "used" in values:
            counts["sockets_used"] = values["used"]
        elif name == "TCP":
            for source, target in (("inuse", "tcp_inuse"), ("orphan", "tcp_orphan"),
                                   ("tw", "tcp_timewait"), ("alloc", "tcp_alloc"),
                                   ("mem", "tcp_mem")):
                if source in values:
                    counts[target] = values[source]
        elif name == "UDP" and "inuse" in values:
            counts["udp_inuse"] = values["inuse"]
        elif name == "TCP6" and "inuse" in values:
            counts["tcp6_inuse"] = values["inuse"]
        elif name == "UDP6" and "inuse" in values:
            counts["udp6_inuse"] = values["inuse"]
    return counts


def _thermal_max(root=None):
    """有界读取 thermal_zone 温度；返回 (最高摄氏温度, 有效读数数, 缺口)。

    越界或不可读的温区不参与最高温；只有部分温区有效时以 partial 缺口标注，
    避免把局部读数当成全部温区的最高值。
    """
    root = Path(root) if root is not None else _SYS_THERMAL
    zones = []
    try:
        for index, zone in enumerate(root.glob("thermal_zone*")):
            if index >= _MAX_THERMAL_ZONES:
                return None, 0, "too_many"
            zones.append(zone)
    except OSError:
        return None, 0, "unavailable"
    if not zones:
        return None, 0, "unavailable"
    readings = []
    for zone in sorted(zones, key=lambda item: item.name):
        raw = _read_int(zone / "temp")
        if raw is not None and -40000 <= raw <= 200000:
            readings.append(raw / 1000)
    if not readings:
        return None, 0, "unreadable"
    return (round(max(readings), 1), len(readings),
            "partial" if len(readings) < len(zones) else None)


def storage_probe(context):
    """核对本机容量、inode、只读挂载、磁盘延迟、已删未释放文件及 RAID/交换区状态。

    复用 check.filesystems 的 `df --local`（带 4 秒超时），不主动对网络文件系统发起
    I/O；远程挂载只从 /proc/self/mountinfo 计数。无法读取的项记入 gaps，不按零处理。
    已删文件线索来自 extra_checks.proc_events 的有界扫描，仅作线索而非完整清单。
    """
    _require_host(context)
    from check import filesystems
    from extra_checks import proc_events
    from probes import disk_rates, disks, readonly

    result = {"gaps": {}}
    try:
        raw_rows = filesystems()
        if not isinstance(raw_rows, list) or not raw_rows:
            raise ValueError("df 结果为空或格式异常")
        rows = []
        for item in raw_rows:
            if not isinstance(item, dict) or not isinstance(item.get("mount"), str) or not item["mount"]:
                raise ValueError("df 条目格式异常")
            rows.append(dict(item))
        result["mounts"] = rows
        result["space_alerts"] = [row["mount"] for row in rows if _pct_alert(row, "used_pct")]
        result["inode_alerts"] = [row["mount"] for row in rows if _pct_alert(row, "inode_pct")]
        result["tmpfs_alerts"] = [row["mount"] for row in rows
                                  if row.get("fs") == "tmpfs" and _pct_alert(row, "used_pct")]
        # 保留每项百分比未知的挂载点，避免把无法计算的 inode/容量误读为未超阈值。
        result["pct_unknown_mounts"] = [
            row["mount"] for row in rows
            if not _pct_known(row.get("used_pct")) or not _pct_known(row.get("inode_pct"))]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["gaps"]["mounts"] = type(exc).__name__

    try:
        paths = readonly()
        if not isinstance(paths, list) or not all(isinstance(item, str) for item in paths):
            raise ValueError("只读挂载结果格式异常")
        result["readonly_paths"] = list(paths)
    except (OSError, ValueError, IndexError, TypeError) as exc:
        result["gaps"]["readonly"] = type(exc).__name__

    try:
        before = disks()
        start = time.monotonic()
        time.sleep(0.5)
        after = disks()
        elapsed = max(0.05, time.monotonic() - start)
        result["disks"] = disk_rates(before, after, elapsed)
        result["disk_sample_s"] = round(elapsed, 3)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        result["gaps"]["disks"] = type(exc).__name__

    try:
        events = proc_events()
        if not isinstance(events, list):
            raise ValueError("进程事件结果格式异常")
        result["deleted_open"] = [event for event in events
                                  if isinstance(event, dict) and event.get("code") == "deleted_open"]
    except (OSError, ValueError, TypeError) as exc:
        result["gaps"]["deleted_open"] = type(exc).__name__

    mdstat = _safe_read("/proc/mdstat")
    if mdstat is None:
        result["gaps"]["raid"] = "unavailable"
    else:
        arrays = re.findall(r"^(md\w+)\s*:\s*[^\n]+", mdstat, re.M)
        degraded = sum(1 for line in mdstat.splitlines()
                       if re.search(r"\[[U_]*_[U_]*\]", line))
        result["raid"] = {
            "arrays": len(arrays),
            "degraded": degraded,
            "faulty_members": len(re.findall(r"\(F\)", mdstat)),
        }

    swaps = _safe_read("/proc/swaps")
    if swaps is None:
        result["gaps"]["swap"] = "unavailable"
    else:
        lines = swaps.splitlines()
        entries = lines[1:] if lines and lines[0].lstrip().lower().startswith("filename") else lines
        result["swap_active"] = sum(1 for line in entries if line.strip())

    mountinfo = _safe_read("/proc/self/mountinfo")
    if mountinfo is None:
        result["gaps"]["remote_mounts"] = "unavailable"
    else:
        remote_types = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "sshfs",
                        "ceph", "glusterfs", "9p", "afs", "coda", "ncpfs", "davfs", "davfs2",
                        "fuse.rclone", "fuse.s3fs", "webdav"}
        kinds = []
        for line in mountinfo.splitlines():
            _, separator, tail = line.partition(" - ")
            if not separator:
                continue
            fields = tail.split()
            if fields and fields[0] in remote_types:
                kinds.append(fields[0])
        result["remote_mounts"] = len(kinds)
        result["remote_mount_types"] = sorted(set(kinds))

    total, kinds, dm_gap = _dm_info()
    if total is not None:
        result["dm_devices"] = total
    if dm_gap:
        result["gaps"]["dm_devices" if total is None else "dm_types"] = dm_gap
    if kinds is not None:
        result["dm_types"] = kinds
    return result


def resources_probe(context):
    """短窗口采样本机 CPU、内存、swap 换页、steal、PSI 阻塞、D 状态与全局句柄。

    两次快照至少间隔 0.5 秒；采集失败的项写入 gaps，不按零处理。zombies 与 fd_global
    来自 extra_checks.proc_events 的阈值事件（≥5 个僵尸、文件表 ≥90%），未出现时为
    None，表示未达单列阈值而不是零；全机文件表另有 file_table 精确读数。
    """
    _require_host(context)
    from check import blocked, psi
    from extra_checks import pressure_codes, proc_events
    from observe import linux_snapshot, sample

    result = {"gaps": {}}
    try:
        before = linux_snapshot()
        start = time.monotonic()
        time.sleep(0.5)
        after = linux_snapshot()
        elapsed = max(0.05, time.monotonic() - start)
        rates = sample(before, after)
        if not isinstance(rates, dict):
            raise ValueError("采样结果格式异常")
        rates["interval_s"] = round(elapsed, 3)
        result["rates"] = rates
        result["pressure_codes"] = pressure_codes(rates)
    except (OSError, ValueError, KeyError, IndexError, TypeError, ZeroDivisionError) as exc:
        result["gaps"]["rates"] = type(exc).__name__

    psi_values = {}
    for kind in ("cpu", "memory", "io"):
        try:
            value = psi(kind)
            if (not isinstance(value, (int, float)) or isinstance(value, bool)
                    or not 0 <= value <= 100):
                raise ValueError("PSI 数值越界")
            psi_values[kind] = value
        except (OSError, ValueError, KeyError, TypeError) as exc:
            result["gaps"]["psi_" + kind] = type(exc).__name__
    result["psi"] = psi_values

    try:
        tasks = blocked()
        if not isinstance(tasks, list):
            raise ValueError("阻塞任务结果格式异常")
        sample_tasks = []
        for item in tasks[:5]:
            if not isinstance(item, dict) or "pid" not in item or "name" not in item:
                raise ValueError("阻塞任务条目格式异常")
            sample_tasks.append({"pid": int(item["pid"]), "name": str(item["name"])[:64]})
        result["blocked_count"] = len(tasks)
        result["blocked_sample"] = sample_tasks
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["gaps"]["blocked"] = type(exc).__name__

    try:
        events = proc_events()
        if not isinstance(events, list):
            raise ValueError("进程事件结果格式异常")
        zombie = next((event for event in events
                       if isinstance(event, dict) and event.get("code") == "zombies"), None)
        global_fd = next((event for event in events
                          if isinstance(event, dict) and event.get("code") == "fd_global"), None)
        if zombie is not None and (not isinstance(zombie.get("count"), int)
                                   or isinstance(zombie.get("count"), bool)):
            raise ValueError("僵尸事件格式异常")
        result["zombies"] = zombie["count"] if zombie else None
        result["fd_global"] = dict(global_fd) if global_fd else None
    except (OSError, ValueError, TypeError) as exc:
        result["gaps"]["proc_events"] = type(exc).__name__

    file_nr = _safe_read("/proc/sys/fs/file-nr")
    if file_nr is None:
        result["gaps"]["file_table"] = "unavailable"
    else:
        fields = file_nr.split()
        if len(fields) < 3 or not all(re.fullmatch(r"\d+", value) for value in fields[:3]):
            result["gaps"]["file_table"] = "unparseable"
        else:
            used, free, limit = (int(value) for value in fields[:3])
            if free > used or limit <= 0:
                result["gaps"]["file_table"] = "unparseable"
            else:
                allocated = used - free
                result["file_table"] = {
                    "allocated": allocated,
                    "limit": limit,
                    "used_pct": round(100 * allocated / limit, 1),
                }
    return result


def kernel_probe(context):
    """核对本次启动内核告警特征、架构/固件模式及热传感器只读摘要。

    内核日志只取本次启动 warning 及以上最近最多 120 行并只保留特征计数；读取失败或
    为空结果时记缺口，不把“没有取到日志”当作“没有告警”。温度只读 thermal_zone 的
    有界采样，越界或不可读的读数不参与最高温，部分温区无效时以 gaps.thermal=partial
    标注；DMI 序列号、主机名等不进入结果。
    """
    _require_host(context)
    from check import command
    from host import sense
    from probes import journal

    result = {"gaps": {}}
    try:
        logs = _boot_journal(command, journal, filters=("--dmesg", "--priority=warning"),
                             scope="本次启动内核 warning 及以上（最多 120 行）")
        if logs is None:
            result["gaps"]["journal"] = "empty"
        else:
            result["journal"] = logs
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["gaps"]["journal"] = type(exc).__name__

    try:
        info = sense()
        if not isinstance(info, dict):
            raise ValueError("主机信息格式异常")
        gpu = info.get("gpu")
        result["host"] = {
            "kernel": str(info.get("kernel") or ""),
            "architecture": str(info.get("architecture") or ""),
            "firmware": str(info.get("firmware") or ""),
            "gpu_count": len(gpu) if isinstance(gpu, (list, tuple)) else None,
        }
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["gaps"]["host"] = type(exc).__name__

    max_temp, readings, thermal_gap = _thermal_max()
    if max_temp is not None:
        result["max_temp_c"] = max_temp
        result["thermal_readings"] = readings
    if thermal_gap:
        result["gaps"]["thermal"] = thermal_gap
    return result


def net_detail_probe(context):
    """核对接口错包增量、MTU、连接跟踪、TCP 监听范围、套接字计数与临时端口范围。

    采样窗口 0.5 秒，数据全部来自 /proc 与 sysfs 只读计数，不发送探测包、不连接套接字。
    连接跟踪、sockstat 与临时端口范围读取当前网络命名空间；监听套接字只统计数量与绑定
    范围（通配/回环/指定/未知）并聚合回环/非回环，不返回地址、端口、载荷或逐 socket 明细。
    接口重建（无连续接口计数）或任一计数源不可读时记为缺口；计数器回绕/重置单独列入
    counter_resets，不把重置后的差值当作 0。
    """
    _require_host(context)
    from extra_checks import error_deltas, interface_errors

    result = {"gaps": {}}
    try:
        before = interface_errors()
        start = time.monotonic()
        time.sleep(0.5)
        after = interface_errors()
        elapsed = max(0.05, time.monotonic() - start)
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError("接口计数结果格式异常")
        common = set(before) & set(after)
        if not common:
            raise ValueError("无连续接口计数")
        resets = sorted(name for name in common
                        if any(after[name][i] < before[name][i] for i in (0, 1)))
        result["error_deltas"] = error_deltas(before, after, elapsed)
        if resets:
            result["counter_resets"] = resets
        result["sample_s"] = round(elapsed, 3)
        result["interfaces_sampled"] = len(common)
    except (OSError, ValueError, KeyError, IndexError, TypeError, ZeroDivisionError) as exc:
        result["gaps"]["interface_errors"] = type(exc).__name__

    mtus, unknown_mtus, mtu_gap = _interface_mtus()
    if mtu_gap not in ("unavailable", "too_many"):
        result["mtus"] = mtus
    if unknown_mtus:
        result["mtu_unknown"] = unknown_mtus
    if mtu_gap:
        result["gaps"]["mtus"] = mtu_gap

    count = _read_int("/proc/sys/net/netfilter/nf_conntrack_count")
    limit = _read_int("/proc/sys/net/netfilter/nf_conntrack_max")
    if count is None or limit is None:
        result["gaps"]["conntrack"] = "unavailable"
    elif count < 0 or limit <= 0:
        result["gaps"]["conntrack"] = "unparseable"
    else:
        result["conntrack"] = {"count": count, "max": limit,
                               "used_pct": round(100 * count / limit, 1)}

    listeners = 0
    scopes = {"wildcard": 0, "loopback": 0, "specific": 0, "unknown": 0}
    tcp_gap = None
    for proto in ("/proc/net/tcp", "/proc/net/tcp6"):
        text = _safe_read(proto)
        if text is None:
            tcp_gap = "unavailable"
            break
        lines = text.splitlines()
        if not lines:
            tcp_gap = "unavailable"
            break
        for line in lines[1:]:
            fields = line.split()
            if len(fields) >= 4 and fields[3] == "0A":
                listeners += 1
                scopes[_listen_scope(proto, fields[1])] += 1
    if tcp_gap:
        result["gaps"]["tcp_listen_count"] = tcp_gap
    else:
        non_loopback = scopes["wildcard"] + scopes["specific"]
        result["tcp_listen_count"] = listeners
        result["tcp_listen_loopback"] = scopes["loopback"]
        result["tcp_listen_non_loopback"] = non_loopback
        result["tcp_listen_unknown"] = scopes["unknown"]
        result["tcp_listen_scopes"] = scopes
        # 仅当全部监听都可分类且确实存在回环监听时为 True；无监听或含未知分类时为 None。
        if listeners == 0:
            result["tcp_listen_loopback_only"] = None
        elif non_loopback:
            result["tcp_listen_loopback_only"] = False
        elif scopes["unknown"]:
            result["tcp_listen_loopback_only"] = None
        else:
            result["tcp_listen_loopback_only"] = True

    sockstat = {}
    for path, expected, gap_key in (
            ("/proc/net/sockstat", _SOCKSTAT_KEYS, "sockstat"),
            ("/proc/net/sockstat6", _SOCKSTAT6_KEYS, "sockstat6")):
        text = _safe_read(path)
        if not text:
            result["gaps"][gap_key] = "unavailable"
            continue
        counts = _sockstat_counts(text)
        present = [key for key in expected if key in counts]
        if not present:
            result["gaps"][gap_key] = "unparseable"
            continue
        for key in present:
            sockstat[key] = counts[key]
        if len(present) < len(expected):
            result["gaps"][gap_key] = "partial"
    if sockstat:
        result["sockstat"] = sockstat

    port_range = _safe_read("/proc/sys/net/ipv4/ip_local_port_range")
    if port_range is None:
        result["gaps"]["ephemeral_port_range"] = "unavailable"
    else:
        fields = port_range.split()
        if len(fields) == 2 and all(re.fullmatch(r"\d{1,5}", item) for item in fields):
            low, high = (int(item) for item in fields)
            if 1 <= low <= high <= 65535:
                result["ephemeral_port_range"] = {"min": low, "max": high}
            else:
                result["gaps"]["ephemeral_port_range"] = "unparseable"
        else:
            result["gaps"]["ephemeral_port_range"] = "unparseable"
    return result


def packages_probe(context):
    """只读检查 dpkg/apt 中断痕迹、包管理锁文件存在性及 RPM 仓库配置数。

    不删除锁、不执行包管理命令、不修改包状态。锁文件只做 lstat 存在性检查，不尝试
    加锁或读取内容；日志只保留包相关特征计数并标注采样窗口，不返回包名或日志原文。
    """
    _require_host(context)
    import os
    from check import command
    from probes import journal

    result = {"gaps": {}}
    pending = 0
    bounded = True
    try:
        for index, entry in enumerate(_DPKG_UPDATES.iterdir()):
            if index >= _MAX_ENTRIES:
                bounded = False
                break
            if entry.name.isdigit():
                pending += 1
    except FileNotFoundError:
        result["gaps"]["dpkg_updates"] = "unavailable"
    except OSError as exc:
        result["gaps"]["dpkg_updates"] = type(exc).__name__
    else:
        if bounded:
            result["dpkg_pending_updates"] = pending
        else:
            result["gaps"]["dpkg_updates"] = "too_many"

    present = _present_locks(_LOCK_FILES)
    if present is None:
        result["gaps"]["lock_files"] = "unavailable"
    else:
        result["lock_files_present"] = present

    repos = 0
    bounded = True
    try:
        with os.scandir(_YUM_REPOS) as entries:
            for index, entry in enumerate(entries):
                if index >= _MAX_ENTRIES:
                    bounded = False
                    break
                if entry.name.endswith(".repo") and entry.is_file():
                    repos += 1
    except FileNotFoundError:
        result["gaps"]["rpm_repos"] = "unavailable"
    except OSError as exc:
        result["gaps"]["rpm_repos"] = type(exc).__name__
    else:
        if bounded:
            result["rpm_repo_files"] = repos
        else:
            result["gaps"]["rpm_repos"] = "too_many"

    try:
        logs = _boot_journal(
            command, journal,
            keep={"包配置中断", "包管理锁冲突", "仓库元数据异常", "共享库加载失败",
                  "APT 密钥异常", "RPM 数据库异常"},
            scope="本次启动日志（最多 120 行）",
        )
        if logs is None:
            result["gaps"]["journal"] = "empty"
        else:
            result["signals"] = logs["signals"]
            result["journal"] = {"scope": logs["scope"], "lines": logs["lines"]}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["gaps"]["journal"] = type(exc).__name__
    return result


def security_probe(context):
    """只读核对 SELinux/AppArmor 状态与日志中的认证、权限、签名线索。

    不读取口令、私钥、shadow 或审计原文；日志只保留特征计数并标注采样窗口，
    读取失败或空日志记为缺口，不把未知当作“没有异常”。
    """
    _require_host(context)
    from check import command
    from probes import journal

    result = {"gaps": {}}
    enforce = _safe_read("/sys/fs/selinux/enforce")
    if enforce is None:
        result["gaps"]["selinux"] = "unavailable"
    elif enforce in ("0", "1"):
        result["selinux"] = "enforcing" if enforce == "1" else "permissive"
    else:
        result["gaps"]["selinux"] = "unparseable"

    apparmor = _safe_read("/sys/module/apparmor/parameters/enabled")
    if apparmor is None:
        result["gaps"]["apparmor"] = "unavailable"
    elif apparmor.upper() in ("Y", "N"):
        result["apparmor"] = apparmor.upper() == "Y"
    else:
        result["gaps"]["apparmor"] = "unparseable"

    try:
        logs = _boot_journal(
            command, journal,
            keep={"权限拒绝", "远程登录被拒", "签名校验失败", "证书有效期异常",
                  "PAM 认证异常", "sudoers 语法异常", "账户锁定或登录异常",
                  "强制访问控制拦截", "防火墙拦截"},
            scope="本次启动日志（最多 120 行）",
        )
        if logs is None:
            result["gaps"]["journal"] = "empty"
        else:
            result["signals"] = logs["signals"]
            result["journal"] = {"scope": logs["scope"], "lines": logs["lines"]}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["gaps"]["journal"] = type(exc).__name__
    return result


# 静态探针只读取固定相对路径；单文件上限与 offline.directory_text / debug_read 的读取预算一致。
_STATIC_PATH = re.compile(r"(?:etc|usr/lib|boot|var/log)/[A-Za-z0-9_.+@/-]{1,200}")
_STATIC_MAX_CHARS = 65536
_STATIC_MAX_CHECKS = 64
_STATIC_MAX_NAMES = 32
_STATIC_MAX_ISSUES = 32
_STATIC_MAX_LINES = 16
_FSTAB_REASONS = frozenset(("missing", "identity", "protected", "duplicate", "syntax"))


def _scope_fields(context, scope="static"):
    """统一标注证据范围：静态配置、工作副本与运行状态未知分开说明。"""
    return {"scope": scope, "mode": context.mode, "copy": context.copy, "runtime": "unknown"}


def _clip(value, limit):
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= limit else text[:limit]


def _config_fields(text):
    """按行号取字段，只跳过空行和 # 开头的注释行，与 fstab.inspect 的解析口径一致。"""
    fields = {}
    for number, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if parts and not parts[0].startswith("#"):
            fields[number] = parts
    return fields


def _reference_state(reference, rows):
    """按 fstab 的设备引用规则核对清单；无法核验时返回 inventory/unsupported，不当作匹配。"""
    key, _, uid = reference.partition("=")
    if key not in ("UUID", "PARTUUID", "LABEL", "PARTLABEL") or not uid:
        return "unsupported"
    if not rows or "\\" in uid or "\ufffd" in uid:
        return "inventory"
    normalize = str.lower if key.endswith("UUID") else str
    hits = [row for row in rows if normalize(str(row.get(key.lower()) or "")) == normalize(uid)]
    if not hits:
        return "missing"
    if len(hits) > 1:
        return "identity"
    return "match"


def _read_static(context, path):
    """按固定相对路径读取目标文本，不直接访问主机文件，也不触发挂载或写入。

    reader 由 StaticTarget 绑定：返回 str 或 None（缺失/非普通文件/超限），可抛 OSError。
    仅接受 etc/、usr/lib/、boot/、var/log/ 下的普通相对路径，拒绝绝对路径与 ..；
    OSError 视为不可读（未知），目标变化等 ValueError 继续上抛。
    """
    if not isinstance(context, StaticTarget):
        raise ValueError("静态目标未绑定")
    if (not isinstance(path, str) or ".." in path.split("/")
            or not _STATIC_PATH.fullmatch(path)):
        raise ValueError("静态读取仅允许固定的相对路径")
    try:
        text = context.reader(path)
    except OSError:
        return None
    if text is None:
        return None
    if not isinstance(text, str):
        raise ValueError("静态读取器返回了非文本结果")
    if len(text) > _STATIC_MAX_CHARS:
        return None
    return text


def _fstab_issue(check):
    return {"line": check["line"], "issue": check.get("issue", ""),
            "status": check["status"], "reasons": list(check.get("reasons", ()))}


def _fstab_mount(check):
    """只回传像挂载点的字段；语法不完整行里的任意标签不回显，避免带出原文片段。"""
    mount = check.get("mount", "")
    if not (mount.startswith("/") or mount in ("none", "swap", "ignore", "")):
        mount = ""
    return _clip(mount, 200)


def _crypttab_summary(text, rows):
    """解析 etc/crypttab 的映射名、加密类型与源设备匹配；不读取密钥文件，也不返回选项原文。"""
    mappings, luks, issues = [], [], []
    seen, counts = set(), {"risk": 0, "clue": 0, "luks": 0, "inventory": 0}
    truncated = False
    fields = _config_fields(text)

    def add(number, message, status, luks_flag=False):
        issues.append({"line": number, "issue": message, "status": status, "luks": bool(luks_flag)})
        counts[status] += 1
        if luks_flag:
            counts["luks"] += 1

    for number, parts in fields.items():
        name = parts[0]
        if len(parts) < 2:
            add(number, "crypttab 条目缺少源设备", "risk")
            continue
        source = parts[1]
        options = set()
        if len(parts) >= 4:
            options = {item.split("=", 1)[0].strip().lower()
                       for item in parts[3].split(",") if item.strip()}
        # 未声明 plain/tcrypt/bitlk 时按 LUKS 容器处理；只保留映射名，不读密钥文件或选项值。
        is_luks = not (options & {"plain", "tcrypt", "bitlk"})
        optional = bool(options & {"nofail", "noauto"})
        if len(parts) > 4:
            add(number, "crypttab 条目字段过多", "risk", is_luks)
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
            add(number, "crypttab 映射名格式异常", "risk", is_luks)
        elif name in seen:
            add(number, "crypttab 映射名重复", "risk", is_luks)
        else:
            seen.add(name)
            if len(mappings) < _STATIC_MAX_NAMES:
                mappings.append(name)
            else:
                truncated = True
            if is_luks:
                if len(luks) < _STATIC_MAX_NAMES:
                    luks.append(name)
                else:
                    truncated = True
        state = _reference_state(source, rows)
        if state in ("missing", "identity"):
            status = "clue" if optional else "risk"
            add(number, "crypttab 源设备未在可见清单中匹配" if state == "missing"
                else "crypttab 源设备匹配到多个设备", status, is_luks)
        elif state == "inventory":
            counts["inventory"] += 1
    return {
        "readable": True,
        "entries": len(fields),
        "mappings": mappings,
        "luks": sorted(luks),
        "issues": issues[:_STATIC_MAX_ISSUES],
        "issue_count": len(issues),
        "risk_count": counts["risk"],
        "clue_count": counts["clue"],
        "luks_issue_count": counts["luks"],
        "inventory_refs": counts["inventory"],
        "truncated": truncated or len(issues) > _STATIC_MAX_ISSUES,
    }


def offline_fstab_probe(context):
    """只读核对离线目标的 etc/fstab 与 etc/crypttab：挂载引用、重复、可选、swap、ESP 与加密映射。

    复用 skills.fstab 的逐行规则与重复挂载判定。只返回行号、挂载点、原因码与问题描述，
    不返回 fstab 原文、设备路径、UUID、挂载选项或密钥文件；不挂载也不改写配置。
    """
    from skills.fstab import detect as detect_fstab

    if not isinstance(context, StaticTarget):
        raise ValueError("静态目标未绑定")
    rows, target, local = list(context.rows), context.target, context.mode == "local_static"
    gaps, signals = [], set()
    fstab = _read_static(context, "etc/fstab")
    crypttab_text = _read_static(context, "etc/crypttab")
    fields, checks, reasons = {}, [], None
    if fstab is None:
        gaps.append("etc/fstab 缺失、超限或不可读")
    else:
        fields = _config_fields(fstab)
        finding = detect_fstab(dict(fstab=fstab, rows=rows, target=target, local=local))
        checks = list(finding.evidence)
        # fstab.inspect 在未绑定目标根分区时会把“无法比对”计成 identity；这里降为未知，避免误报风险。
        for item in checks:
            if (rows and not target and item.get("mount") == "/"
                    and item.get("reasons") == ["identity"]
                    and len(item.get("matches", ())) == 1):
                item["reasons"] = ["inventory"]
                item["issue"] = "缺少目标根分区标识，无法核对根引用"
                item["status"] = "unknown"
        reasons = sorted({r for c in checks for r in c.get("reasons", ())})
        if any("inventory" in c.get("reasons", ()) for c in checks):
            gaps.append("缺少设备清单或目标根标识，部分挂载引用未核验")

    swap_lines = [n for n, p in fields.items() if len(p) >= 3 and p[2] == "swap"]
    esp_lines = [n for n, p in fields.items() if len(p) >= 2 and p[1] in ("/boot/efi", "/efi")]
    swap_set, esp_set = set(swap_lines), set(esp_lines)
    swap_issues = [_fstab_issue(c) for c in checks if c["line"] in swap_set and c["status"] != "clear"]
    esp_issues = [_fstab_issue(c) for c in checks if c["line"] in esp_set and c["status"] != "clear"]
    for number in esp_lines:
        parts = fields[number]
        if len(parts) >= 3 and parts[2] not in ("vfat", "msdos", "fat", "auto"):
            esp_issues.append({"line": number, "issue": "ESP 挂载类型不是 vfat/msdos",
                               "status": "clue", "reasons": []})

    for check in checks:
        if check["status"] in ("risk", "clue"):
            signals.update(r for r in check.get("reasons", ()) if r in _FSTAB_REASONS)
            if check.get("optional") and "missing" in check.get("reasons", ()):
                signals.add("optional")
    if any(i["status"] in ("risk", "clue") for i in swap_issues):
        signals.add("swap")
    if any(i["status"] in ("risk", "clue") for i in esp_issues):
        signals.add("esp")

    if crypttab_text is None:
        crypt = {"readable": False, "entries": None, "mappings": [], "luks": [], "issues": [],
                 "issue_count": None, "risk_count": None, "clue_count": None,
                 "luks_issue_count": None, "inventory_refs": None, "truncated": False}
    else:
        crypt = _crypttab_summary(crypttab_text, rows)
        if crypt["risk_count"] or crypt["clue_count"]:
            signals.add("crypttab")
        if crypt["luks_issue_count"]:
            signals.add("luks")
        if crypt["inventory_refs"]:
            gaps.append("缺少设备清单，crypttab 源设备未核对")

    fstab_risk = any(c["status"] == "risk" for c in checks)
    fstab_clue = any(c["status"] == "clue" for c in checks)
    fstab_unknown = any(c["status"] == "unknown" for c in checks)
    crypt_risk = bool(crypt["risk_count"])
    crypt_clue = bool(crypt["clue_count"])
    crypt_unknown = bool(crypt["inventory_refs"])
    if fstab_risk or crypt_risk:
        status = "risk"
        parts = (["存在挂载配置风险"] if fstab_risk else []) + (["存在加密卷映射风险"] if crypt_risk else [])
        summary = "；".join(parts)
    elif fstab_clue or crypt_clue:
        status = "clue"
        parts = (["可选挂载未匹配"] if fstab_clue else []) + (["加密卷映射未核验"] if crypt_clue else [])
        summary = "；".join(parts)
    elif fstab is None:
        status, summary = "unknown", "无法读取 etc/fstab，挂载配置未知"
    elif not checks:
        status, summary = "unknown", "没有可核对的挂载条目"
    elif fstab_unknown or crypt_unknown:
        status, summary = "unknown", "缺少设备清单或目标根标识，部分引用未核验"
    else:
        status, summary = "clear", "挂载引用均匹配"

    ordered = ([c for c in checks if c["status"] != "clear"]
               + [c for c in checks if c["status"] == "clear"])
    shown = ordered[:_STATIC_MAX_CHECKS]
    truncated = (len(checks) > _STATIC_MAX_CHECKS
                 or len(swap_issues) > _STATIC_MAX_ISSUES
                 or len(esp_issues) > _STATIC_MAX_ISSUES
                 or crypt["truncated"])
    return {
        **_scope_fields(context),
        "readable": fstab is not None,
        "status": status,
        "summary": summary,
        "entries": len(checks) if fstab is not None else None,
        "risk_count": sum(c["status"] == "risk" for c in checks) if fstab is not None else None,
        "clue_count": sum(c["status"] == "clue" for c in checks) if fstab is not None else None,
        "unknown_count": sum(c["status"] == "unknown" for c in checks) if fstab is not None else None,
        "reasons": reasons,
        "checks": [
            {"line": c["line"], "mount": _fstab_mount(c),
             "reasons": list(c.get("reasons", ())), "optional": bool(c.get("optional")),
             "status": c["status"], "issue": c.get("issue", "")}
            for c in shown
        ],
        "swap_entries": len(swap_lines) if fstab is not None else None,
        "swap_issues": swap_issues[:_STATIC_MAX_ISSUES],
        "esp_entries": len(esp_lines) if fstab is not None else None,
        "esp_issues": esp_issues[:_STATIC_MAX_ISSUES],
        "crypttab_readable": crypt["readable"],
        "crypttab_entries": crypt["entries"],
        "crypttab": crypt,
        "signals": sorted(signals),
        "gaps": gaps,
        "truncated": truncated,
        "limits": "只解析固定路径 etc/fstab 与 etc/crypttab 的静态文本；不验证设备真实存在或挂载是否成功，"
                  "不读取密钥文件或挂载选项；overlay 覆盖与挂载选项兼容性无法仅凭 fstab 确认，"
                  "也不判断运行状态。",
    }


def _target_row(rows, target):
    if not rows or not target:
        return None
    hits = [row for row in rows if row.get("path") == target]
    return hits[0] if len(hits) == 1 else None


def _root_match(value, rows, target):
    """按 boot.grub 规则核对 root=；缺少目标标识、动态变量或未知引用类型时返回 None。"""
    if not value or "$" in value:
        return None
    key, _, uid = value.partition("=")
    if key not in ("UUID", "PARTUUID", "LABEL", "PARTLABEL") or not uid:
        return None
    row = _target_row(rows, target)
    if row is None:
        return None
    expected = row.get(key.lower()) or ""
    if not expected:
        return None
    return expected.lower() == uid.lower() if key.endswith("UUID") else expected == uid


def _device_visible(value, rows):
    """核对 resume= 等设备引用是否在本次清单中；无法判断时返回 None。"""
    key, _, uid = value.partition("=")
    if key not in ("UUID", "PARTUUID", "LABEL", "PARTLABEL") or not uid or not rows:
        return None
    normalize = str.lower if key.endswith("UUID") else str
    return any(normalize(str(row.get(key.lower()) or "")) == normalize(uid) for row in rows)


def _grub_references(text, rows, target):
    """解析 grub.cfg 的内核与 initrd 字面引用并核对 root=；只返回名称与行号，不返回原文。"""
    kernels, initrds, unresolved, mismatched, unverified = [], [], [], [], []
    root_seen = 0
    for number, raw in enumerate(text.splitlines(), 1):
        parts = raw.split()
        if not parts or parts[0] not in ("linux", "linuxefi", "linux16",
                                         "initrd", "initrdefi", "initrd16"):
            continue
        kernel = parts[0].startswith("linux")
        if len(parts) < 2:
            unresolved.append(number)
            continue
        for arg in (parts[1:2] if kernel else parts[1:]):
            if arg.startswith("#"):
                break
            match = re.fullmatch(r"/(?:boot/)?([a-zA-Z0-9_+.-]+)", arg)
            if not match:
                unresolved.append(number)
                continue
            (kernels if kernel else initrds).append(match[1])
        if not kernel:
            continue
        roots = [token[5:] for token in parts[2:] if token.startswith("root=")]
        if not roots:
            unverified.append(number)
            continue
        for value in roots:
            root_seen += 1
            matched = _root_match(value, rows, target)
            if matched is False:
                mismatched.append(number)
            elif matched is None:
                unverified.append(number)
    return {"kernels": kernels, "initrds": initrds, "unresolved": sorted(set(unresolved)),
            "mismatched": sorted(set(mismatched)), "unverified": sorted(set(unverified)),
            "root_seen": root_seen}


def _default_grub(text):
    """解析 GRUB_CMDLINE_LINUX(_DEFAULT)；引号不配对或取值不是单个字符串时记为线索。"""
    import shlex

    values, issues = {}, []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)\s*=\s*(.+)$", line)
        if not match:
            continue
        key, rhs = match.groups()
        try:
            tokens = shlex.split(rhs, comments=True)
        except ValueError:
            tokens = None
        if tokens is None or len(tokens) != 1:
            issues.append({"line": number, "issue": key + " 引号不配对、取值不是单个字符串或无法解析"})
            values[key] = (number, None)
            continue
        values[key] = (number, tokens[0])
    return values, issues


def _cmdline_checks(values, rows, target):
    """检查默认启动参数中的 root=/resume=/console=；只返回问题，不返回参数原值。"""
    issues, root_mismatch, unverified, seen = [], False, 0, 0
    for key in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
        entry = values.get(key)
        if not entry or entry[1] is None:
            continue
        line, value = entry
        for token in value.split():
            name, sep, arg = token.partition("=")
            if not sep:
                continue
            if name == "root":
                seen += 1
                matched = _root_match(arg, rows, target)
                if matched is False:
                    root_mismatch = True
                    issues.append({"line": line, "issue": key + " 的 root= 与目标根分区不一致"})
                elif matched is None:
                    unverified += 1
            elif name == "resume":
                if _device_visible(arg, rows) is False:
                    issues.append({"line": line, "issue": key + " 的 resume= 未在本次设备清单中匹配"})
            elif name == "console":
                if not re.fullmatch(r"[A-Za-z0-9_./-]+(?:,\d+[a-z0-9]*)?", arg):
                    issues.append({"line": line, "issue": key + " 的 console= 取值格式异常"})
    return issues, root_mismatch, unverified, seen


def _grubenv_summary(text):
    """核对 grubenv 文件头和键值结构；只保留受控的 saved_entry 标识与问题行号。"""
    valid = text.startswith("# GRUB Environment Block")
    entries, saved, issues = 0, None, []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z0-9_]+", key):
            issues.append({"line": number, "issue": "grubenv 条目不完整或键名异常"})
            continue
        entries += 1
        if key == "saved_entry" and re.fullmatch(r"[A-Za-z0-9_.+:@>/-]{1,160}", value):
            saved = value
    if not valid:
        issues.insert(0, {"line": 1, "issue": "grubenv 文件头异常"})
    return {"valid": valid, "entries": entries, "saved_entry": saved,
            "issues": issues[:_STATIC_MAX_ISSUES], "issue_count": len(issues),
            "truncated": len(issues) > _STATIC_MAX_ISSUES}


def offline_boot_probe(context):
    """只读核对离线目标的 GRUB 主配置、内核/initrd 字面引用、默认启动参数与 grubenv。

    只解析固定路径；不执行 grub 命令、不写引导，未验证内核/initrd 文件真实存在，
    也不列目录核对 ESP/EFI 文件、DTB 或固件模式。
    """
    if not isinstance(context, StaticTarget):
        raise ValueError("静态目标未绑定")
    rows, target = list(context.rows), context.target
    gaps, signals = [], set()
    cfg_path, cfg_text, empty_path = None, None, None
    for candidate in ("boot/grub/grub.cfg", "boot/grub2/grub.cfg"):
        text = _read_static(context, candidate)
        if text is None:
            continue
        if text.strip():
            cfg_path, cfg_text = candidate, text
            break
        empty_path = empty_path or candidate
    readable = cfg_text is not None or empty_path is not None
    refs = {"kernels": [], "initrds": [], "unresolved": [], "mismatched": [],
            "unverified": [], "root_seen": 0}
    if cfg_text is not None:
        refs = _grub_references(cfg_text, rows, target)
    kernels, initrds = refs["kernels"], refs["initrds"]

    default_text = _read_static(context, "etc/default/grub")
    values, cmd_issues = {}, []
    cmd_mismatch, cmd_unverified, cmd_root_seen = False, 0, 0
    if default_text is not None:
        values, cmd_issues = _default_grub(default_text)
        more, cmd_mismatch, cmd_unverified, cmd_root_seen = _cmdline_checks(values, rows, target)
        cmd_issues = cmd_issues + more
    else:
        gaps.append("etc/default/grub 缺失、超限或不可读，未核对默认启动参数")

    env_path, env_text = None, None
    for candidate in ("boot/grub/grubenv", "boot/grub2/grubenv"):
        text = _read_static(context, candidate)
        if text is not None:
            env_path, env_text = candidate, text
            break
    if env_text is None:
        gaps.append("boot/grub/grubenv 与 boot/grub2/grubenv 均未读取，环境块状态未知")
        grubenv = {"path": None, "readable": False, "valid": None, "entries": None,
                   "saved_entry": None, "issues": [], "issue_count": None, "truncated": False}
    else:
        grubenv = {"path": env_path, "readable": True, **_grubenv_summary(env_text)}

    kernel_mismatch = bool(refs["mismatched"])
    root_mismatch = kernel_mismatch or cmd_mismatch
    unresolved = refs["unresolved"]
    root_unverified_lines = refs["unverified"] if cfg_text is not None else []
    root_unverified = len(root_unverified_lines) + cmd_unverified
    root_refs = (refs["root_seen"] if cfg_text is not None else 0) + cmd_root_seen
    root_matched = (False if root_mismatch else
                    True if root_refs and not root_unverified else None)
    kernel_count = len(kernels) if cfg_text is not None else (0 if readable else None)
    initrd_count = len(initrds) if cfg_text is not None else (0 if readable else None)
    initrd_missing = cfg_text is not None and bool(kernels) and not initrds
    env_invalid = env_text is not None and not grubenv["valid"]

    if kernel_mismatch:
        signals.add("rootfs")
        signals.add("boot.grub")
    if cmd_mismatch:
        signals.add("rootfs")
    if unresolved or (cfg_text is not None and not kernels):
        signals.add("boot.grub")
    if cmd_issues:
        signals.add("cmdline")
    if env_invalid:
        signals.add("grub_env")
    if initrd_missing:
        signals.add("initramfs")

    if cfg_text is None:
        gaps.append("GRUB 主配置为空" if readable else "未读取到 boot/grub/grub.cfg 或 boot/grub2/grub.cfg")
    else:
        if not kernels:
            gaps.append("GRUB 主配置中未解析到内核条目")
        if unresolved:
            gaps.append(f"GRUB 配置有 {len(unresolved)} 行引用无法静态核对")
        if root_unverified:
            gaps.append("根分区引用无法与目标设备清单核对")
        if initrd_missing:
            gaps.append("未解析到 initrd 引用，可能使用内置/统一内核镜像，需结合启动方式确认")

    if root_mismatch:
        status, summary = "risk", "GRUB 根分区引用与目标不一致"
    elif env_invalid or cmd_issues or initrd_missing:
        status = "clue"
        clues = []
        if env_invalid:
            clues.append("GRUB 环境块异常")
        if cmd_issues:
            clues.append("默认启动参数存在异常")
        if initrd_missing:
            clues.append("未解析到 initrd 引用")
        summary = "；".join(clues)
    elif cfg_text is None:
        status, summary = "unknown", ("GRUB 主配置为空" if readable else "无法读取 GRUB 主配置")
    elif not kernels:
        status, summary = "unknown", "未解析到可核对的内核条目"
    elif unresolved or root_unverified:
        status, summary = "unknown", "启动引用仅部分可核对"
    else:
        status, summary = "clear", f"已解析 {len(kernels)} 条内核引用与 {len(initrds)} 条 initrd 引用"

    root = {
        "references": root_refs if (cfg_text is not None or default_text is not None) else None,
        "matched": root_matched,
        "kernel_mismatch": kernel_mismatch,
        "cmdline_mismatch": cmd_mismatch,
        "mismatched_lines": refs["mismatched"][:_STATIC_MAX_LINES],
        "unverified_lines": root_unverified_lines[:_STATIC_MAX_LINES],
        "mismatched_line_count": len(refs["mismatched"]),
        "unverified_line_count": len(root_unverified_lines),
    }
    cmdline = {
        "linux_defined": ("GRUB_CMDLINE_LINUX" in values) if default_text is not None else None,
        "default_defined": ("GRUB_CMDLINE_LINUX_DEFAULT" in values) if default_text is not None else None,
        "issues": cmd_issues[:_STATIC_MAX_ISSUES],
        "issue_count": len(cmd_issues),
        "truncated": len(cmd_issues) > _STATIC_MAX_ISSUES,
    }
    has_default_grub = ("GRUB_CMDLINE_LINUX" in values) if default_text is not None else None
    truncated = (len(kernels) > _STATIC_MAX_NAMES or len(initrds) > _STATIC_MAX_NAMES
                 or len(unresolved) > _STATIC_MAX_LINES
                 or len(refs["mismatched"]) > _STATIC_MAX_LINES
                 or len(root_unverified_lines) > _STATIC_MAX_LINES
                 or cmdline["truncated"] or grubenv["truncated"])
    return {
        **_scope_fields(context),
        "status": status,
        "summary": summary,
        "readable": readable,
        "grub_config": cfg_path or empty_path,
        "kernel_entries": kernel_count,
        "initrd_entries": initrd_count,
        "kernels": kernels[:_STATIC_MAX_NAMES],
        "initrds": initrds[:_STATIC_MAX_NAMES],
        "unresolved_lines": unresolved[:_STATIC_MAX_LINES],
        "unresolved_count": len(unresolved),
        "root": root,
        "has_default_grub": has_default_grub,
        "cmdline": cmdline,
        "grubenv_valid": grubenv["valid"],
        "grubenv": grubenv,
        "signals": sorted(signals),
        "gaps": gaps,
        "truncated": truncated,
        "limits": "只解析固定路径的 GRUB 主配置、etc/default/grub 与 grubenv；不执行 grub 命令，"
                  "不列目录，未验证内核/initrd 文件是否存在，也未核对 ESP/EFI 文件、DTB 或固件模式；"
                  "静态引用匹配不代表可以启动。",
    }


def _hostname_value(text):
    """取 etc/hostname 首个有效主机名；格式异常、为 localhost 或不可读时返回 None。"""
    if text is None:
        return None
    for line in text.splitlines():
        token = line.split("#", 1)[0].strip()
        if not token:
            continue
        name = token.split()[0]
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})", name) or name.endswith("-"):
            return None
        return None if name.split(".")[0].lower() == "localhost" else name
    return None


def _sshd_summary(text):
    """保守解析 sshd_config 的 Port 与明显语法问题；不返回配置原文，不代替 sshd -t。"""
    if text is None:
        return {"readable": False, "ports": [], "issues": [], "issue_count": None, "truncated": False}
    ports, issues = [], []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(None, 1)
        key = fields[0]
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key):
            issues.append({"line": number, "issue": "配置行无法解析"})
            continue
        arg = fields[1].split("#", 1)[0].strip() if len(fields) > 1 else ""
        if not arg:
            issues.append({"line": number, "issue": "配置行缺少参数"})
            continue
        if key.lower() == "port":
            values = arg.split()
            if len(values) != 1 or not values[0].isdigit() or not 1 <= int(values[0]) <= 65535:
                issues.append({"line": number, "issue": "Port 取值无效"})
                continue
            if int(values[0]) not in ports:
                ports.append(int(values[0]))
    return {"readable": True, "ports": sorted(ports), "issues": issues[:_STATIC_MAX_ISSUES],
            "issue_count": len(issues), "truncated": len(issues) > _STATIC_MAX_ISSUES}


def offline_config_probe(context):
    """复用配置巡检规则并只读核对 hosts、resolv、sshd 等静态配置线索，不返回文件内容。

    remedies 规则覆盖 hostname/keyboard/updates/clock/logs/console；hosts/resolv/sshd
    另做保守静态核对。目录类配置（如 netplan）与运行状态不在此判断。
    """
    from remedies import RULES, inspect as inspect_remedies

    if not isinstance(context, StaticTarget):
        raise ValueError("静态目标未绑定")
    rules = tuple(rule for rule in RULES if rule.key not in ("boot", "grub"))
    rule_paths = tuple(rule.path for rule in rules)
    readable, cache = [], {}

    def read(path):
        # 同一轮内每个固定路径只读取一次，避免规则与显式核对重复访问目标。
        if path not in cache:
            cache[path] = _read_static(context, path)
        text = cache[path]
        if text is not None and path not in readable:
            readable.append(path)
        return text

    issues = inspect_remedies(read)
    resolv = read("etc/resolv.conf")
    hosts = read("etc/hosts")
    hostname_text = read("etc/hostname")
    sshd_text = read("etc/ssh/sshd_config")
    sudoers = read("etc/sudoers")
    files_readable = sorted(set(readable))
    rules_checked = sum(1 for path in rule_paths if path in readable)

    issue_keys = [item["key"] for item in issues]
    labels = [item["label"] for item in issues]
    signals, gaps = set(issue_keys), []
    has_localhost, maps_hostname, hosts_issues = None, None, []
    if hosts is None:
        gaps.append("etc/hosts 缺失、超限或不可读，未核对本机映射")
    else:
        has_localhost = bool(re.search(r"^\s*127\.0\.0\.1\s+[^#\n]*\blocalhost\b", hosts, re.M))
        if not has_localhost:
            hosts_issues.append("etc/hosts 缺少 127.0.0.1 localhost 映射")
        hostname = _hostname_value(hostname_text)
        if hostname is not None:
            names = {hostname.lower(), hostname.split(".")[0].lower()}
            mapped = False
            for line in hosts.splitlines():
                fields = line.split("#", 1)[0].split()
                if len(fields) >= 2 and any(token.lower().rstrip(".") in names for token in fields[1:]):
                    mapped = True
                    break
            maps_hostname = mapped
            if not mapped:
                hosts_issues.append("etc/hosts 未找到本机主机名映射")
    if hostname_text is None:
        gaps.append("etc/hostname 缺失、超限或不可读，未核对主机名")
    if hosts_issues:
        signals.add("hosts_map")

    nameservers = None
    if resolv is None:
        gaps.append("etc/resolv.conf 缺失、软链、超限或不可读，未核对 nameserver")
    else:
        nameservers = sum(bool(re.match(r"^\s*nameserver\s+[^#;\s]", line))
                          for line in resolv.splitlines())
        if nameservers == 0:
            signals.add("resolv_broken")

    sshd = _sshd_summary(sshd_text)
    if sshd["issues"]:
        signals.add("sshd_config")
    if sshd_text is None:
        gaps.append("etc/ssh/sshd_config 缺失、超限或不可读，未核对 SSH 配置")
    if sudoers is None:
        gaps.append("etc/sudoers 缺失、超限或不可读，仅未核对可读性")
    if rules_checked == 0:
        gaps.append("未读取到可巡检的配置规则文件（主机名、键盘、软件源、时间、日志轮转、控制台）")

    if issue_keys:
        status, summary = "risk", "配置巡检命中：" + "、".join(labels)
    elif hosts_issues or nameservers == 0 or sshd["issues"]:
        status = "clue"
        clues = list(hosts_issues)
        if nameservers == 0:
            clues.append("etc/resolv.conf 未配置 nameserver")
        if sshd["issues"]:
            clues.append(f"sshd_config 有 {sshd['issue_count']} 处需核对")
        summary = "；".join(clues)
    elif rules_checked == 0:
        status, summary = "unknown", "未读取到可巡检的配置规则文件"
    else:
        status, summary = "clear", "已读配置未命中异常规则"

    return {
        **_scope_fields(context),
        "status": status,
        "summary": summary,
        "config_issues": issue_keys,
        "files_readable": files_readable,
        "rules_checked": rules_checked,
        "resolv_nameservers": nameservers,
        "hosts_has_localhost": has_localhost,
        "hosts_maps_hostname": maps_hostname,
        "hosts": {"readable": hosts is not None, "issues": hosts_issues[:_STATIC_MAX_ISSUES],
                  "issue_count": len(hosts_issues)},
        "hostname_readable": hostname_text is not None,
        "sshd_config_readable": sshd_text is not None,
        "sshd": sshd,
        "sudoers_readable": sudoers is not None,
        "signals": sorted(signals),
        "gaps": gaps,
        "truncated": sshd["truncated"],
        "limits": "只读固定路径的静态配置并复用 remedies 规则巡检；不返回文件内容，不读取私钥或口令；"
                  "etc/resolv.conf 为软链或不可读时记录未知，不推断解析管理方式；"
                  "sshd 仅做保守语法与 Port 范围检查，不展开 Include/Match 语义，不代替 sshd -t；"
                  "netplan 等需列目录的配置未核对；静态配置不代表运行状态。",
    }


_LOG_STAMP = re.compile(
    r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?"
    r"|\w{3}\s+\d{1,2} \d\d:\d\d:\d\d)")
_LOG_LIMITS = ("仅统计固定路径的文本日志（var/log/syslog、messages、kern.log、boot.log）；"
               "不读取轮转 .1、二进制 journal 或串口；匹配次数不等于独立故障数，"
               "历史记录不代表当前运行状态。")


def offline_logs_probe(context):
    """只读汇总离线目标固定文本日志中的历史错误特征，严格标注为 history。

    只返回特征名、证据码、次数、来源与最后时间；不返回日志原文、设备名或载荷。
    没有任何日志可读时 signals/codes 为 None（未知），不等于“零条错误”。
    """
    from evidence import SIGNALS as CODES
    from offline import BASE_LOGS
    from symptoms import log_signals

    if not isinstance(context, StaticTarget):
        raise ValueError("静态目标未绑定")
    counts, sources, missing, rows = {}, [], [], {}
    for name in BASE_LOGS:
        text = _read_static(context, name)
        if text is None:
            missing.append(name)
            continue
        sources.append(name)
        for line in text.splitlines():
            hits = log_signals([line])
            if not hits:
                continue
            stamp = _LOG_STAMP.match(line)
            last = stamp[1] if stamp else "时间未知"
            for label, num in hits.items():
                counts[label] = counts.get(label, 0) + num
                entry = rows.get((label, name))
                if entry is None:
                    rows[(label, name)] = {"signal": label, "code": CODES.get(label),
                                           "source": name, "count": num, "last": last}
                else:
                    entry["count"] += num
                    entry["last"] = last
    if not sources:
        return {
            **_scope_fields(context, scope="history"),
            "status": "unknown",
            "summary": "未取得历史文本日志",
            "sources": [],
            "missing": missing,
            "signals": None,
            "codes": None,
            "detail": None,
            "truncated": False,
            "gaps": ["未取得 var/log 下的历史文本日志，无法判断过去的启动异常"],
            "limits": _LOG_LIMITS,
        }
    detail = sorted(rows.values(), key=lambda r: (-r["count"], r["signal"], r["source"]))
    codes = sorted({entry["code"] for entry in detail if entry["code"]})
    gaps = [name + " 缺失、超限或不可读" for name in missing]
    status = "clue" if counts else "clear"
    summary = (f"已读取 {len(sources)} 份文本日志，命中 {len(counts)} 类历史特征"
               if counts else "已读文本日志未命中已知错误特征")
    return {
        **_scope_fields(context, scope="history"),
        "status": status,
        "summary": summary,
        "sources": sources,
        "missing": missing,
        "signals": counts,
        "codes": codes,
        "detail": detail[:_STATIC_MAX_CHECKS],
        "truncated": len(detail) > _STATIC_MAX_CHECKS,
        "gaps": gaps,
        "limits": _LOG_LIMITS,
    }


def simulation_probe(context):
    """只读提取隔离模拟启动报告中的启动阶段、静默时长与串口线索，不操作原盘。

    生产报告字段为 mode、silent_seconds、skills（guest.boot 的 evidence 是阶段）
    与 serial_signals（中文标签）；只返回受控枚举、计数、标签和证据码，不返回串口原文。
    生产报告没有固件/控制器字段，因此不输出这两项，避免把不可信来路文本当成报告事实。
    """
    import math

    from evidence import SIGNALS as CODES
    from simulation import STAGES

    if not isinstance(context, SimulationTarget):
        raise ValueError("模拟目标未绑定")
    report = context.report
    stages = tuple(label for _, label in STAGES)
    stage = None
    skills = report.get("skills")
    if isinstance(skills, (list, tuple)):
        for item in skills:
            if not isinstance(item, dict) or item.get("id") != "guest.boot":
                continue
            evidence = item.get("evidence")
            if isinstance(evidence, (list, tuple)) and evidence and evidence[0] in stages:
                stage = evidence[0]
                break

    raw_silent = report.get("silent_seconds")
    if (isinstance(raw_silent, bool) or not isinstance(raw_silent, (int, float))
            or not math.isfinite(raw_silent) or raw_silent < 0):
        silent_seconds = None
    else:
        silent_seconds = raw_silent
    silent = None if silent_seconds is None else silent_seconds >= 60

    raw_serial = report.get("serial_signals")
    serial_signals, unknown_signal_count, truncated = None, 0, False
    if isinstance(raw_serial, (list, tuple)) and all(
            isinstance(label, str) and 0 < len(label) <= 80 and label.isprintable()
            for label in raw_serial):
        unique = list(dict.fromkeys(raw_serial))
        # 只回传受控信号标签；未识别标签只计数不回显，避免把报告中的任意文本带出。
        known = [label for label in unique if label in CODES]
        unknown_signal_count = len(unique) - len(known)
        truncated = len(known) > 64
        serial_signals = known[:64]

    codes = set()
    if serial_signals is not None:
        codes.update(CODES[label] for label in serial_signals)
    if stage in CODES:
        codes.add(CODES[stage])
    if silent:
        codes.add("silent")

    if stage in ("内核崩溃", "进入紧急模式"):
        status, summary = "risk", "模拟启动阶段：" + stage
    elif stage is not None or codes or silent:
        status = "clue"
        if stage is not None:
            summary = "模拟启动阶段：" + stage
        elif silent:
            summary = "模拟启动超过 60 秒无串口输出"
        else:
            summary = f"模拟串口命中 {len(codes)} 类受控线索"
    else:
        status, summary = "unknown", "模拟报告缺少可核对的阶段与串口线索"

    gaps = []
    if stage is None:
        gaps.append("未解析到启动阶段（skills 中缺少 guest.boot 证据）")
    if serial_signals is None:
        gaps.append("报告缺少有效 serial_signals，无法核对串口线索")
    if silent_seconds is None:
        gaps.append("报告缺少有效 silent_seconds，静默时长未知")
    if unknown_signal_count:
        gaps.append(f"报告有 {unknown_signal_count} 个未识别的串口标签，未纳入结果")
    known = serial_signals is not None or stage is not None or silent is not None
    return {
        "scope": "simulation",
        "mode": context.mode,
        "runtime": "unknown",
        "status": status,
        "summary": summary,
        "stage": stage,
        "silent_seconds": silent_seconds,
        "silent": silent,
        "serial_signals": serial_signals,
        "unknown_signal_count": unknown_signal_count,
        "codes": sorted(codes) if known else None,
        "truncated": truncated,
        "gaps": gaps,
        "limits": "只解释本次隔离模拟会话的阶段、静默时长与串口标签；不代表原盘启动能力或当前运行状态；"
                  "不返回串口原文；生产报告未携带固件与控制器字段，结果不输出这两项。",
    }
