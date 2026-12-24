"""在隔离的 QEMU 会话中观察启动和资源使用，试启动的临时写入不合并到基础盘。"""
import base64
import io
import threading
from collections import deque
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from linuxfs import LINUX_FS, inspect_btrfs, inspect_lvm, inspect_xfs
from observe import INTERVAL, WINDOW
from skills import REGISTRY
from symptoms import log_signals
from storage import discover, inventory, recheck, EXT

QEMU = next((p for p in ("/usr/bin/qemu-system-x86_64", "/usr/bin/qemu-kvm")
             if Path(p).is_file()), None)
IMAGE = "/usr/bin/qemu-img"
LIMIT = 2 * 1024**3


def reason(row):
    """判定目标是否具备隔离试启动条件；不满足时返回可读原因，空串表示允许。"""
    if not row.get("selectable") or "device" not in row or not row.get("os"):
        return "需要独立的离线系统盘"
    fs = (row.get("fs") or "").lower()
    if (row.get("type") not in ("part", "lvm") or fs not in LINUX_FS or row["mounts"]
            or row["protected"] or row.get("conflict") or not row.get("uuid")):
        return "需要未挂载的 Linux 根分区或单盘 LVM"
    if row.get("type") == "lvm":
        raw_parents = row.get("lvm_parents")
        parents = sorted(set(raw_parents)) if raw_parents else []
        if len(parents) != 1 or parents[0] != row.get("disk"):
            return "不支持多盘或父盘不明的 LVM 试启动"
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return "需要 x86_64 Linux"
    if not Path("/usr/bin/setpriv").is_file():
        return "缺少 setpriv"
    if not QEMU or not Path(IMAGE).is_file():
        return "缺少 QEMU 或 qemu-img"
    return ""


def identity(row):
    """将选择时的设备、分区和系统信息绑定，供提权后的会话重新定位。"""
    keys = ("path", "disk", "device", "size", "uuid", "partuuid", "fs", "os")
    return hashlib.sha256(json.dumps([row[k] for k in keys], sort_keys=True).encode()).hexdigest()


def verify_simulation_storage(row):
    """只读试启动前核验 XFS/Btrfs/单盘 LVM 的单盘单卷身份，防止多设备或跨盘卷进入模拟启动。"""
    fs = (row.get("fs") or "").lower()
    if row.get("type") == "lvm":
        lvm = inspect_lvm(row)
        if not lvm["single_disk"]:
            raise ValueError("LVM 不符合单盘线性已激活要求：" + lvm["reason"])
    if fs == "xfs":
        info = inspect_xfs(row["path"], expected_uuid=row.get("uuid"))
        if not info.get("uuid") or info["uuid"].lower() != (row.get("uuid") or "").lower():
            raise ValueError("XFS 超级块 UUID 缺失或不符")
    elif fs == "btrfs":
        info = inspect_btrfs(row["path"], expected_uuid=row.get("uuid"))
        if (not info.get("uuid") or info["uuid"].lower() != (row.get("uuid") or "").lower()
                or info["multi_device"] or info["num_devices"] != 1):
            raise ValueError("仅支持可验证的单设备 Btrfs 只读试启动")


def target_disk(row, rows):
    """复核整盘的所有子设备，排除多系统、已挂载、受保护或映射关系复杂的磁盘。"""
    root = recheck(row, rows)
    if reason(root):
        raise ValueError(reason(root))
    group = [r for r in rows if r["disk"] == root["disk"]]
    disks = [r for r in group if r["type"] == "disk" and r["path"] == root["disk"]]
    if (len(disks) != 1 or len(disks[0].get("systems", [])) != 1
            or any(r["protected"] or r["mounts"] or r.get("conflict")
                   or r["type"] not in ("disk", "part", "lvm") for r in group)):
        raise ValueError("整盘存在占用、分层设备、标识冲突或多个系统")
    for item in group:
        if item["type"] == "lvm":
            raw_parents = item.get("lvm_parents")
            parents = sorted(set(raw_parents)) if raw_parents else []
            if parents != [root["disk"]]:
                raise ValueError("整盘包含跨盘或父盘不明的 LVM，拒绝操作")
    return disks[0]


def accelerator():
    """探测 QEMU 可用加速后端：有 /dev/kvm 读写权限时优先 kvm，否则回退 tcg。"""
    result = subprocess.run([QEMU, "-accel", "help"], check=True, capture_output=True,
                            text=True, timeout=5).stdout.split()
    if "kvm" in result and os.access("/dev/kvm", os.R_OK | os.W_OK):
        return "kvm"
    if "tcg" in result:
        return "tcg"
    raise ValueError("KVM 不可用且 QEMU 缺少 TCG")


def command(base, overlay, accel, block=True):
    """构造后台采样 QEMU 参数：只读 fd 基础盘+临时 qcow2 写层，禁用网卡、图形与重启。"""
    driver = "host_device" if block else "file"
    return [QEMU, "-machine", "pc", "-accel", accel, "-m", "1024", "-smp", "1",
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
            "-nic", "none", "-monitor", "none", "-qmp", "stdio",
            "-chardev", "ringbuf,id=boot,size=65536", "-serial", "chardev:boot",
            "-add-fd", f"fd={base},set=1", "-add-fd", f"fd={overlay},set=2",
            "-blockdev", f"driver={driver},filename=/dev/fdset/1,node-name=source,read-only=on",
            "-blockdev", "driver=raw,file=source,node-name=base,read-only=on",
            "-blockdev", "driver=file,filename=/dev/fdset/2,node-name=delta",
            "-blockdev", "driver=qcow2,file=delta,backing=base,node-name=trial",
            "-device", "virtio-blk-pci,drive=trial,id=system,bootindex=1"]


@contextmanager
def layer(size):
    """给本次启动创建临时写层，关闭会话后不保留客机产生的更改。"""
    if os.stat("/var/tmp").st_dev != os.stat("/").st_dev:
        raise ValueError("暂存区需位于救援根分区")
    if shutil.disk_usage("/var/tmp").free < LIMIT + 1024**3:
        raise ValueError("暂存区至少需 3 GiB 空闲")
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="syst-") as directory:
        path = Path(directory) / "trial.qcow2"
        subprocess.run([IMAGE, "create", "-q", "-f", "qcow2", str(path), str(size)],
                       timeout=10, check=True)
        with path.open("r+b") as stream:
            path.unlink()
            yield stream.fileno()


@contextmanager
def machine(base, overlay, accel, block=True):
    """将磁盘句柄交给降权后的 QEMU，离开上下文时终止并回收进程。"""
    import resource
    from pwd import getpwnam
    account = getpwnam("nobody")
    groups = []
    if accel == "kvm":
        from grp import getgrnam
        groups.append(getgrnam("kvm").gr_gid)
    args = ["/usr/bin/setpriv", "--no-new-privs", "--pdeathsig", "KILL",
            *command(base, overlay, accel, block)]
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen(args, pass_fds=(base, overlay), user=account.pw_uid,
                              group=account.pw_gid, extra_groups=groups, cwd="/",
                              env={"LANG": "C", "PATH": "/usr/bin:/bin"},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                              bufsize=0) as proc:
            try:
                resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                errors.seek(0)
                if proc.returncode and errors.read(1):
                    errors.seek(0)
                    print("QEMU", ascii(errors.read(512).decode(errors="replace")), flush=True)


class Monitor:
    """通过 QMP 请求启动和磁盘数据，区分异步事件与命令响应。"""
    def __init__(self, proc):
        self.proc = proc
        self.buffer = b""
        if "QMP" not in self.message(time.monotonic() + 12):
            raise RuntimeError("QMP 握手失败")
        self.query("qmp_capabilities")

    def message(self, deadline):
        while b"\n" not in self.buffer:
            if not select.select([self.proc.stdout], [], [], max(0, deadline-time.monotonic()))[0]:
                raise RuntimeError("QMP 响应超时")
            data = os.read(self.proc.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError("虚拟机已退出，启动结果需核实")
            self.buffer += data
            if len(self.buffer) > 1024**2:
                raise RuntimeError("QMP 消息超限")
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)

    def query(self, name, **args):
        payload = json.dumps({"execute": name, "arguments": args}).encode() + b"\n"
        self.proc.stdin.write(payload)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            reply = self.message(deadline)
            if "return" in reply:
                return reply["return"]
            if "error" in reply:
                raise RuntimeError("QMP 查询失败 " + name)
        raise RuntimeError("QMP 查询超时")

@contextmanager
def open_target(row, *, write=False):
    """复核路径和已打开设备的身份与容量。试启动只读，覆盖流程仅限普通 ext 分区。"""
    if write and (row.get("type") != "part" or (row.get("fs") or "").lower() not in EXT):
        raise ValueError("仅允许对普通 ext 分区执行整盘写入/覆盖，XFS/Btrfs/LVM 仅支持只读试启动")
    rows = discover(inventory())
    disk = target_disk(row, rows)
    if not write and ((row.get("fs") or "").lower() in ("xfs", "btrfs") or row.get("type") == "lvm"):
        verify_simulation_storage(row)
    fd = os.open(disk["path"], (os.O_RDWR if write else os.O_RDONLY) | os.O_EXCL | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        number = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        if (not stat.S_ISBLK(info.st_mode) or number != disk["device"]
                or os.lseek(fd, 0, os.SEEK_END) != disk["size"]):
            raise ValueError("整盘设备已变化")
        os.lseek(fd, 0, os.SEEK_SET)
        again = target_disk(row, discover(inventory()))
        if again["device"] != number or again["size"] != disk["size"]:
            raise ValueError("整盘身份复核失败")
        yield fd, disk["size"]
    finally:
        os.close(fd)

STAGES = ((b"Linux version ", "内核已加载"), (b"systemd[1]", "已进入 systemd"),
          (b" login:", "已出现串口登录提示"), (b"emergency mode", "进入紧急模式"),
          (b"Kernel panic", "内核崩溃"))


def evidence(data):
    """按 STAGES 优先级识别串口输出已到达的最深启动阶段索引（0 表示尚无有效标记）。"""
    return next((i for i in range(len(STAGES), 0, -1) if STAGES[i-1][0] in data), 0)


def resources(pid):
    """读取 /proc/<pid>/stat 计算 QEMU 进程累计 CPU 秒数与驻留内存（MiB）。"""
    stat_fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    cpu = (int(stat_fields[11]) + int(stat_fields[12])) / os.sysconf("SC_CLK_TCK")
    rss = int(stat_fields[21]) * os.sysconf("SC_PAGE_SIZE") / 1024**2
    return time.monotonic(), cpu, rss


def session(proc, overlay, token=None, feed=None):
    """分开记录串口证据、客机内部指标和 QEMU 开销，过期的客机样本不作为实时结果。"""
    from guest import parse
    guest_samples = deque(maxlen=WINDOW // INTERVAL)
    tail = b""
    monitor = Monitor(proc)
    last, cpu, _ = resources(proc.pid)
    started, heard = last, False
    deadline = last + WINDOW
    samples = deque(maxlen=WINDOW // INTERVAL)
    serial = b""
    signals = set()
    stage = 0
    if feed:
        feed.latest = "  虚拟机运行中，等待首个样本…"
    else:
        print("  QEMU 已连接 · 1 vCPU / 1024 MiB / 无网卡 · 退出采样后丢弃本次启动的写入")
        print("  实时采样 · 模拟系统" if token else "  仅显示虚拟机运行开销，无法读取系统内部数据。")
    refresh = True
    while True:
        now, used, rss = resources(proc.pid)
        if now >= deadline:
            if feed:
                feed.latest = "  采样已超时，请重新启动。"
            else:
                print("  30 分钟无操作，结束虚拟启动。")
            return "0"
        if now - last >= INTERVAL:
            samples.append((now, 100 * (used - cpu) / (now - last), rss))
            last, cpu = now, used
        while samples and samples[0][0] <= now - WINDOW:
            samples.popleft()
        state = monitor.query("query-status")["status"]
        if state != "running":
            raise RuntimeError("虚拟机状态异常 " + ascii(state))
        data = monitor.query("ringbuf-read", device="boot", size=65536, format="base64")
        block = base64.b64decode(data)
        heard |= bool(block.strip())
        serial = (serial[-64:] + block)[-65600:]
        if token and block:
            packet = tail + block
            stats = parse(packet, token)
            if stats:
                refresh = refresh or not guest_samples
                guest_samples.append((now, stats))
            tail = packet.rsplit(b":END", 1)[-1][-100:]
        while guest_samples and guest_samples[0][0] <= now - WINDOW:
            guest_samples.popleft()
        stage = max(stage, evidence(serial))
        signals.update(log_signals(serial.decode(errors="replace").splitlines()))
        if refresh:
            buffer = io.StringIO()
            def emit(message):
                print(message, file=buffer)
            stats = monitor.query("query-blockstats")[0]["stats"]
            from knowledge import enrich
            findings = REGISTRY.run("simulation", stage=STAGES[stage-1][1] if stage else None)
            facts = dict(mode="simulation", silent_seconds=0 if heard else now-started, skills=findings, serial_signals=sorted(signals))
            from skills.probe_ops import SimulationTarget
            observed = REGISTRY.invoke("probe.simulation","simulation",context=SimulationTarget(facts))
            emit("  模拟核对  "+observed["summary"])
            for option in enrich(facts, False if feed else None)["knowledge"].get("options", [])[:2]:
                emit("  模拟候选  " + option["title"] + " · " + option["confidence"])
            for finding in findings:
                emit("  启动证据  " + finding["summary"] + " · " + finding["next_check"])
            if signals:
                emit("  串口线索  " + "、".join(sorted(signals)) + " · 仅限当前模拟会话")
            emit(f"  虚拟盘读 {stats['rd_bytes']/1024**2:.1f} MiB  写 {stats['wr_bytes']/1024**2:.1f} MiB"
                  f"  覆盖层 {os.fstat(overlay).st_blocks/2048:.1f} MiB")
            if guest_samples and now - guest_samples[-1][0] <= 3 * INTERVAL:
                stamp, (cpu_pct, mem, processes, failed) = guest_samples[-1]
                emit(f"  模拟系统 CPU {cpu_pct}% · 内存 {mem}% · 进程 {processes} · 异常服务 {failed} · {int(now-stamp)} 秒前")
            elif token:
                emit("  暂未收到系统数据，仅显示虚拟机运行开销。" if samples else "  等待模拟系统启动…")
            if samples and (not guest_samples or now - guest_samples[-1][0] > 3 * INTERVAL):
                emit(f"  虚拟机进程 CPU {samples[-1][1]:.1f}%（单核基准）  驻留内存 {samples[-1][2]:.1f} MiB"
                      f"  {len(samples)} 个样本  CPU 峰值 {max(x[1] for x in samples):.1f}%")
            elif not token:
                emit(f"  等待首个 {INTERVAL} 秒样本")
            if feed:
                feed.latest = buffer.getvalue().rstrip()
            else:
                print(buffer.getvalue(), end="")
                print("  [1] 查看实时结果   [0] 停止并返回   [Q] 停止并退出\n  traveler > ", end="", flush=True)
        refresh = False
        wait = max(0, min(last + INTERVAL, deadline) - time.monotonic())
        if feed:
            if feed.stop.wait(min(2, wait)):
                return "0"
            refresh = True
            deadline = feed.touched + WINDOW
            continue
        if select.select([sys.stdin], [], [], wait)[0]:
            line = sys.stdin.readline()
            print()
            if not line or line.strip().lower() == "q":
                return "q"
            if line.strip() == "0":
                return "0"
            deadline = time.monotonic() + WINDOW
            refresh = True


class Background:
    """后台独占 QMP，界面只读取完整结果。退出前等待覆盖层和子进程释放。"""
    def __init__(self, context):
        from dataclasses import replace
        self.stop = threading.Event()
        self.touched = time.monotonic()
        self.latest = "  正在准备启动副本…"
        self.issues = ()
        self.context = replace(context, feed=self)
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            REGISTRY.invoke("simulation.sample", "workspace", context=self.context)
        except Exception as exc:
            self.latest = "  虚拟启动失败 · " + (str(exc) if str(exc).isprintable() else ascii(exc))

    def close(self):
        self.stop.set()
        self.thread.join()


def launch(token, select_item):
    """提权后重新扫描目标并匹配令牌，不直接接受外部指定的设备路径。"""
    if not sys.platform.startswith("linux") or os.geteuid() != 0 or not sys.stdin.isatty():
        raise ValueError("虚拟启动需要本地交互授权")
    matches = [r for r in discover(inventory()) if identity(r) == token]
    if len(matches) != 1:
        raise ValueError("目标身份不唯一或已变化")
    row = matches[0]
    if reason(row):
        raise ValueError(reason(row))
    from workspace import enter
    return enter(row, token, select_item)


def console_command(base, overlay, accel, block=True):
    """交互串口终端命令：保持只读基础盘与临时写层，禁用网络与宿主机图形。"""
    driver = "host_device" if block else "file"
    return [QEMU, "-machine", "pc", "-accel", accel, "-m", "1024", "-smp", "1",
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
            "-nic", "none", "-monitor", "none", "-serial", "stdio",
            "-add-fd", f"fd={base},set=1", "-add-fd", f"fd={overlay},set=2",
            "-blockdev", f"driver={driver},filename=/dev/fdset/1,node-name=source,read-only=on",
            "-blockdev", "driver=raw,file=source,node-name=base,read-only=on",
            "-blockdev", "driver=file,filename=/dev/fdset/2,node-name=delta",
            "-blockdev", "driver=qcow2,file=delta,backing=base,node-name=trial",
            "-device", "virtio-blk-pci,drive=trial,id=system,bootindex=1"]


def console(row=None, disk=None):
    """在 syst 内打开临时串口终端，Ctrl+] 随时断开；退出后自动丢弃本次写入。"""
    if sys.platform != "linux":
        raise ValueError("交互串口终端仅支持 Linux")
    if int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]) < 1536 * 1024:
        raise ValueError("可用内存不足 1.5 GiB")
    import pty
    import resource
    import termios
    import tty
    from contextlib import nullcontext
    from pwd import getpwnam
    accel = accelerator()
    print(f"  BIOS · {accel.upper()} · 无网卡 · 临时写层（退出后本次终端修改自动丢弃）")
    print("  退出终端：系统内执行 sudo poweroff 关机，或按 Ctrl+] 断开。\n", flush=True)
    account = getpwnam("nobody")
    groups = []
    if accel == "kvm":
        from grp import getgrnam
        groups.append(getgrnam("kvm").gr_gid)
    with (disk.open("rb") if disk else nullcontext()) as stream:
        source = nullcontext((stream.fileno(), disk.stat().st_size)) if disk else open_target(row)
        with source as (base, size), layer(size) as overlay, tempfile.TemporaryFile() as errors:
            args = ["/usr/bin/setpriv", "--no-new-privs", "--pdeathsig", "KILL",
                    *console_command(base, overlay, accel, disk is None)]
            master, slave = pty.openpty()
            stdin_fd = sys.stdin.fileno()
            stdout_fd = sys.stdout.fileno()
            old_tty = termios.tcgetattr(stdin_fd) if sys.stdin.isatty() else None
            try:
                if old_tty is not None:
                    tty.setraw(stdin_fd)
                with subprocess.Popen(args, pass_fds=(base, overlay), user=account.pw_uid,
                                      group=account.pw_gid, extra_groups=groups, cwd="/",
                                      env={"LANG": "C", "PATH": "/usr/bin:/bin"},
                                      stdin=slave, stdout=slave, stderr=errors,
                                      close_fds=True) as proc:
                    os.close(slave)
                    slave = -1
                    resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
                    try:
                        while proc.poll() is None:
                            readers, _, _ = select.select([master, stdin_fd], [], [], 0.25)
                            if master in readers:
                                try:
                                    data = os.read(master, 4096)
                                except OSError:
                                    break
                                if not data:
                                    break
                                os.write(stdout_fd, data)
                            if stdin_fd in readers:
                                data = os.read(stdin_fd, 1024)
                                if not data or b"\x1d" in data:
                                    break
                                os.write(master, data)
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=4)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait()
            finally:
                if old_tty is not None:
                    termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_tty)
                if slave >= 0:
                    os.close(slave)
                os.close(master)
    print("\n  已退出模拟终端并丢弃临时写层。")
    return 0


def sample(row=None, disk=None, token=None, feed=None):
    """校验宿主机可用内存>=1.5 GiB 后拉起隔离 QEMU 采样会话，退出时自动释放覆盖层。"""
    if feed and feed.stop.is_set():
        return 0
    if int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]) < 1536*1024:
        raise ValueError("可用内存不足 1.5 GiB")
    accel = accelerator()
    if not feed:
        print(f"  BIOS · {accel.upper()} · 仅验证模拟环境中的启动表现")
    from contextlib import nullcontext
    with (disk.open("rb") if disk else nullcontext()) as stream:
        source = nullcontext((stream.fileno(), disk.stat().st_size)) if disk else open_target(row)
        with source as (base, size), layer(size) as overlay:
            with machine(base, overlay, accel, disk is None) as proc:
                result = session(proc, overlay, token, feed)
    if not feed:
        print("  已停止虚拟机并释放临时覆盖层。")
    return 10 if result == "q" else 0


def simulate(row, select_item):
    """交互确认后生成目标身份令牌并拉起模拟启动会话；非 root 时通过 sudo 传递令牌而非路径。"""
    import profiles
    print("  模拟启动 ·", ascii(row["disk"]))
    if input("  [1] 进入   [0] 返回 > ").strip().lower() not in ("1", "y"):
        return "0"
    token = identity(row)
    if os.geteuid() == 0:
        code = launch(token, select_item)
    else:
        code = subprocess.call(["/usr/bin/sudo", "--", "/usr/local/bin/syst",
                                "--virtual-session", token,"--session-profile", profiles.active or "rules"])
    if code not in (0, 10):
        print("  虚拟启动未完成，请检查授权、设备占用和已安装的 syst 版本。")
    return "q" if code == 10 else "0"
