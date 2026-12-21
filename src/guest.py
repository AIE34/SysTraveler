"""从一次性系统副本中的采样服务读取数值，避免把救援机负载当作客机负载。"""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile

UNIT = """[Unit]
Description=SysTraveler temporary sample
After=local-fs.target
[Service]
ExecStart=/bin/sh /etc/systemd/system/syst-sample.sh
NoNewPrivileges=yes
"""
SCRIPT = r"""#!/bin/sh
cpu() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9, $5+$6;exit}' /proc/stat; }
set -- $(cpu)
while sleep 15; do
    a=$1; b=$2
    set -- $(cpu)
    total=$(($1-a))
    [ "$total" -gt 0 ] || continue
    busy=$((100-100*($2-b)/total))
    mem=$(awk '/^MemTotal:/{t=$2}/^MemAvailable:/{if(t>0)print int((t-$2)*100/t)}' /proc/meminfo)
    processes=$(ls -d /proc/[0-9]* 2>/dev/null | wc -l)
    failed=$(systemctl --failed --no-legend --plain | wc -l)
    echo "SYST_TOKEN:$busy:$mem:$processes:$failed:END" >/dev/ttyS0
done
"""


def parse(raw, token):
    """按本次会话标识和数值范围筛选串口数据，结果仅作诊断线索。"""
    matches = re.findall(b"SYST_" + token.encode() + rb":(\d{1,3}):(\d{1,3}):(\d{1,7}):(\d{1,6}):END", raw)
    if matches:
        cpu, mem, processes, failed = map(int, matches[-1])
        if cpu <= 100 and mem <= 100 and processes:
            return cpu, mem, processes, failed


def setup(root, token):
    """仅在临时副本中放置采样服务，逐级检查路径且不覆盖已有文件。"""
    path = root
    for part in ("etc", "systemd", "system", "multi-user.target.wants"):
        path = path / part
        if not stat.S_ISDIR(path.lstat().st_mode) or path.stat().st_dev != root.stat().st_dev:
            raise ValueError("无法安全放置临时采样服务")
    for name, data in (("syst-sample.sh", SCRIPT.replace("TOKEN", token)), ("syst-sample.service", UNIT)):
        with (path.parent / name).open("x") as stream:
            stream.write(data)
    (path / "syst-sample.service").symlink_to("../syst-sample.service")


@contextmanager
def temporary(disk, root, feed=None):
    """为采样单独复制工作盘，退出时一并清理服务和客机临时文件。"""
    from repair import mounted
    if shutil.disk_usage(disk.parent).free < disk.stat().st_size + 3 * 2**30:
        raise ValueError("需要额外一份整盘空间和 3 GiB 临时空间")
    with tempfile.TemporaryDirectory(dir=disk.parent) as name:
        target = Path(name) / "guest.raw"
        token = secrets.token_hex(12)
        if not feed:
            print("  准备客机临时副本，结束后自动删除…", flush=True)
        command = ["cp", "--sparse=always", "--reflink=auto", disk, target]
        # 用户在准备阶段退出时，不必等整份临时盘复制完成。
        with subprocess.Popen(command) as copying:
            while copying.poll() is None:
                if not feed:
                    copying.wait()
                elif feed.stop.wait(0.25):
                    copying.terminate()
                    copying.wait()
                    raise InterruptedError("已取消启动")
            if copying.returncode:
                raise subprocess.CalledProcessError(copying.returncode, command)
        target.chmod(0o600)
        with mounted(target, root, True) as path:
            setup(path, token)
        yield target, token


def sample(disk, root, **kwargs):
    """准备临时服务失败时退回虚拟机进程指标，避免把两种口径混用。"""
    from simulation import sample as launch
    with ExitStack() as cleanup:
        try:
            target, token = cleanup.enter_context(temporary(disk, root, **kwargs))
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            if not kwargs:
                print("  无法准备内部采样，仅显示虚拟机运行开销。", str(exc) if isinstance(exc, ValueError) else "")
            return launch(disk=disk, **kwargs)
        return launch(disk=target, token=token, **kwargs)
