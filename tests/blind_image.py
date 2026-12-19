"""Run as root in an isolated mount namespace against a disposable disk copy."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
from unittest.mock import patch
import sys

if __name__ == "__main__":
    sys.path.insert(0, "/usr/local/bin/syst")

from repair import layout, mounted, atomic
from treatment import on_copy
from offline import collect, directory_text, new_report
from snapshots import fingerprint


def exercise(source, verify_boot=False):
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=source.parent) as tmp:
        folder = Path(tmp)
        disk = folder / "disk.raw"
        subprocess.run(["cp", "--sparse=always", "--reflink=never", source / "disk.raw", disk], check=True)
        disk.chmod(0o600)
        if fingerprint(disk) != (source / "verified.sha256").read_text().strip():
            raise ValueError("镜像校验失败")
        (folder / "root.uuid").write_bytes((source / "root.uuid").read_bytes())
        _, rows, root = layout(folder)
        boot, = [r for r in rows if r["label"] == "BOOT"]
        # Independent mutations, no injection module, journal or archived configuration.
        cases = [
            ("boot", "etc/fstab", r"^LABEL=BOOT\b", "UUID=aaaa0000-2222-4444-aabb-999988887777", "UUID="+boot["uuid"]),
            ("hostname", "etc/hostname", r"^[^\n]+", "rack 22!", None),
            ("keyboard", "etc/default/keyboard", r"^XKBLAYOUT=.*", 'XKBLAYOUT="bad map"', 'XKBLAYOUT="us"'),
            ("updates", "etc/apt/sources.list.d/ubuntu.sources", r"^URIs: .*archive.*", "URIs: broken-mirror", "URIs: https://archive.ubuntu.com/ubuntu/"),
            ("clock", "etc/systemd/timesyncd.conf", r"^#NTP=$", "NTP=ntp@bad", "#NTP=ntp@bad"),
            ("logs", "etc/logrotate.conf", r"^rotate\s+\d+", "rotate -9", "rotate 4"),
            ("console", "etc/default/console-setup", r"^CHARMAP=.*", 'CHARMAP="X-NO-SUCH-CODEPAGE"', 'CHARMAP="UTF-8"')]
        for key, name, pattern, wrong, expected in cases:
            with mounted(disk, root, True) as path:
                file = path / name
                before = file.read_bytes()
                bad, n = re.subn(pattern, wrong, before.decode(), count=1, flags=re.M)
                if not n:
                    raise ValueError(name)
                atomic(file, before, bad.encode())
            with mounted(disk, root) as path:
                report = collect(new_report("offline", root["path"], "Ubuntu"), rows,
                                 lambda config: directory_text(path, config))
                if report["repair_candidates"] != ["repair." + key]:
                    raise ValueError("诊断与样本不匹配")
            with patch("builtins.input", return_value="1"):
                result = on_copy(folder, disk, rows, root)
            with mounted(disk, root) as path:
                text = (path / name).read_text()
                ok = expected in text if expected else re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", text.strip())
                report = collect(new_report("offline", root["path"], "Ubuntu"), rows,
                                 lambda config: directory_text(path, config))
                if result != key or not ok or report["repair_candidates"]:
                    raise ValueError(key + " failed")
            print("PASS", key, flush=True)

        if verify_boot:
            import base64
            import time
            from simulation import layer, machine, accelerator, Monitor
            with disk.open("rb") as stream, layer(disk.stat().st_size) as delta, \
                    machine(stream.fileno(), delta, accelerator(), False) as proc:
                monitor = Monitor(proc)
                serial = b""
                for _ in range(150):
                    data = monitor.query("ringbuf-read", device="boot", size=65536, format="base64")
                    serial = (serial + base64.b64decode(data))[-262144:]
                    if b"emergency mode" in serial or b"Kernel panic" in serial:
                        raise ValueError("启动失败")
                    if b" login:" in serial:
                        print("PASS guest login", flush=True)
                        return
                    time.sleep(2)
                raise ValueError("未见串口登录提示")


if __name__ == "__main__":
    exercise(Path("/var/lib/syst/lab-target"), verify_boot=True)
