"""Run as root in an isolated mount namespace against a disposable disk copy."""
from pathlib import Path
import os
import re
import subprocess
import tempfile
from unittest.mock import patch

from repair import layout, mounted, atomic
from treatment import on_copy
from snapshots import fingerprint


def exercise(source):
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
            with patch("builtins.input", return_value="1"):
                result = on_copy(folder, disk, rows, root)
            with mounted(disk, root) as path:
                text = (path / name).read_text()
                ok = expected in text if expected else re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", text.strip())
                if result != key or not ok:
                    raise ValueError(key + " failed")
            print("PASS", key, flush=True)
