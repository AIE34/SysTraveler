"""Integration check on a disposable restore, never on a host disk."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, "/usr/local/bin/syst")
from faults import CASES, inspect
from labdisk import LAB, config_change, require
from offline import directory_text
from repair import atomic, layout, mounted
from snapshots import fingerprint


def exercise():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=LAB) as tmp:
        folder = Path(tmp)
        target = folder / "disk.raw"
        subprocess.run(["cp", "--sparse=always", "--reflink=never", LAB / "disk.raw", target], check=True)
        require(fingerprint(target) == (LAB / "verified.sha256").read_text().strip(), "备份校验失败")
        target.chmod(0o600)
        (folder / "root.uuid").write_bytes((LAB / "root.uuid").read_bytes())
        disk, _, root = layout(folder)
        for case in CASES:
            with mounted(disk, root, True) as path:
                file = case.file(path)
                original = file.read_bytes()
                bad = config_change(case, original, original, True)
                atomic(file, original, bad)
            with mounted(disk, root, True) as path:
                found = inspect(lambda name: directory_text(path, name))
                require([f["key"] for f in found] == [case.key], "检测不匹配")
                file = case.file(path)
                after = config_change(case, original, file.read_bytes(), False)
                atomic(file, bad, after)
            with mounted(disk, root) as path:
                require(case.file(path).read_bytes() == original, "文件未恢复")
                require(not inspect(lambda name: directory_text(path, name)), "仍有故障")
            print("PASS", case.label, case.path, flush=True)


if __name__ == "__main__":
    exercise()
