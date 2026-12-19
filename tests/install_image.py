"""Offline integration run; create and replace only temporary virtual disks."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/syst")

from installer import activate, check_boot, install
from migrate import export, manifest, restore
from repair import layout, mounted
from snapshots import fingerprint, stamp


def verify_replacement(stage, scratch):
    uuid = check_boot(stage)
    print("PASS installed system boots", flush=True)
    case = scratch / "lab"
    case.mkdir()
    disk = case / "disk.raw"
    # A second isolated system with synthetic data acts as the old installation.
    subprocess.run(["cp", "--sparse=always", "--reflink=auto", stage / "disk.raw", disk], check=True)
    (case / "root.uuid").write_text(uuid)
    _, _, root = layout(case)
    marker = "home/traveler/test-document.txt"
    with mounted(disk, root, True) as path:
        with (path / marker).open("x") as out:
            out.write("migration test\n")
    bundle = scratch / "transfer"
    with mounted(disk, root) as path:
        index = export(path, bundle)
    old = fingerprint(disk)
    previous = activate(stage, case, stamp(disk))
    if previous != stage or fingerprint(previous / "disk.raw") != old:
        raise ValueError("旧虚拟盘保留失败")
    print("PASS previous disk preserved", flush=True)
    with mounted(disk, root, True) as path:
        if (path / marker).exists():
            raise ValueError("未完成替换")
        result = restore(bundle, path)
    with mounted(disk, root) as path:
        if (manifest(path / result) != index["files"] or
                (path / result / marker).read_text() != "migration test\n"):
            raise ValueError("资料恢复不完整")
    print("PASS recovered", len(index["files"]), "files on replacement")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        scratch = Path(tmp)
        stage = scratch / "stage"
        stage.mkdir()
        install(Path("/var/lib/syst/images/debian-13.6.0-amd64-netinst.iso"), stage, secrets.token_urlsafe(24), 10 * 2**30)
        verify_replacement(stage, scratch)
