"""Linux integration. Only a fresh loop device created here may receive writes."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/syst")
import blank
import installer
import storage
from repair import private_file
from snapshots import fingerprint


def run(stage, scratch, boot):
    source = private_file(stage / "disk.raw")
    target = scratch / "disk.raw"
    with target.open("xb") as out:
        out.truncate(source.stat().st_size)
    loop = subprocess.check_output(["losetup", "--find", "--show", "--partscan", target],
                                   text=True).strip()
    if not re.fullmatch("/dev/loop[0-9]+", loop):
        raise ValueError("expected new loop")
    try:
        def current():
            info = Path("/sys/class/block") / Path(loop).name
            backing = (info / "loop/backing_file").read_text().strip()
            if not target.samefile(backing):
                raise ValueError("unexpected loop mapping")
            return dict(path=loop, device=(info / "dev").read_text().strip(),
                        sequence=int((info / "diskseq").read_text()), sector=512,
                        model="test", size=target.stat().st_size)

        row = current()

        def resolve(token):
            if token != blank.identity(row) or current() != row:
                raise ValueError("identity changed")
            return row

        rows = storage.discover(storage.inventory(), reader=lambda r: None)
        if any(r.get("install_candidate") for r in rows if r["path"] == loop):
            raise ValueError("real menu exposed a loop device")
        with blank.exclusive(row) as fd:
            blank.check_zero(fd, row["size"])
        with (patch.object(blank, "resolve", side_effect=resolve),
              patch("builtins.input", return_value="安装 " + loop)):
            if blank.write_verified(scratch, source, row) != 11:
                raise ValueError("write cancelled")
    finally:
        subprocess.run(["losetup", "--detach", loop], check=True)
    if fingerprint(source) != fingerprint(target):
        raise ValueError("readback mismatch")
    print("PASS loop blank check, installation and full readback", flush=True)
    if boot:
        installer.check_boot(scratch)
        print("PASS installed target reached login", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        scratch = Path(tmp)
        if len(sys.argv) > 2:
            run(Path(sys.argv[2]), scratch, True)
        else:
            stage = scratch / "test"
            stage.mkdir()
            with (stage / "disk.raw").open("xb") as out:
                out.truncate(64 * 1024**2)
                out.seek(32 * 1024**2)
                out.write(b"SysTraveler")
            run(stage, scratch, False)
