"""Two temporary ext4 volumes. No host device or existing case is written."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, "/usr/local/bin/syst")
from migrate import export, restore, verify, manifest
from repair import mounted


def exercise():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        src, dst = folder / "source", folder / "target"
        row = dict(offset=0, size=64 * 1024**2)
        for file in (src, dst):
            with file.open("xb") as out:
                out.truncate(row["size"])
            subprocess.run(["mkfs.ext4", "-q", file], check=True)
        with mounted(src, row, True) as path:
            user = path / "home/test/Documents"
            user.mkdir(parents=True)
            (user / "项目.txt").write_bytes(os.urandom(32768))
            (user / "link").symlink_to("/etc/shadow")
            (path / "etc").mkdir()
            (path / "etc/hostname").write_text("ubuntu\n")
            (path / "var/lib/dpkg").mkdir(parents=True)
            (path / "var/lib/dpkg/status").write_text("Package: bash\nStatus: install ok installed\n")
        bundle = folder / "rescue"
        with mounted(src, row) as path:
            index = export(path, bundle)
        if index["skipped"] != 1 or index["home_files"] != 1 or len(index["files"]) != 3:
            raise ValueError(index)
        with mounted(dst, row, True) as path:
            sub = restore(bundle, path)
        with mounted(dst, row) as path:
            if manifest(path / sub) != index["files"]:
                raise ValueError("restore")
        (bundle / "data/packages.txt").write_text("tamper")
        try:
            verify(bundle)
        except ValueError:
            print("PASS transfer: two ext4 images, remount, link excluded, tamper rejected")
            return
        raise ValueError("tamper accepted")


if __name__ == "__main__":
    exercise()
