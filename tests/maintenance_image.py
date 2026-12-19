"""Exercise the interactive workspace with synthetic GPT/ext4 images only.

The ISO and boot checks are covered separately by install_image.py.
"""
from pathlib import Path
from unittest.mock import patch
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "/usr/local/bin/syst")
import maintenance as m
from repair import layout, mounted, locked_case

SIZE = 128 * 1024**2


def image(folder, old):
    disk = folder / "disk.raw"
    with disk.open("xb") as out:
        out.truncate(SIZE)
    subprocess.run(["sfdisk", "--quiet", disk], input=b"label: gpt\nstart=2048,size=245760,type=L\n",
                   check=True)
    subprocess.run(["mkfs.ext4", "-q", "-b", "4096", "-E", "offset=1048576", disk, "30720"],
                   check=True)
    uuid = m.installer.root_uuid(folder)
    (folder / "root.uuid").write_text(uuid)
    _, _, root = layout(folder)
    with mounted(disk, root, True) as path:
        (path / "etc").mkdir()
        (path / "etc/hostname").write_text("old" if old else "new")
        if old:
            user = path / "home/first"
            user.mkdir(parents=True)
            (user / "demo").write_text("hello")
        else:
            (path / "etc/passwd").write_text("traveler:x:1000:1000::/home/traveler:/bin/bash\n")
            user = path / "home/traveler"
            user.mkdir(parents=True)
            os.chown(user, 1000, 1000)


def exercise(base):
    lab = base / "lab"
    work = lab / "simulation"
    work.mkdir(parents=True)
    images = base / "images"
    images.mkdir()
    (images / "debian-13.6.0-amd64-netinst.iso").touch()
    image(work, True)
    disk, rows, root = layout(work)
    before = m.fingerprint(disk)
    binding = dict(m.profile(rows, root), size=SIZE)

    def select(title, options):
        print(title)
        return options[0][1]

    with (patch.object(m.lab, "LAB", lab), patch.object(m.migrate, "STORE", base / "transfers"),
          patch.object(m.installer, "media"), patch.object(m.installer, "check_boot", m.installer.root_uuid),
          patch.object(m.installer, "install", side_effect=lambda iso, stage, pw, size: image(stage, False)),
          patch.object(m.simulation, "open_target", side_effect=AssertionError("unexpected device")),
          patch.object(sys.stdin, "isatty", return_value=True), patch.object(m.getpass, "getpass", return_value="test-password"),
          patch("builtins.input", side_effect=["1", "1"]), locked_case(lab)):
        m.local_menu(select, work, binding, "10")
        old, = lab.glob("preinstall-*")
        if m.fingerprint(old / "disk.raw") != before:
            raise ValueError("original changed")
        disk, rows, root = layout(work)
        if not m.simulated(work, binding, disk, rows, root):
            raise ValueError("new system missing")
        with mounted(disk, root) as path:
            doc, = (path / "home/traveler").glob("Recovered-*/demo")
            if doc.stat().st_uid != 1000 or doc.read_text() != "hello" or (path / "etc/hostname").read_text() != "new":
                raise ValueError("unexpected data")
        print("PASS workspace reentry, retained old image, personal files and new settings")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        exercise(Path(tmp))
