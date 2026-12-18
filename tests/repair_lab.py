"""Integration fixture for a trusted, disposable Ubuntu cloud image only."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

sys.path.insert(0, "/usr/local/bin/syst")
from simulation import discover, inventory, open_target


def clone(directory, target):
    root, = [r for r in discover(inventory()) if r["path"] == target]
    with open_target(root) as (fd, size):
        if shutil.disk_usage(directory.parent).free < size + 4 * 1024**3:
            raise ValueError("insufficient space")
        directory.mkdir(mode=0o700)
        with (directory / "disk.raw").open("xb") as out:
            subprocess.run(["dd", "bs=4M", "conv=sparse,fsync", "status=none"],
                           stdin=fd, stdout=out, check=True)
            if out.tell() != size:
                raise ValueError("incomplete clone")
        (directory / "root.uuid").write_text(root["uuid"])
        print(directory, size, root["uuid"])


def inject(directory):
    from repair import layout, mounted, config
    disk, rows, root = layout(directory)
    with mounted(disk, root, True) as path:
        file = config(path)
        data = file.read_bytes()
        ref = b"LABEL=BOOT\t/boot\text4\tdefaults\t"
        if data.count(ref) != 1:
            raise ValueError("expected a fresh Ubuntu cloud image")
        system = path / "etc/systemd/system"
        wants = system / "multi-user.target.wants"
        if wants.resolve() != wants or not wants.is_dir():
            raise ValueError("unsafe unit directory")
        unit = system / "syst-lab.service"
        with unit.open("x") as out:
            out.write("""[Unit]
Description=Report lab boot mount
After=local-fs.target
RequiresMountsFor=/boot
[Service]
Type=oneshot
ExecStart=/usr/bin/findmnt -rn -M /boot -o TARGET,UUID,FSTYPE
StandardOutput=tty
TTYPath=/dev/ttyS0
""")
        (wants / unit.name).symlink_to("../" + unit.name)
        bad = f"UUID={uuid.uuid4()}\t/boot\text4\tdefaults\t"
        file.write_bytes(data.replace(ref, bad.encode()))
        print("injected", bad, flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("case")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--clone")
    action.add_argument("--inject", action="store_true")
    action.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    from repair import CASES, case_path, boot, layout, locked_case
    if not (args.case.isascii() and args.case.isalnum() and len(args.case) <= 41):
        parser.error("invalid case")
    if args.clone:
        CASES.mkdir(parents=True, exist_ok=True, mode=0o700)
        clone(CASES / args.case, args.clone)
    else:
        directory = case_path(args.case)
        with locked_case(directory):
            if args.inject:
                inject(directory)
            else:
                from repair import read_config, diagnose, boot_ref
                disk, rows, root = layout(directory)
                report = diagnose(read_config(disk, root), rows, root)
                uid = boot_ref(report)["reference"].removeprefix("UUID=")
                sys.exit(0 if boot(disk, uid) else 1)
