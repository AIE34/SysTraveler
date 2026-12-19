"""Prepare a trusted VMware Ubuntu test volume. Never writes to the source."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, "/usr/local/bin/syst")
from labdisk import LAB, changes, current, inspect_target, require
from repair import diagnose, digest, layout, read_config, sync_directory
from simulation import discover, identity, inventory, open_target, target_disk
from snapshots import fingerprint


def prepare(target, expected_uuid):
    os.umask(0o077)
    require(Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "VMware, Inc.",
            "仅支持 VMware")
    rows = discover(inventory())
    root, = [r for r in rows if r["path"] == target and r["uuid"] == expected_uuid]
    disk = target_disk(root, rows)
    parts = [r for r in rows if r["disk"] == disk["path"] and r["type"] == "part"]
    boot, = [r for r in parts if r["label"] == "BOOT" and r["fs"] == "ext4"]
    slot = next(p.name for p in Path("/dev/disk/by-path").iterdir()
                if p.resolve() == Path(disk["path"]))
    require(root["os"]["id"] == "ubuntu" and root["fs"] == "ext4" and
            all(p["partuuid"] for p in parts), "仅支持已确认身份的 Ubuntu 实验盘")
    LAB.mkdir(mode=0o700)
    with open_target(root) as (fd, size):
        require(shutil.disk_usage(LAB).free > 2 * size + 1024**3, "备份空间不足")
        raw = LAB / "disk.raw"
        with raw.open("xb") as out:
            subprocess.run(["dd", "bs=1M", "conv=sparse,fsync", "status=none"],
                           stdin=fd, stdout=out, check=True)
        require(raw.stat().st_size == size, "备份不完整")
        raw.chmod(0o400)
        (LAB / "root.uuid").write_text(root["uuid"])
        with tempfile.TemporaryDirectory(dir=LAB) as tmp:
            folder = Path(tmp)
            restored = folder / "disk.raw"
            subprocess.run(["cp", "--reflink=never", "--sparse=always", raw, restored], check=True)
            (folder / "root.uuid").write_text(root["uuid"])
            os.lseek(fd, 0, os.SEEK_SET)
            subprocess.run(["cmp", "-", restored], stdin=fd, check=True)
            _, volumes, saved = layout(folder)
            original = read_config(restored, saved)
            require(diagnose(original, volumes, saved).status == "clear", "还原配置异常")
            checksum = fingerprint(restored)
            require(checksum == fingerprint(raw), "备份校验不一致")
    binding = dict(slot=slot, uuid=root["uuid"], size=size, partuuid=root["partuuid"],
                   boot=boot["uuid"], partitions=sorted(r["partuuid"] for r in parts),
                   config=digest(original), sha256=checksum)
    again, checked, group = inspect_target(binding, identity(root))
    require(current(again) == original, "配置已变化")
    bad = changes(original, original, group, again, checked, True)
    require(changes(bad, original, group, again, checked, False) == original, "修复预检失败")
    (LAB / "original.fstab").write_bytes(original)
    (LAB / "verified.sha256").write_text(checksum)
    with (LAB / "target.json").open("x") as out:
        json.dump(binding, out)
    sync_directory(LAB)
    print("已验证并登记", target, checksum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root_partition")
    parser.add_argument("filesystem_uuid")
    args = parser.parse_args()
    prepare(args.root_partition, args.filesystem_uuid)
