"""Check the private output of qemu-fstab.sh using the packaged validation rules."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from fstab_cycle import FILES, STAGES, check_config, check_stage


def check(root, profile="ext4"):
    files = {name: (root / name).read_bytes() for name in FILES}
    check_config(files, profile)
    for stage in STAGES:
        check_stage(stage, files[stage + ".log"].decode().splitlines(), profile)


if __name__ == "__main__":
    check(Path.cwd(), *sys.argv[1:])
    print("PASS: boot failure, repair, boot mount, rollback, original failure")
