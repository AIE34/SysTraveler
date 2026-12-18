#!/bin/bash
# Only a fresh regular file is formatted. Never accept an external device.
set -euo pipefail
lab=$(mktemp -d /var/tmp/syst-lab.XXXXXXXX)
loop=
cleanup() {
    if [[ -n "$loop" ]]; then sudo -n losetup -d "$loop"; fi
    rm -f -- "$lab/root/etc/fstab" "$lab/root/etc/os-release" "$lab/disk.img"
    rm -f -- "$lab/root/boot/grub/grub.cfg" "$lab/root/boot/vmlinuz-lab"
    rmdir "$lab/root/boot/grub" "$lab/root/boot" "$lab/root/etc" "$lab/root" "$lab"
}
trap cleanup EXIT
mkdir -p "$lab/root/etc" "$lab/root/boot/grub"
printf 'ID=lab\nNAME=Lab\n' > "$lab/root/etc/os-release"
uuid=$(cat /proc/sys/kernel/random/uuid)
missing=$(cat /proc/sys/kernel/random/uuid)
cat > "$lab/root/etc/fstab" <<EOF
UUID=$uuid / ext4 defaults 0 1
UUID=$missing /data ext4 defaults 0 2
UUID=$missing /archive ext4 nofail 0 2
EOF
printf 'fixture' > "$lab/root/boot/vmlinuz-lab"
cat > "$lab/root/boot/grub/grub.cfg" <<EOF
linux /boot/vmlinuz-lab root=UUID=$uuid
initrd /boot/initrd-missing
EOF
truncate -s 32M "$lab/disk.img"
mkfs.ext4 -q -U "$uuid" -d "$lab/root" "$lab/disk.img"
before=$(sha256sum "$lab/disk.img")
loop=$(sudo -n losetup --read-only --find --show "$lab/disk.img")
udevadm settle
syst diagnose --target "$loop" --json | python3 -c '
import json, sys
report = json.load(sys.stdin)
checks = report["mount_checks"]
observed = [(x["line"], x["mount"], x["status"]) for x in checks]
print(observed)
if observed != [(1, "/", "clear"), (2, "/data", "risk"), (3, "/archive", "clue")]:
    raise SystemExit("unexpected fstab findings")
boot = next(r for r in report["skills"] if r["id"] == "boot.grub")
print(boot["status"], boot["summary"])
if boot["status"] != "risk" or "initrd-missing" not in boot["summary"]:
    raise SystemExit("missing initrd not detected")
if report["boot"] != "unknown" or len(report["risks"]) != 2:
    raise SystemExit("unexpected assessment")
'
[[ "$before" == "$(sha256sum "$lab/disk.img")" ]]
echo "Image SHA-256 unchanged"
