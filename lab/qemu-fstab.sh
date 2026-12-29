#!/usr/bin/env bash
# Debian 13 amd64. No host mount, loop, sudo, network or existing disk input.
set -euo pipefail
if [[ $EUID == 0 || $# != 2 || $1 != --run || ! -d $2 ]]; then
    echo 'usage (unprivileged): bash lab/qemu-fstab.sh --run EXTRACTED_DEBIAN_ROOT' >&2
    exit 2
fi
repo=$(cd "$(dirname "$0")/.." && pwd -P)
T=$(cd "$2" && pwd -P)
umask 077
work=$(mktemp -d /tmp/syst-fstab.XXXXXXXX)
echo "Private test workspace (retained for inspection): $work"
cd "$work"
python3 -B "$repo/scripts/package_local.py" --build --verify --output-dir "$work/pkg"
export PATH="$T/usr/sbin:$T/usr/bin:$PATH"
export LD_LIBRARY_PATH="$T/usr/lib/x86_64-linux-gnu"
export MKE2FS_CONFIG="$T/etc/mke2fs.conf"
export LC_ALL=C
kernels=("$T"/boot/vmlinuz-*)
[[ ${#kernels[@]} == 1 && -f ${kernels[0]} ]]
k=${kernels[0]##*/vmlinuz-}
[[ $k =~ ^[0-9.+a-z-]+-amd64$ ]]

mkdir -p rescue/{bin,dev,etc,lib,lib64,proc,sys,run,tmp,mnt,usr/bin,usr/lib,var/lib/syst/cases} bootroot/{bin,dev,sys,proc,boot,etc,run} kernel outer/demo
chmod 700 outer/demo
cp "$T"/usr/bin/busybox rescue/bin/
ln -sf busybox rescue/bin/sh
cp -a /usr/lib/python3.13 rescue/usr/lib/
cp /usr/bin/python3.13 rescue/usr/bin/
cp "$T"/usr/sbin/sfdisk /usr/sbin/blkid "$T"/usr/bin/{mount,umount} rescue/bin/
cp pkg/syst rescue/bin/
ldd rescue/bin/{sfdisk,blkid,mount,umount} rescue/usr/bin/python3.13 rescue/usr/lib/python3.13/lib-dynload/*.so | awk '$2=="=>" && $3~/^\// {print $3}' | sort -u | while read -r lib; do cp -L "$lib" rescue/lib/; done
cp "$T"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 rescue/lib64/
ln -sf /proc/self/mounts rescue/etc/mtab
n=0
for m in ext4 virtio_blk loop; do
 modprobe -d "$T" -S "$k" --show-depends "$m" > deps
 while read -r kind f rest; do
  [[ $kind == insmod ]] || continue
  n=$((n+1)); xz -dc "$f" > "rescue/$(printf %03d "$n").ko"
 done < deps
done
cp -a rescue/lib rescue/lib64 bootroot/
cp rescue/bin/{busybox,mount,blkid} bootroot/bin/
ln -sf busybox bootroot/bin/sh
ln -sf /proc/self/mounts bootroot/etc/mtab
cp "$T"/boot/vmlinuz-* kernel/
echo 11111111-1111-4111-8111-111111111111 > outer/demo/root.uuid
cat >bootroot/etc/fstab <<EOF
UUID=11111111-1111-4111-8111-111111111111 / ext4 ro 0 1
UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro,noload 0 2
EOF
cat >bootroot/init <<'EOF'
#!/bin/sh
[ "$$" = 1 ] || exit 2
export PATH=/bin
echo SYST-TARGET-INIT
if /bin/mount /boot && /bin/busybox grep -q '^/dev/vda2 /boot ext4 ro' /proc/mounts && [ -s /boot/vmlinuz-* ]; then
 echo SYST-TARGET-MOUNTED
else
 echo SYST-TARGET-FAILED
fi
/bin/busybox poweroff -f
EOF
chmod 755 bootroot/init
mke2fs -q -t ext4 -d bootroot -U $(cat outer/demo/root.uuid) root.img 64M
cat > rescue/init <<'GUEST'
#!/bin/sh
[ "$$" = 1 ] || exit 2
export PATH=/bin:/usr/bin LANG=C.UTF-8 PYTHONUTF8=1
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
echo SYST-INIT
for f in /*.ko; do insmod "$f" || poweroff -f; done
sleep 1
ls /dev/vd*
case "$(cat /proc/cmdline)" in
 *stage=boot*)
 mount -t ext4 -o ro,noload /dev/vda1 /mnt || poweroff -f
 for i in dev proc sys; do mount --move /$i /mnt/$i; done
 exec switch_root /mnt /init
 ;;
esac
/bin/mount -t ext4 /dev/vda /var/lib/syst/cases || poweroff -f
cd /var/lib/syst/cases
chown -R 0:0 demo
chmod 700 demo
uid=22222222-2222-4222-8222-222222222222
run() { python3.13 -I -X utf8 /bin/syst repair --case demo "$@"; }
case "$(cat /proc/cmdline)" in
 *stage=fix*) set -- --uuid "$uid";;
 *stage=back*) set -- --rollback;;
 *) poweroff -f;;
esac
before=$(sha256sum demo/disk.raw)
if run "$@" && [ "$before" = "$(sha256sum demo/disk.raw)" ]; then
 echo SYST-PREVIEW-UNCHANGED
 if echo demo | run "$@" --apply; then
   echo SYST-APPLIED
 fi
fi
cat demo/audit.jsonl
sync
cd /
umount /var/lib/syst/cases && echo SYST-CLEAN
poweroff -f
GUEST

debugfs -w -R 'set_inode_field /etc/fstab uid 0' root.img
debugfs -w -R 'set_inode_field /etc/fstab gid 0' root.img
mke2fs -q -t ext4 -d kernel -U 22222222-2222-4222-8222-222222222222 boot.img 32M
truncate -s 100M outer/demo/disk.raw
printf 'label: gpt\nstart=2048,size=131072\nstart=133120,size=65536\n' |
    sfdisk --no-reread --no-tell-kernel outer/demo/disk.raw >/dev/null
dd if=root.img of=outer/demo/disk.raw bs=1M seek=1 conv=notrunc,sparse status=none
dd if=boot.img of=outer/demo/disk.raw bs=1M seek=65 conv=notrunc,sparse status=none
mke2fs -q -t ext4 -d outer -L SYSTLAB state.img 160M
chmod 755 rescue/init
(cd rescue && find . -print0 | cpio --null -o -H newc --owner=0:0) > initrd

guest() {
    local mode=on
    [[ -f $2 && ! -L $2 ]]
    if [[ $1 != boot ]]; then
        [[ $2 == state.img ]]
        mode=off
    fi
    echo "Starting $3"
    timeout 180 qemu-system-x86_64 -accel tcg -cpu max -m 640 -nodefaults \
        -no-user-config -display none -serial stdio -monitor none -nic none -no-reboot \
        -L "$T/usr/share/qemu" -bios "$T/usr/share/seabios/bios-256k.bin" \
        -kernel "${kernels[0]}" -initrd initrd -append "console=ttyS0 panic=-1 quiet stage=$1" \
        -drive "file=$2,format=raw,if=virtio,readonly=$mode" > "$3.log" 2>&1
    grep '^SYST-' "$3.log"
}

guest boot outer/demo/disk.raw baseline
for stage in fix back; do
    name=fixed
    if [[ $stage == back ]]; then name=restored; fi
    guest "$stage" state.img "$stage"
    grep -q '^SYST-CLEAN' "$stage.log"
    grep -q '^SYST-APPLIED' "$stage.log"
    debugfs -R "dump /demo/disk.raw $name.raw" state.img
    cmp -i 65M -n 32M outer/demo/disk.raw "$name.raw"
    dd if="$name.raw" of="$name-root.img" bs=1M skip=1 count=64 status=none
    debugfs -R "dump /etc/fstab $name.fstab" "$name-root.img"
    guest boot "$name.raw" "$name"
done
digest=$(sha256sum fixed.fstab | cut -d' ' -f1)
debugfs -R "dump /demo/$digest.bak original.bak" state.img
debugfs -R 'dump /demo/audit.jsonl audit.jsonl' state.img
sha256sum pkg/syst kernel/* bootroot/etc/fstab fixed.fstab restored.fstab original.bak
/usr/bin/python3.13 -I "$repo/lab/check_fstab_cycle.py"
