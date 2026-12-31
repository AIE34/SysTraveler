#!/usr/bin/env bash
# Debian 13 amd64. No host mount, loop, sudo, network or existing disk input.
set -euo pipefail
profile=${3:-ext4}
case "$profile" in
    ext4|efi) expected=amd64; count=3 ;;
    debian|debian-efi|debian-split-efi|debian-parent-efi) expected=amd64; count=4 ;;
    arm64-debian|arm64-debian-efi|arm64-debian-split-efi|arm64-debian-parent-efi) expected=arm64; count=5 ;;
    riscv64-debian) expected=riscv64; count=5 ;;
    riscv64|riscv64-uboot) expected=riscv64; count=4 ;;
    arm64|arm64-efi|arm64-uboot) expected=arm64; count=4 ;;
    *) exit 2 ;;
esac
if [[ $EUID == 0 || $# -lt 2 || $# -gt $count || ( $count -ge 4 && $# != "$count" ) || $1 != --run || ! -d $2 ]]; then
    echo 'usage (unprivileged): bash lab/qemu-fstab.sh --run EXTRACTED_DEBIAN_ROOT [ext4|efi|{riscv64|riscv64-uboot} RISCV64_ROOT|riscv64-debian RISCV64_ROOT DEB_DIR|{arm64|arm64-efi|arm64-uboot} ARM64_ROOT|{debian|debian-efi|debian-split-efi|debian-parent-efi} DEB_DIR|{arm64-debian|arm64-debian-efi|arm64-debian-split-efi|arm64-debian-parent-efi} ARM64_ROOT DEB_DIR]' >&2
    exit 2
fi
repo=$(cd "$(dirname "$0")/.." && pwd -P)
T=$(cd "$2" && pwd -P)
G=$T
module_root=$G
serial=ttyS0
cpu=max
emulator=(qemu-system-x86_64)
if [[ $expected == arm64 ]]; then
    G=$(cd "$4" && pwd -P)
    module_root=$G/usr
    serial=ttyAMA0
    emulator=(qemu-system-aarch64 -machine virt)
    triplet=aarch64-linux-gnu
elif [[ $expected == riscv64 ]]; then
    G=$(cd "$4" && pwd -P)
    module_root=$G/usr
    emulator=(qemu-system-riscv64 -machine virt)
    triplet=riscv64-linux-gnu
    cpu=rv64
fi
root_size=64
if [[ $profile == *debian* ]]; then
    packages=$(cd "${!count}" && pwd -P)
    root_size=320
fi
boot_start=$((root_size + 1))
extra_size=0
if [[ $profile == *-split-efi || $profile == *-parent-efi ]]; then extra_size=96; fi
debian_args="console=$serial panic=-1 quiet stage=debian systemd.mask=systemd-hwdb-update.service systemd.show_status=yes systemd.unit=multi-user.target"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}"/syst-fstab.XXXXXXXX)
echo "Private test workspace (retained for inspection): $work"
cd "$work"
python3 -B "$repo/scripts/package_local.py" --build --verify --output-dir "$work/pkg"
export PATH="$T/usr/sbin:$T/usr/bin:$PATH"
export LD_LIBRARY_PATH="$T/usr/lib/x86_64-linux-gnu"
export MKE2FS_CONFIG="$T/etc/mke2fs.conf"
export LC_ALL=C
prefix=vmlinuz
if [[ $expected == riscv64 ]]; then prefix=vmlinux; fi
kernels=("$G"/boot/"$prefix"-*)
[[ ${#kernels[@]} == 1 && -f ${kernels[0]} ]]
k=${kernels[0]##*/"$prefix"-}
[[ $k =~ ^[0-9.+a-z-]+-$expected$ ]]

mkdir -p rescue/{bin,dev,etc,lib,lib64,proc,sys,run,tmp,mnt,usr/bin,usr/lib,var/lib/syst/cases} bootroot/{bin,dev,sys,proc,boot,etc,run} kernel outer/demo
chmod 700 outer/demo
cp "$G"/usr/bin/busybox rescue/bin/
ln -sf busybox rescue/bin/sh
cp pkg/syst rescue/bin/
if [[ $expected != amd64 ]]; then
    cp -a "$G/usr/lib/python3.13" rescue/usr/lib/
    cp "$G/usr/bin/python3.13" rescue/usr/bin/
    cp "$G"/usr/sbin/{sfdisk,blkid} "$G"/usr/bin/{mount,umount} rescue/bin/
    cp -a "$G"/usr/lib/$triplet/*.so* rescue/lib/
else
    cp -a /usr/lib/python3.13 rescue/usr/lib/
    cp /usr/bin/python3.13 rescue/usr/bin/
    cp "$T"/usr/sbin/sfdisk /usr/sbin/blkid "$T"/usr/bin/{mount,umount} rescue/bin/
    ldd rescue/bin/{sfdisk,blkid,mount,umount} rescue/usr/bin/python3.13 rescue/usr/lib/python3.13/lib-dynload/*.so | awk '$2=="=>" && $3~/^\// {print $3}' | sort -u | while read -r lib; do cp -L "$lib" rescue/lib/; done
    cp "$T"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 rescue/lib64/
fi
ln -sf /proc/self/mounts rescue/etc/mtab
n=0
modules=(ext4 virtio_blk loop)
if [[ $profile == *debian* ]]; then modules+=(autofs4 configfs fuse); fi
if [[ $profile == *efi ]]; then modules+=(vfat nls_cp437 nls_ascii); fi
for m in "${modules[@]}"; do
 modprobe -d "$module_root" -S "$k" --show-depends "$m" > deps
 while read -r kind f rest; do
  [[ $kind == insmod ]] || continue
  n=$((n+1)); xz -dc "$f" > "rescue/$(printf %03d "$n").ko"
 done < deps
done
cp -a rescue/lib rescue/lib64 bootroot/
cp rescue/bin/{busybox,mount,blkid} bootroot/bin/
ln -sf busybox bootroot/bin/sh
ln -sf /proc/self/mounts bootroot/etc/mtab
cp "${kernels[0]}" kernel/
echo 11111111-1111-4111-8111-111111111111 > outer/demo/root.uuid
echo 'UUID=11111111-1111-4111-8111-111111111111 / ext4 ro 0 1' >bootroot/etc/fstab
if [[ $profile == *efi ]]; then
    mkdir bootroot/boot/efi
    echo 'UUID=C707-7421 /boot/efi vfat ro 0 2' >>bootroot/etc/fstab
    echo C707-7420 > rescue/boot.uuid
else
    echo 'UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro,noload 0 2' >>bootroot/etc/fstab
    echo 22222222-2222-4222-8222-222222222222 > rescue/boot.uuid
fi
cat >bootroot/init <<'EOF'
#!/bin/sh
[ "$$" = 1 ] || exit 2
export PATH=/bin
echo SYST-TARGET-INIT
verify_mount() {
 if [ -d /boot/efi ]; then
  [ -d /sys/firmware/efi ] || return 1
  echo SYST-UEFI
  boot_file=BOOTX64.EFI
  if [ "$(/bin/busybox uname -m)" = aarch64 ]; then boot_file=BOOTAA64.EFI; fi
  /bin/mount /boot/efi && /bin/busybox grep -q '^/dev/vda2 /boot/efi vfat ro' /proc/mounts &&
   [ -s /boot/efi/EFI/BOOT/$boot_file ]
 else
  /bin/mount /boot && /bin/busybox grep -q '^/dev/vda2 /boot ext4 ro' /proc/mounts && [ -s /boot/vmlinu[zx]-* ]
 fi
}
if verify_mount; then
 echo SYST-TARGET-MOUNTED
else
 echo SYST-TARGET-FAILED
fi
/bin/busybox poweroff -f
EOF
chmod 755 bootroot/init
tree=bootroot
if [[ $profile == *debian* ]]; then
    source "$repo/lab/debian-root.sh"
    tree=debian-root
fi
# Bind all stages, the backup and the audit digests to this disposable run.
case_id=$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')
printf '# syst-case %s %s\n' "$case_id" "$profile" >> "$tree/etc/fstab"
if [[ $tree != bootroot ]]; then cp "$tree/etc/fstab" bootroot/etc/fstab; fi
mke2fs -q -t ext4 -d "$tree" -U "$(cat outer/demo/root.uuid)" root.img "${root_size}M"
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
if [ "$(uname -m)" = aarch64 ]; then echo SYST-ARM64; fi
if [ "$(uname -m)" = riscv64 ]; then echo SYST-RISCV64; fi
for f in /*.ko; do insmod "$f" || poweroff -f; done
sleep 1
ls /dev/vd*
case "$(cat /proc/cmdline)" in
 *stage=debian*)
 if grep -qw syst_esp /proc/cmdline; then
  [ -d /sys/firmware/efi ] || poweroff -f
  echo SYST-UEFI
 fi
 mount -t ext4 -o rw /dev/vda1 /mnt || poweroff -f
 chown -R 0:0 /mnt || poweroff -f
 for i in dev proc sys; do mount --move /$i /mnt/$i || poweroff -f; done
 exec switch_root /mnt /sbin/init
 ;;
 *stage=boot*)
 if grep -qw syst_extlinux /proc/cmdline; then echo SYST-EXTLINUX; fi
 mount -t ext4 -o ro,noload /dev/vda1 /mnt || poweroff -f
 for i in dev proc sys; do mount --move /$i /mnt/$i; done
 exec switch_root /mnt /init
 ;;
esac
/bin/mount -t ext4 /dev/vda /var/lib/syst/cases || poweroff -f
cd /var/lib/syst/cases
chown -R 0:0 demo
chmod 700 demo
uid=$(cat /boot.uuid)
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
chmod 755 rescue/init
(cd rescue && find . -print0 | cpio --null -o -H newc --owner=0:0) > initrd

if [[ $profile == *efi ]]; then
    boot_file=BOOTX64.EFI
    grub_platform=x86_64-efi
    boot_size=64
    firmware="$T/usr/share/OVMF/OVMF_CODE_4M.fd"
    variables="$T/usr/share/OVMF/OVMF_VARS_4M.fd"
    if [[ $expected == arm64 ]]; then
        boot_file=BOOTAA64.EFI
        grub_platform=arm64-efi
        boot_size=96
        firmware="$T/usr/share/AAVMF/AAVMF_CODE.fd"
        variables="$T/usr/share/AAVMF/AAVMF_VARS.fd"
    fi
    args="console=$serial panic=-1 quiet stage=boot"
    if [[ $profile == *debian* ]]; then args="$debian_args syst_esp"; fi
    kernel_uuid=C707-7420
    linux_file=vmlinuz
    if ((extra_size)); then
        kernel_uuid=22222222-2222-4222-8222-222222222222
        linux_file=vmlinuz-$k
    fi
    cat > grub.cfg <<GRUB
search --no-floppy --fs-uuid --set=root $kernel_uuid
linux /$linux_file $args
initrd /initrd.gz
boot
GRUB
    grub-mkstandalone -d "$G/usr/lib/grub/$grub_platform" -O "$grub_platform" \
        --locales="" --fonts="" --themes="" --modules="part_gpt fat ext2 search search_fs_uuid linux" \
        -o "$boot_file" "boot/grub/grub.cfg=grub.cfg"
    gzip -1c initrd > initrd.gz
    truncate -s "${boot_size}M" boot.img
    mkfs.fat -F 32 -i C7077420 boot.img
    mmd -i boot.img ::/EFI ::/EFI/BOOT
    mcopy -i boot.img "$boot_file" ::/EFI/BOOT/
    if ((extra_size)); then
        mkdir kernel/efi
        cp initrd.gz kernel/
        mke2fs -q -t ext4 -d kernel -U "$kernel_uuid" separate.img "${extra_size}M"
    else
        mcopy -i boot.img "${kernels[0]}" ::/vmlinuz
        mcopy -i boot.img initrd.gz ::/
    fi
    partition="size=$((boot_size * 2048)),type=U"
else
    boot_size=32
    if [[ $expected != amd64 ]]; then boot_size=64; fi
    if [[ $profile == *-uboot ]]; then
        boot_size=128
        mkdir kernel/extlinux
        gzip -1c initrd > "kernel/initrd.img-$k"
        cat > kernel/extlinux/extlinux.conf <<MENU
default lab
timeout 1
label lab
    menu label SysTraveler $expected lab
    linux /$prefix-$k
    initrd /initrd.img-$k
    append console=$serial panic=-1 quiet stage=boot syst_extlinux
MENU
    fi
    mke2fs -q -t ext4 -d kernel -U 22222222-2222-4222-8222-222222222222 boot.img "${boot_size}M"
    partition="size=$((boot_size * 2048))"
    # U-Boot scans only the first partition if no GPT boot flag is present.
    if [[ $profile == *-uboot ]]; then partition+=',attrs="LegacyBIOSBootable"'; fi
fi
truncate -s "$((root_size + 4 + boot_size + extra_size))M" outer/demo/disk.raw
{
    printf 'label: gpt\nstart=2048,size=%s\nstart=%s,%s\n' \
        "$((root_size * 2048))" "$((boot_start * 2048))" "$partition"
    if ((extra_size)); then
        printf 'start=%s,size=%s\n' "$(((boot_start + boot_size) * 2048))" "$((extra_size * 2048))"
    fi
} | sfdisk --no-reread --no-tell-kernel outer/demo/disk.raw >/dev/null
if ((extra_size)); then
    dd if=separate.img of=outer/demo/disk.raw bs=1M seek="$((boot_start + boot_size))" conv=notrunc,sparse status=none
fi
dd if=root.img of=outer/demo/disk.raw bs=1M seek=1 conv=notrunc,sparse status=none
dd if=boot.img of=outer/demo/disk.raw bs=1M seek="$boot_start" conv=notrunc,sparse status=none
mke2fs -q -t ext4 -d outer -L SYSTLAB state.img "$((root_size + 64 + boot_size + extra_size))M"
guest() {
    local mode=on before limit=180
    if [[ $expected == riscv64 && ( $1 != boot || $profile == riscv64-debian ) ]]; then limit=420; fi
    if [[ $profile == arm64-debian-split-efi && $1 == boot ]]; then limit=300; fi
    [[ -f $2 && ! -L $2 ]]
    if [[ $1 != boot ]]; then
        [[ $2 == state.img ]]
        mode=off
    fi
    if [[ $profile == *debian* && $1 == boot ]]; then
        mode=off,snapshot=on
        before=$(sha256sum "$2")
    fi
    local -a loader
    if [[ $profile == riscv64-uboot && $1 == boot ]]; then
        loader=(-kernel "$G/usr/lib/u-boot/qemu-riscv64_smode/u-boot.bin")
    elif [[ $profile == arm64-uboot && $1 == boot ]]; then
        loader=(-bios "$T/usr/lib/u-boot/qemu_arm64/u-boot.bin")
    elif [[ $profile == *efi && $1 == boot ]]; then
        cp "$variables" "$3.fd"
        loader=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=$firmware"
                -drive "if=pflash,format=raw,unit=1,file=$3.fd")
    elif [[ $profile == *debian* && $1 == boot ]]; then
        loader=(-kernel "${kernels[0]}" -initrd initrd
                -append "$debian_args")
        if [[ $expected == amd64 ]]; then loader+=(-bios "$T/usr/share/seabios/bios-256k.bin"); fi
    elif [[ $expected != amd64 ]]; then
        loader=(-kernel "${kernels[0]}" -initrd initrd -append "console=$serial panic=-1 quiet stage=$1")
    else
        loader=(-bios "$T/usr/share/seabios/bios-256k.bin" -kernel "${kernels[0]}"
                -initrd initrd -append "console=ttyS0 panic=-1 quiet stage=$1")
    fi
    echo "Starting $3"
    printf 'SYSTCASE %s %s %s\n' "$case_id" "$profile" "$3" > "$3.log"
    timeout "$limit" "${emulator[@]}" -accel tcg -cpu "$cpu" -m 640 -nodefaults \
        -no-user-config -display none -serial stdio -monitor none -nic none -no-reboot \
        -L "$T/usr/share/qemu" "${loader[@]}" \
        -drive "file=$2,format=raw,if=virtio,readonly=$mode" >> "$3.log" 2>&1
    if [[ $mode == off,snapshot=on ]]; then
        [[ $(sha256sum "$2") == "$before" ]]
    fi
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
    cmp -i "${boot_start}M" -n "$((boot_size + extra_size))M" outer/demo/disk.raw "$name.raw"
    dd if="$name.raw" of="$name-root.img" bs=1M skip=1 count="$root_size" status=none
    debugfs -R "dump /etc/fstab $name.fstab" "$name-root.img"
    guest boot "$name.raw" "$name"
done
digest=$(sha256sum fixed.fstab | cut -d' ' -f1)
debugfs -R "dump /demo/$digest.bak original.bak" state.img
debugfs -R 'dump /demo/audit.jsonl audit.jsonl' state.img
if ((extra_size)); then sha256sum kernel/initrd.gz; fi
sha256sum pkg/syst kernel/"$prefix"-* bootroot/etc/fstab fixed.fstab restored.fstab original.bak
sha256sum baseline.log fix.log fixed.log back.log restored.log audit.jsonl \
    bootroot/etc/fstab fixed.fstab restored.fstab original.bak > evidence.sha256
/usr/bin/python3.13 -I "$repo/lab/check_fstab_cycle.py" "$profile"
