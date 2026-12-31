# Sourced from qemu-fstab.sh in a fresh private workspace, never a host root.
set -euo pipefail
[[ $PWD == "$work" && -d bootroot && ! -L bootroot && ! -e debian-root ]]
mkdir debian-root
for deb in "$packages"/*.deb; do
    dpkg-deb -x "$deb" debian-root
done
(
    cd debian-root
    umask 022
    test -f usr/lib/systemd/systemd
    test -f usr/bin/findmnt
    test -f usr/sbin/agetty
    cp usr/share/base-passwd/passwd.master etc/passwd
    cp usr/share/base-passwd/group.master etc/group
    echo syst-lab > etc/hostname
    : > etc/machine-id
    ln -s /proc/self/mounts etc/mtab
    mkdir -p boot dev proc sys run tmp var/tmp
    chmod 1777 tmp var/tmp
    mountpoint=/boot
    if [[ $profile == *efi && $profile != *-parent-efi ]]; then
        mountpoint=/boot/efi
        mkdir -p boot/efi
        cat > etc/fstab <<'FSTAB'
UUID=11111111-1111-4111-8111-111111111111 / ext4 rw 0 0
UUID=C707-7421 /boot/efi vfat ro,x-systemd.device-timeout=30s 0 0
FSTAB
    else
        cat > etc/fstab <<'FSTAB'
UUID=11111111-1111-4111-8111-111111111111 / ext4 rw 0 0
UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro,noload,x-systemd.device-timeout=30s 0 0
FSTAB
    fi
    extra_report=
    if [[ $profile == *-parent-efi ]]; then
        echo 22222222-2222-4222-8222-222222222222 > ../rescue/boot.uuid
        echo 'UUID=C707-7420 /boot/efi vfat ro,x-systemd.device-timeout=30s 0 0' >> etc/fstab
        extra_report='ExecStart=/usr/bin/findmnt -rn -M /boot/efi -o TARGET,UUID,FSTYPE'
    elif ((extra_size)); then
        echo 'UUID=22222222-2222-4222-8222-222222222222 /boot ext4 ro,noload,x-systemd.device-timeout=30s 0 0' >> etc/fstab
        extra_report='ExecStart=/usr/bin/findmnt -rn -M /boot -o TARGET,UUID,FSTYPE'
    fi
    # Under ARM TCG, coldplug can exceed 30s even for the healthy parent.
    # Give both references the same budget, including the deliberately wrong one.
    if [[ $profile == arm64-debian-split-efi ]]; then
        sed -i 's/x-systemd.device-timeout=30s/x-systemd.device-timeout=90s/g' etc/fstab
    fi
    cd etc/systemd/system
    ln -s /usr/lib/systemd/system/multi-user.target default.target
    mkdir -p multi-user.target.wants getty.target.wants
    ln -s /usr/lib/systemd/system/serial-getty@.service getty.target.wants/serial-getty@${serial}.service
    cat > syst-report.service <<UNIT
[Unit]
Description=Report /boot for the lab
RequiresMountsFor=$mountpoint
After=local-fs.target
Before=getty.target
[Service]
Type=oneshot
$extra_report
ExecStart=/usr/bin/findmnt -rn -M $mountpoint -o TARGET,UUID,FSTYPE
StandardOutput=tty
TTYPath=/dev/${serial}
UNIT
    ln -s ../syst-report.service multi-user.target.wants/
    cat > syst-stop.service <<UNIT
[Unit]
Description=Stop disposable VM after getty starts
After=getty.target serial-getty@${serial}.service
SuccessAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/usr/bin/sleep 12
ExecStart=/usr/bin/echo
StandardOutput=tty
TTYPath=/dev/${serial}
UNIT
    ln -s ../syst-stop.service multi-user.target.wants/
    # Never open a rescue shell on the deliberately broken image.
    cat > emergency.service <<UNIT
[Unit]
Description=Stop the disposable guest on failure
DefaultDependencies=no
SuccessAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/usr/bin/true
UNIT
)
cp debian-root/etc/fstab bootroot/etc/fstab
