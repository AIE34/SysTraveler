"""跨发行版工具与配置探测矩阵，以及机器可用的分发与验证接口。

本模块仅做只读路径、目录与有限文本特征核对：
1. 绝不执行目标系统中的任何程序。
2. 绝不将工具或配置文件存在等同于"可自动修复"。
3. 写能力默认保守，未满足前提或未经实测验证时一律拒绝自动写入。
"""
from copy import deepcopy
import os
from pathlib import Path
import stat

from linuxfs import DIRECT_FS

SCHEMA_VERSION = "syst.platform_matrix/1"
MAX_LIST_ENTRIES = 1024

# 目标发行版规范标识及其在 os-release 中常见的 ID 别名。
DISTRO_ALIASES = {
    "alpine": "alpine",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "openeuler": "openeuler",
    "rocky": "rocky",
    "rhel": "rhel",
    "fedora": "fedora",
    "arch": "arch",
    "archlinux": "arch",
    "opensuse": "opensuse",
    "opensuse-leap": "opensuse",
    "opensuse-tumbleweed": "opensuse",
}

# 跨发行版真实工具与配置探测规范（路径均相对于目标根目录，不含前导斜杠）。
MATRIX = {
    "alpine": {
        "id": "alpine", "name": "Alpine Linux", "family": "alpine",
        "tested_level": "untested",
        "tested_note": "仅验证只读合成样本，未实测启动或写入修复。",
        "package_manager": {
            "primary": "apk",
            "candidates": ({
                "id": "apk", "tools": ("sbin/apk", "usr/sbin/apk"),
                "configs": ("etc/apk/repositories", "etc/apk/repositories.d"),
                "state": ("etc/apk/world", "lib/apk/db/installed"),
                "keyrings": ("etc/apk/keys",),
            },),
            "repair_policy": "read_only_diagnose",
        },
        "network": {"preferred": ("ifupdown",), "repair_policy": "read_only_diagnose"},
        "grub": {
            "variant": "grub", "tools": ("usr/sbin/grub-mkconfig", "usr/bin/grub-mkconfig"),
            "configs": ("boot/grub/grub.cfg", "etc/default/grub", "etc/grub.d"),
            "efi_paths": ("boot/efi/EFI/alpine", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {"preferred": ("mkinitfs",), "repair_policy": "read_only_diagnose"},
    },
    "ubuntu": {
        "id": "ubuntu",
        "name": "Ubuntu",
        "family": "debian",
        "tested_level": "partially_tested",
        "tested_note": "Ubuntu 24.04.5 独立副本已完成 /boot UUID 定位、修复与 QEMU 串口验证；其他版本与包/网络写入未实测。",
        "package_manager": {
            "primary": "apt",
            "candidates": (
                {
                    "id": "apt-dpkg",
                    "tools": ("usr/bin/apt", "usr/bin/apt-get", "usr/bin/dpkg"),
                    "configs": (
                        "etc/apt/sources.list.d/ubuntu.sources",
                        "etc/apt/sources.list",
                        "etc/apt/sources.list.d",
                    ),
                    "state": ("var/lib/dpkg/status", "var/lib/dpkg/updates"),
                    "keyrings": ("usr/share/keyrings/ubuntu-archive-keyring.gpg",),
                },
            ),
            "repair_policy": "limited_ubuntu_sources",
        },
        "network": {
            "preferred": ("netplan", "network-manager", "systemd-networkd"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub",
            "tools": ("usr/sbin/grub-mkconfig", "usr/bin/grub-mkconfig"),
            "configs": (
                "boot/grub/grub.cfg",
                "etc/default/grub",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/ubuntu", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("initramfs-tools", "dracut"),
            "repair_policy": "read_only_diagnose",
        },
    },
    "debian": {
        "id": "debian",
        "name": "Debian",
        "family": "debian",
        "tested_level": "untested",
        "tested_note": "仅覆盖兼容矩阵与只读探测规则，尚未在真机或独立副本上实测修复闭环。",
        "package_manager": {
            "primary": "apt",
            "candidates": (
                {
                    "id": "apt-dpkg",
                    "tools": ("usr/bin/apt", "usr/bin/apt-get", "usr/bin/dpkg"),
                    "configs": (
                        "etc/apt/sources.list.d/debian.sources",
                        "etc/apt/sources.list",
                        "etc/apt/sources.list.d",
                    ),
                    "state": ("var/lib/dpkg/status", "var/lib/dpkg/updates"),
                    "keyrings": ("usr/share/keyrings/debian-archive-keyring.gpg",),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("ifupdown", "network-manager", "systemd-networkd", "netplan"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub",
            "tools": ("usr/sbin/grub-mkconfig", "usr/bin/grub-mkconfig"),
            "configs": (
                "boot/grub/grub.cfg",
                "etc/default/grub",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/debian", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("initramfs-tools", "dracut"),
            "repair_policy": "read_only_diagnose",
        },
    },
    "openeuler": {
        "id": "openeuler",
        "name": "openEuler",
        "family": "rpm",
        "tested_level": "partially_tested",
        "tested_note": "已作为 x86_64 救援宿主机完成 Ubuntu 副本诊断与修复验证；作为离线目标盘的写修复未实测。",
        "package_manager": {
            "primary": "dnf",
            "candidates": (
                {
                    "id": "dnf-rpm",
                    "tools": ("usr/bin/dnf", "usr/bin/rpm"),
                    "configs": ("etc/yum.repos.d", "etc/dnf/dnf.conf"),
                    "state": ("var/lib/rpm",),
                    "keyrings": ("etc/pki/rpm-gpg",),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("network-manager", "ifcfg", "systemd-networkd"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub2",
            "tools": ("usr/sbin/grub2-mkconfig", "usr/bin/grub2-mkconfig"),
            "configs": (
                "boot/grub2/grub.cfg",
                "etc/default/grub",
                "etc/grub2.cfg",
                "etc/grub2-efi.cfg",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/openEuler", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("dracut",),
            "repair_policy": "read_only_diagnose",
        },
    },
    "rocky": {
        "id": "rocky",
        "name": "Rocky Linux",
        "family": "rpm",
        "tested_level": "untested",
        "tested_note": "仅覆盖兼容矩阵与只读探测规则，尚未在真机或独立副本上实测修复闭环。",
        "package_manager": {
            "primary": "dnf",
            "candidates": (
                {
                    "id": "dnf-rpm",
                    "tools": ("usr/bin/dnf", "usr/bin/rpm"),
                    "configs": ("etc/yum.repos.d", "etc/dnf/dnf.conf"),
                    "state": ("var/lib/rpm",),
                    "keyrings": ("etc/pki/rpm-gpg",),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("network-manager", "ifcfg", "systemd-networkd"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub2",
            "tools": ("usr/sbin/grub2-mkconfig", "usr/bin/grub2-mkconfig"),
            "configs": (
                "boot/grub2/grub.cfg",
                "etc/default/grub",
                "etc/grub2.cfg",
                "etc/grub2-efi.cfg",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/rocky", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("dracut",),
            "repair_policy": "read_only_diagnose",
        },
    },
    "rhel": {
        "id": "rhel",
        "name": "Red Hat Enterprise Linux",
        "family": "rpm",
        "tested_level": "untested",
        "tested_note": "仅覆盖兼容矩阵与只读探测规则；涉及订阅源（RHSM）不自动改写仓库配置。",
        "package_manager": {
            "primary": "dnf",
            "candidates": (
                {
                    "id": "dnf-rpm",
                    "tools": ("usr/bin/dnf", "usr/bin/rpm"),
                    "configs": (
                        "etc/yum.repos.d/redhat.repo",
                        "etc/yum.repos.d",
                        "etc/dnf/dnf.conf",
                        "etc/rhsm/rhsm.conf",
                    ),
                    "state": ("var/lib/rpm",),
                    "keyrings": ("etc/pki/rpm-gpg",),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("network-manager", "ifcfg", "systemd-networkd"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub2",
            "tools": ("usr/sbin/grub2-mkconfig", "usr/bin/grub2-mkconfig"),
            "configs": (
                "boot/grub2/grub.cfg",
                "etc/default/grub",
                "etc/grub2.cfg",
                "etc/grub2-efi.cfg",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/redhat", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("dracut",),
            "repair_policy": "read_only_diagnose",
        },
    },
    "fedora": {
        "id": "fedora",
        "name": "Fedora",
        "family": "rpm",
        "tested_level": "untested",
        "tested_note": "仅覆盖兼容矩阵与只读探测规则，尚未在真机或独立副本上实测修复闭环。",
        "package_manager": {
            "primary": "dnf",
            "candidates": (
                {
                    "id": "dnf-rpm",
                    "tools": ("usr/bin/dnf", "usr/bin/dnf5", "usr/bin/rpm"),
                    "configs": ("etc/yum.repos.d", "etc/dnf/dnf.conf"),
                    "state": ("var/lib/rpm", "usr/lib/sysimage/rpm"),
                    "keyrings": ("etc/pki/rpm-gpg",),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("network-manager", "systemd-networkd"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub2",
            "tools": ("usr/sbin/grub2-mkconfig", "usr/bin/grub2-mkconfig"),
            "configs": (
                "boot/grub2/grub.cfg",
                "etc/default/grub",
                "etc/grub2.cfg",
                "etc/grub2-efi.cfg",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/fedora", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("dracut",),
            "repair_policy": "read_only_diagnose",
        },
    },
    "arch": {
        "id": "arch",
        "name": "Arch Linux",
        "family": "arch",
        "tested_level": "untested",
        "tested_note": "仅覆盖兼容矩阵与只读探测规则，尚未在真机或独立副本上实测修复闭环。",
        "package_manager": {
            "primary": "pacman",
            "candidates": (
                {
                    "id": "pacman",
                    "tools": ("usr/bin/pacman",),
                    "configs": ("etc/pacman.conf", "etc/pacman.d/mirrorlist"),
                    "state": ("var/lib/pacman/local",),
                    "keyrings": ("etc/pacman.d/gnupg",),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("systemd-networkd", "network-manager"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub",
            "tools": ("usr/sbin/grub-mkconfig", "usr/bin/grub-mkconfig"),
            "configs": (
                "boot/grub/grub.cfg",
                "etc/default/grub",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/arch", "boot/efi/EFI/BOOT", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("mkinitcpio", "dracut"),
            "repair_policy": "read_only_diagnose",
        },
    },
    "opensuse": {
        "id": "opensuse",
        "name": "openSUSE",
        "family": "suse",
        "tested_level": "untested",
        "tested_note": "仅覆盖兼容矩阵与只读探测规则，尚未在真机或独立副本上实测修复闭环。",
        "package_manager": {
            "primary": "zypper",
            "candidates": (
                {
                    "id": "zypper-rpm",
                    "tools": ("usr/bin/zypper", "usr/bin/rpm"),
                    "configs": ("etc/zypp/zypp.conf", "etc/zypp/repos.d"),
                    "state": ("var/lib/rpm",),
                    "keyrings": (),
                },
            ),
            "repair_policy": "read_only_diagnose",
        },
        "network": {
            "preferred": ("wicked", "network-manager", "systemd-networkd"),
            "repair_policy": "read_only_diagnose",
        },
        "grub": {
            "variant": "grub2",
            "tools": ("usr/sbin/grub2-mkconfig", "usr/bin/grub2-mkconfig"),
            "configs": (
                "boot/grub2/grub.cfg",
                "etc/default/grub",
                "etc/grub.d",
            ),
            "efi_paths": ("boot/efi/EFI/opensuse", "boot/efi/EFI"),
            "repair_policy": "static_check_only",
        },
        "initramfs": {
            "preferred": ("dracut",),
            "repair_policy": "read_only_diagnose",
        },
    },
}


def _enterprise_rpm(distro_id, name):
    """复用同系的静态路径规则，保留独立系统 ID 与验证状态。"""
    spec = deepcopy(MATRIX["rocky"])
    spec.update(id=distro_id, name=name, tested_level="untested",
                tested_note="仅验证发行版标识样本与模拟路径，未实测启动或写入修复。")
    candidate = spec["package_manager"]["candidates"][0]
    candidate["tools"] = ("usr/bin/dnf", "usr/bin/dnf5", "usr/bin/yum", "usr/bin/rpm")
    candidate["state"] = ("var/lib/rpm", "usr/lib/sysimage/rpm")
    spec["grub"]["efi_paths"] = (f"boot/efi/EFI/{distro_id}", "boot/efi/EFI")
    return spec


MATRIX["almalinux"] = _enterprise_rpm("almalinux", "AlmaLinux")
MATRIX["centos"] = _enterprise_rpm("centos", "CentOS / CentOS Stream")


# os-release ID 不能作为固件目录名或具体包管理器版本的依据。
def _rpm_yum_profile(distro_id, name):
    spec = _enterprise_rpm(distro_id, name)
    spec["package_manager"]["candidates"][0]["configs"] += ("etc/yum.conf",)
    spec["grub"]["efi_paths"] = ("boot/efi/EFI",)
    return spec


MATRIX["amzn"] = _rpm_yum_profile("amzn", "Amazon Linux")
MATRIX["ol"] = _rpm_yum_profile("ol", "Oracle Linux")
MATRIX["amzn"]["network"]["preferred"] = ("systemd-networkd", "network-manager", "ifcfg")


def _derived_profile(base, distro_id, name):
    """只继承通用路径，不继承母发行版的专属密钥、EFI 目录或验证等级。"""
    spec = deepcopy(MATRIX[base])
    spec.update(id=distro_id, name=name, tested_level="untested",
                tested_note="仅核对公开系统标识与模拟路径，未验证目标系统启动或写入。")
    spec["grub"]["efi_paths"] = ("boot/efi/EFI",)
    if base == "debian":
        pkg = spec["package_manager"]["candidates"][0]
        pkg["configs"] = ("etc/apt/sources.list", "etc/apt/sources.list.d")
        pkg["keyrings"] = ()
    return spec


MATRIX["sles"] = _derived_profile("opensuse", "sles", "SUSE Linux Enterprise Server")
MATRIX["kali"] = _derived_profile("debian", "kali", "Kali GNU/Linux")
MATRIX["raspbian"] = _derived_profile("debian", "raspbian", "Raspbian")
MATRIX["manjaro"] = _derived_profile("arch", "manjaro", "Manjaro Linux")

# 通用网络栈探测规则（按实际工具和配置探测，而非仅凭发行版名称猜测）。
NETWORK_STACKS = {
    "netplan": {
        "tools": ("usr/sbin/netplan", "usr/bin/netplan"),
        "configs": ("etc/netplan",),
    },
    "network-manager": {
        "tools": ("usr/sbin/NetworkManager", "usr/bin/nmcli"),
        "configs": ("etc/NetworkManager/NetworkManager.conf", "etc/NetworkManager/system-connections"),
    },
    "systemd-networkd": {
        "tools": ("usr/lib/systemd/systemd-networkd", "usr/bin/networkctl"),
        "configs": ("etc/systemd/network",),
    },
    "wicked": {
        "tools": ("usr/sbin/wicked",),
        "configs": ("etc/wicked",),
    },
    "ifupdown": {
        "tools": ("usr/sbin/ifup", "sbin/ifup"),
        "configs": ("etc/network/interfaces", "etc/network/interfaces.d"),
    },
    "ifcfg": {
        "tools": (),
        "configs": ("etc/sysconfig/network-scripts",),
    },
}

# 通用 initramfs 工具探测规则。
INITRAMFS_STACKS = {
    "mkinitfs": {
        "tools": ("sbin/mkinitfs", "usr/sbin/mkinitfs"),
        "configs": ("etc/mkinitfs/mkinitfs.conf", "etc/mkinitfs/features.d"),
    },
    "initramfs-tools": {
        "tools": ("usr/sbin/update-initramfs", "usr/sbin/mkinitramfs"),
        "configs": ("etc/initramfs-tools/initramfs.conf", "etc/initramfs-tools/modules"),
    },
    "dracut": {
        "tools": ("usr/bin/dracut", "usr/sbin/dracut"),
        "configs": ("etc/dracut.conf", "etc/dracut.conf.d"),
    },
    "mkinitcpio": {
        "tools": ("usr/bin/mkinitcpio",),
        "configs": ("etc/mkinitcpio.conf", "etc/mkinitcpio.d"),
    },
}

# 通用 GRUB 探测规则（覆盖未知发行版或混装场景）。
GENERIC_GRUB_VARIANTS = {
    "grub": {
        "tools": ("usr/sbin/grub-mkconfig", "usr/bin/grub-mkconfig"),
        "configs": ("boot/grub/grub.cfg", "etc/default/grub", "etc/grub.d"),
    },
    "grub2": {
        "tools": ("usr/sbin/grub2-mkconfig", "usr/bin/grub2-mkconfig"),
        "configs": (
            "boot/grub2/grub.cfg",
            "etc/default/grub",
            "etc/grub2.cfg",
            "etc/grub2-efi.cfg",
            "etc/grub.d",
        ),
    },
}

# 通用包管理器探测规则（按实际工具/配置/状态库核验）。
GENERIC_PACKAGE_MANAGERS = (
    {
        "id": "apt-dpkg",
        "primary": "apt",
        "tools": ("usr/bin/apt", "usr/bin/apt-get", "usr/bin/dpkg"),
        "configs": ("etc/apt/sources.list", "etc/apt/sources.list.d"),
        "state": ("var/lib/dpkg/status", "var/lib/dpkg/updates"),
    },
    {
        "id": "dnf-rpm",
        "primary": "dnf",
        "tools": ("usr/bin/dnf", "usr/bin/dnf5", "usr/bin/rpm"),
        "configs": ("etc/yum.repos.d", "etc/dnf/dnf.conf"),
        "state": ("var/lib/rpm", "usr/lib/sysimage/rpm"),
    },
    {
        "id": "pacman",
        "primary": "pacman",
        "tools": ("usr/bin/pacman",),
        "configs": ("etc/pacman.conf", "etc/pacman.d/mirrorlist"),
        "state": ("var/lib/pacman/local",),
    },
    {
        "id": "zypper-rpm",
        "primary": "zypper",
        "tools": ("usr/bin/zypper", "usr/bin/rpm"),
        "configs": ("etc/zypp/zypp.conf", "etc/zypp/repos.d"),
        "state": ("var/lib/rpm",),
    },
)


def supported_distros():
    """返回发行版兼容矩阵副本，防止调用方修改内部静态定义。"""
    return deepcopy(list(MATRIX.values()))


def normalize_distro_id(os_info):
    """将 os-release 信息规范化为矩阵 ID；未知发行版保留原始小写 ID 或 'unknown'。"""
    if isinstance(os_info, str):
        raw = os_info.strip().lower()
    elif isinstance(os_info, dict):
        raw = str(os_info.get("id") or "").strip().lower()
    else:
        raw = ""
    if not raw:
        return "unknown"
    return DISTRO_ALIASES.get(raw, raw)


def _is_unsafe_meta(meta, base_dev):
    """拒绝符号链接、跨设备与 Windows 重解析点。"""
    return (
        stat.S_ISLNK(meta.st_mode)
        or meta.st_dev != base_dev
        or bool(getattr(meta, "st_file_attributes", 0) & 0x400)
    )


def _safe_resolve(root, relative):
    """逐级校验相对路径，拒绝绝对路径、父目录跳转、符号链接与跨设备访问。"""
    if (not isinstance(relative, str) or relative.startswith("/") or "\\" in relative
            or ":" in relative or "\0" in relative):
        return None
    parts = [p for p in relative.split("/") if p]
    if any(p in (".", "..") for p in parts):
        return None
    try:
        base_stat = root.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(base_stat.st_mode) or bool(getattr(base_stat, "st_file_attributes", 0) & 0x400):
        return None
    base_dev = base_stat.st_dev
    current = root
    for part in parts:
        current = current / part
        try:
            meta = current.lstat()
        except OSError:
            return None
        if _is_unsafe_meta(meta, base_dev):
            return None
    return current


_CAN_OPEN_BELOW = (os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
                   and hasattr(os, "O_DIRECTORY"))


def _open_below(root, target, flags, base):
    """在支持 dir_fd 的平台逐级固定父目录，返回由调用方关闭的文件描述符。"""
    if not _CAN_OPEN_BELOW:
        return os.open(target, flags)
    parts = target.relative_to(root).parts
    if not parts:
        raise OSError("需要目标根目录下的普通文件")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(root, directory_flags)
    try:
        if not os.path.samestat(base, os.fstat(parent)):
            raise OSError("目标根目录已变化")
        for part in parts[:-1]:
            child = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
            if _is_unsafe_meta(os.fstat(parent), base.st_dev):
                raise OSError("拒绝跨设备路径")
        return os.open(parts[-1], flags, dir_fd=parent)
    finally:
        os.close(parent)


def make_dir_accessor(root_path, *, max_bytes=131072, max_entries=MAX_LIST_ENTRIES):
    """为指定根目录构建安全的只读访问器字典（不执行目标程序、拒绝符号链接）。"""
    root = Path(root_path)

    def exists(relative):
        return _safe_resolve(root, relative) is not None

    def is_dir(relative):
        target = _safe_resolve(root, relative)
        if target is None:
            return False
        try:
            return stat.S_ISDIR(target.lstat().st_mode)
        except OSError:
            return False

    def list_dir(relative):
        target = _safe_resolve(root, relative)
        if target is None:
            return None
        try:
            base_dev = root.lstat().st_dev
            meta = target.lstat()
            if not stat.S_ISDIR(meta.st_mode) or _is_unsafe_meta(meta, base_dev):
                return None
            items = []
            with os.scandir(target) as it:
                for index, entry in enumerate(it):
                    if index >= max_entries:
                        return None
                    try:
                        emeta = os.lstat(entry.path)
                    except OSError:
                        return None
                    if _is_unsafe_meta(emeta, base_dev):
                        continue
                    if stat.S_ISREG(emeta.st_mode) or stat.S_ISDIR(emeta.st_mode):
                        items.append(entry.name)
            return sorted(items)
        except OSError:
            return None

    def file_size(relative):
        target = _safe_resolve(root, relative)
        if target is None:
            return None
        try:
            meta = target.lstat()
            if not stat.S_ISREG(meta.st_mode):
                return None
            return meta.st_size
        except OSError:
            return None

    def read_prefix(relative, limit=4096):
        return read_bytes(relative, limit) if 0 < limit <= 4096 else None

    def read_boot_sample(relative):
        if relative == "broken/lab.iso":
            return read_bytes(relative, 393217, whole=True)
        if relative == "broken/version.hfs":
            return read_bytes(relative, 20481, whole=True)
        if relative == "broken/disk.img":
            return read_bytes(relative, 66 * 1024 * 1024 + 1, whole=True)
        if relative == "broken/esp.img":
            return read_bytes(relative, 64 * 1024 * 1024 + 1, whole=True)
        if relative not in ("broken/BCD", "reference/BCD",
                            "broken/SystemVersion.plist", "reference/SystemVersion.plist"):
            return None
        limit = 4 * 1024 * 1024 if relative.endswith("/BCD") else 4095
        data = read_bytes(relative, limit + 1, whole=True)
        return data if data is not None and len(data) <= limit else None

    def read_bytes(relative, limit, *, whole=False):
        """只读普通文件头，打开后复核身份，避免将替换的链接或特殊文件作为证据。"""
        target = _safe_resolve(root, relative)
        if target is None:
            return None
        try:
            base = root.lstat()
            meta = target.lstat()
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                return None
            flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
            fd = _open_below(root, target, flags, base)
            try:
                actual = os.fstat(fd)
                if (not os.path.samestat(meta, actual) or not stat.S_ISREG(actual.st_mode)
                        or actual.st_nlink != 1 or _is_unsafe_meta(actual, root.lstat().st_dev)):
                    return None
                if whole and actual.st_size >= limit:
                    return None
                if whole:
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        raw = stream.read(limit)
                else:
                    raw = os.read(fd, limit)
                after = os.fstat(fd)
                if (meta.st_size == actual.st_size == after.st_size and after.st_nlink == 1
                        and meta.st_mtime_ns == actual.st_mtime_ns == after.st_mtime_ns
                        and len(raw) == min(limit, after.st_size)
                        and os.path.samestat(base, root.lstat()) and os.path.samestat(after, target.lstat())):
                    return raw
                return None
            finally:
                os.close(fd)
        except OSError:
            return None

    def read_text(relative):
        # 与二进制头复用防链接、非阻塞打开及读前读后身份检查。
        if not 0 < max_bytes <= 131072:
            return None
        data = read_bytes(relative, max_bytes)
        return None if data is None else data.decode("utf-8", errors="replace")

    return {
        "exists": exists,
        "is_dir": is_dir,
        "list_dir": list_dir,
        "file_size": file_size,
        "tool_present": lambda path: bool(file_size(path)),
        "read_text": read_text,
        "read_prefix": read_prefix,
        "read_boot_sample": read_boot_sample,
        "read_evidence": lambda name: read_bytes(name, 131073, whole=True),
        "source": str(root),
    }


def make_memory_accessor(entries, files=None, *, sizes=None, source="memory"):
    """基于路径集合、文件内容和可选字节数字典构造内存只读访问器，便于单元测试。"""
    normalized_entries = {p.strip("/") for p in entries}
    normalized_files = {k.strip("/"): v for k, v in (files or {}).items()}
    normalized_sizes = {k.strip("/"): v for k, v in (sizes or {}).items()}
    all_items = normalized_entries | set(normalized_files.keys()) | set(normalized_sizes.keys())
    # 由文件路径自动补齐父目录，避免测试夹具重复枚举目录名。
    dirs = set()
    for item in all_items:
        parts = item.split("/")
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))

    def exists(relative):
        clean = relative.strip("/")
        return clean in all_items or clean in dirs

    def is_dir(relative):
        clean = relative.strip("/")
        return clean in dirs or (clean in normalized_entries and clean not in normalized_files and clean not in normalized_sizes)

    def list_dir(relative):
        clean = relative.strip("/")
        if clean and clean not in dirs and not is_dir(clean):
            return None
        prefix = clean + "/" if clean else ""
        children = set()
        for item in all_items | dirs:
            if not item.startswith(prefix):
                continue
            rest = item[len(prefix):]
            if not rest:
                continue
            children.add(rest.split("/", 1)[0])
            if len(children) > MAX_LIST_ENTRIES:
                return None
        return sorted(children)

    def file_size(relative):
        clean = relative.strip("/")
        if clean in normalized_sizes:
            return normalized_sizes[clean]
        if clean in normalized_files:
            return len(normalized_files[clean].encode("utf-8"))
        if clean in normalized_entries and clean not in dirs:
            return None
        return None

    def read_text(relative):
        return normalized_files.get(relative.strip("/"))

    return {
        "exists": exists,
        "is_dir": is_dir,
        "list_dir": list_dir,
        "file_size": file_size,
        "read_text": read_text,
        "source": source,
        # 旧路径集合仅表示预设存在。显式提供尺寸、文本或子路径时按文件类型核对。
        "tool_present": lambda path: path not in dirs and (
            bool(file_size(path)) if path in normalized_sizes or path in normalized_files
            else path in normalized_entries
        ),
    }


def _collect_paths(candidates, exists):
    return [p for p in candidates if exists(p)]


def _probe_package_manager(distro_spec, exists, source, tool_present):
    """按真实工具、配置文件和状态库探测包管理器，不将文件存在等同可修复。"""
    if distro_spec:
        candidates = distro_spec["package_manager"]["candidates"]
        policy = distro_spec["package_manager"]["repair_policy"]
    else:
        candidates = GENERIC_PACKAGE_MANAGERS
        policy = "read_only_diagnose"

    matched = []
    for item in candidates:
        tools = _collect_paths(item.get("tools", ()), tool_present)
        configs = _collect_paths(item.get("configs", ()), exists)
        state = _collect_paths(item.get("state", ()), exists)
        keyrings = _collect_paths(item.get("keyrings", ()), exists)
        if tools or configs or state:
            if tools and (configs or state):
                status = "detected"
            else:
                status = "partial"
            matched.append({
                "id": item["id"],
                "status": status,
                "present_tools": tools,
                "present_configs": configs,
                "present_state": state,
                "present_keyrings": keyrings,
            })

    if not matched:
        return {
            "status": "absent",
            "detected": [],
            "repair_policy": policy,
            "verified_repairable": False,
            "evidence": [{"source": source, "detail": "未发现包管理器的工具、配置或状态路径"}],
            "reason": "未探测到受支持的包管理工具或配置",
        }

    overall = "detected" if any(m["status"] == "detected" for m in matched) else "partial"
    evidence = [
        {
            "source": source,
            "detail": f"{m['id']}: tools={len(m['present_tools'])}, configs={len(m['present_configs'])}, state={len(m['present_state'])}",
        }
        for m in matched
    ]
    return {
        "status": overall,
        "detected": matched,
        "repair_policy": policy,
        "verified_repairable": False,
        "evidence": evidence,
        "reason": "仅完成只读存在性核对，文件存在不代表软件源或包库可修复",
    }


def _probe_network(distro_spec, exists, source, tool_present):
    """按真实工具与配置探测网络栈，不主动联网、不读取私钥或口令。"""
    detected = []
    for stack_id, spec in NETWORK_STACKS.items():
        tools = _collect_paths(spec["tools"], tool_present)
        configs = _collect_paths(spec["configs"], exists)
        if tools or configs:
            status = "detected" if (tools and configs) or (not spec["tools"] and configs) else "partial"
            detected.append({
                "id": stack_id,
                "status": status,
                "present_tools": tools,
                "present_configs": configs,
            })
    resolv = ["etc/resolv.conf"] if exists("etc/resolv.conf") else []
    preferred = list(distro_spec["network"]["preferred"]) if distro_spec else []
    if not detected and not resolv:
        return {
            "status": "absent",
            "detected": [],
            "preferred": preferred,
            "resolv_present": False,
            "repair_policy": "read_only_diagnose",
            "verified_repairable": False,
            "evidence": [{"source": source, "detail": "未发现已知网络管理工具、配置目录或 resolv.conf"}],
            "reason": "未探测到已知网络管理组件",
        }
    overall = "detected" if any(d["status"] == "detected" for d in detected) else "partial"
    evidence = [{"source": source, "detail": f"{d['id']}: tools={len(d['present_tools'])}, configs={len(d['present_configs'])}"} for d in detected]
    if resolv:
        evidence.append({"source": source, "detail": "存在 etc/resolv.conf（仅作存在线索，未验证解析可达）"})
    return {
        "status": overall,
        "detected": detected,
        "preferred": preferred,
        "resolv_present": bool(resolv),
        "repair_policy": "read_only_diagnose",
        "verified_repairable": False,
        "evidence": evidence,
        "reason": "仅完成静态网络组件探测；网络连通与配置正确性未实测，不自动修改网络配置",
    }


def _probe_grub(distro_spec, exists, source, tool_present):
    """区分 grub 与 grub2 工具/配置/EFI 路径，绝不执行 grub-mkconfig。"""
    variants = (
        {distro_spec["grub"]["variant"]: distro_spec["grub"]}
        if distro_spec
        else GENERIC_GRUB_VARIANTS
    )
    detected = []
    for variant, spec in variants.items():
        tools = _collect_paths(spec["tools"], tool_present)
        configs = _collect_paths(spec["configs"], exists)
        efi_paths = _collect_paths(spec.get("efi_paths", ("boot/efi/EFI",)), exists)
        if tools or configs or efi_paths:
            has_cfg = any(c.endswith("grub.cfg") for c in configs)
            status = "detected" if (tools and has_cfg) else "partial"
            detected.append({
                "variant": variant,
                "status": status,
                "present_tools": tools,
                "present_configs": configs,
                "present_efi_paths": efi_paths,
            })

    if not detected:
        return {
            "status": "absent",
            "detected": [],
            "repair_policy": "static_check_only",
            "verified_repairable": False,
            "evidence": [{"source": source, "detail": "未发现 GRUB/GRUB2 工具、主配置或 EFI 目录"}],
            "reason": "未探测到 GRUB 相关工具或配置",
        }
    overall = "detected" if any(d["status"] == "detected" for d in detected) else "partial"
    evidence = [
        {
            "source": source,
            "detail": f"{d['variant']}: tools={len(d['present_tools'])}, configs={len(d['present_configs'])}, efi={len(d['present_efi_paths'])}",
        }
        for d in detected
    ]
    return {
        "status": overall,
        "detected": detected,
        "repair_policy": "static_check_only",
        "verified_repairable": False,
        "evidence": evidence,
        "reason": "仅做静态引导引用核对，不执行 GRUB 生成命令，文件存在不代表可启动或可修复",
    }


def _probe_initramfs(distro_spec, exists, source, tool_present):
    """按真实工具与配置探测 initramfs 体系，不执行重构命令。"""
    detected = []
    for stack_id, spec in INITRAMFS_STACKS.items():
        tools = _collect_paths(spec["tools"], tool_present)
        configs = _collect_paths(spec["configs"], exists)
        if tools or configs:
            status = "detected" if (tools and configs) else "partial"
            detected.append({
                "id": stack_id,
                "status": status,
                "present_tools": tools,
                "present_configs": configs,
            })
    preferred = list(distro_spec["initramfs"]["preferred"]) if distro_spec else []
    if not detected:
        return {
            "status": "absent",
            "detected": [],
            "preferred": preferred,
            "repair_policy": "read_only_diagnose",
            "verified_repairable": False,
            "evidence": [{"source": source, "detail": "未发现 initramfs-tools、dracut 或 mkinitcpio 的工具或配置"}],
            "reason": "未探测到已知 initramfs 工具或配置",
        }
    overall = "detected" if any(d["status"] == "detected" for d in detected) else "partial"
    evidence = [
        {
            "source": source,
            "detail": f"{d['id']}: tools={len(d['present_tools'])}, configs={len(d['present_configs'])}",
        }
        for d in detected
    ]
    return {
        "status": overall,
        "detected": detected,
        "preferred": preferred,
        "repair_policy": "read_only_diagnose",
        "verified_repairable": False,
        "evidence": evidence,
        "reason": "仅完成 initramfs 组件静态探测，未执行重构，不保证当前镜像可引导",
    }


def probe_platform(accessor, os_info=None):
    """使用只读访问器探测目标或救援机的跨发行版工具与配置特征。"""
    if accessor is None:
        return {
            "schema": SCHEMA_VERSION,
            "distro_id": normalize_distro_id(os_info),
            "in_matrix": normalize_distro_id(os_info) in MATRIX,
            "source": "none",
            "executed_target_programs": False,
            "components": {
                k: {
                    "status": "unknown",
                    "detected": [],
                    "repair_policy": "read_only_diagnose",
                    "verified_repairable": False,
                    "evidence": [],
                    "reason": "未提供只读根文件系统访问器，无法探测",
                }
                for k in ("package_manager", "network", "grub", "initramfs")
            },
            "tested_level": "untested",
            "tested_note": "未取得目标根目录只读访问权限。",
        }

    exists = accessor["exists"]
    tool_present = accessor.get("tool_present", exists)
    source = accessor.get("source", "unknown")
    distro_id = normalize_distro_id(os_info)
    distro_spec = MATRIX.get(distro_id)

    components = {
        "package_manager": _probe_package_manager(distro_spec, exists, source, tool_present),
        "network": _probe_network(distro_spec, exists, source, tool_present),
        "grub": _probe_grub(distro_spec, exists, source, tool_present),
        "initramfs": _probe_initramfs(distro_spec, exists, source, tool_present),
    }
    return {
        "schema": SCHEMA_VERSION,
        "distro_id": distro_id,
        "distro_name": distro_spec["name"] if distro_spec else (
            (os_info or {}).get("name") if isinstance(os_info, dict) else distro_id
        ),
        "in_matrix": distro_spec is not None,
        "source": source,
        "executed_target_programs": False,
        "components": components,
        "tested_level": distro_spec["tested_level"] if distro_spec else "untested",
        "tested_note": distro_spec["tested_note"] if distro_spec else "未知发行版，不在兼容矩阵内。",
    }


def dispatch_profile(os_info, probed=None, *, code_capabilities=None):
    """生成机器可用的分发配置，根据当前代码能力动态展示前提与未验证范围。"""
    distro_id = normalize_distro_id(os_info)
    version = str((os_info or {}).get("version") or "").strip().lower() if isinstance(os_info, dict) else ""
    codename = str((os_info or {}).get("codename") or "").strip().lower() if isinstance(os_info, dict) else ""
    distro_spec = MATRIX.get(distro_id)

    supported_direct_fs = sorted(
        (code_capabilities or {}).get("direct_fs") or DIRECT_FS
    )
    direct_fs_label = "/".join(supported_direct_fs)
    ubuntu_sources_allowed = (
        distro_id == "ubuntu"
        and (codename in ("jammy", "noble") or version in ("22.04", "24.04") or version.startswith(("22.04.", "24.04.")))
    )
    components = (probed or {}).get("components", {})

    def component_mode(key):
        comp = components.get(key)
        if not comp:
            return "unprobed"
        return comp.get("status", "unknown")

    return {
        "schema": SCHEMA_VERSION,
        "distro_id": distro_id,
        "in_matrix": distro_spec is not None,
        "authorization": "never_granted_by_matrix",
        "tested_level": "unverified_in_current_run",
        "matrix_reference_note": distro_spec["tested_note"] if distro_spec else "未知发行版，不在兼容矩阵内。",
        "supported_direct_fs": supported_direct_fs,
        "read_probes": {
            "package_manager": {"status": component_mode("package_manager"), "supported": True},
            "network": {"status": component_mode("network"), "supported": True},
            "grub": {"status": component_mode("grub"), "supported": True},
            "initramfs": {"status": component_mode("initramfs"), "supported": True},
        },
        "write_policies": {
            "repair.boot": {
                "policy": "conditional",
                "reason": (
                    f"需未挂载离线 {direct_fs_label} 根分区（或单盘线性已激活 LV）、"
                    "稳定标识与启动介质核验（/boot ext4 内核或 /boot/efi vfat .efi）；"
                    "写入前必须完成备份、锁与人工显式确认"
                ),
            },
            "repair.config": {
                "policy": "conditional",
                "reason": (
                    f"支持离线 {direct_fs_label} 常规单文件（结构可唯一解析），"
                    "写入前必须完成备份、锁、回读复查与人工显式确认"
                ),
            },
            "repair.updates": {
                "policy": "conditional" if ubuntu_sources_allowed else "denied",
                "reason": (
                    "仅限 Ubuntu jammy/noble 的 ubuntu.sources 且通过官方密钥环校验"
                    if ubuntu_sources_allowed
                    else "仅支持 Ubuntu 22.04 (jammy) / 24.04 (noble) 的 deb822 官方源修复，其余发行版不在当前规则范围内"
                ),
            },
            "repair.package_manager": {
                "policy": "read_only_only",
                "reason": "当前代码未实现跨发行版包管理自动修复，仅提供只读探测与人工审批建议",
            },
            "repair.network": {
                "policy": "read_only_only",
                "reason": "当前代码未实现跨发行版网络配置自动修复，仅提供只读探测",
            },
            "repair.grub": {
                "policy": "read_only_only",
                "reason": "不自动执行 grub-mkconfig/grub2-mkconfig，仅提供静态配对诊断与需审批建议",
            },
            "repair.initramfs": {
                "policy": "read_only_only",
                "reason": "不自动执行 initramfs 重构命令，仅提供静态配对诊断与需审批建议",
            },
        },
    }


def validate_dispatch(capability_id, target_context=None, probed=None):
    """机器可用的能力前提校验接口。动态展示前提与未验证范围，绝不报告授权。"""
    ctx = target_context or {}
    os_info = ctx.get("os")
    code_caps = ctx.get("code_capabilities")
    profile = dispatch_profile(os_info, probed, code_capabilities=code_caps)
    distro_id = profile["distro_id"]
    supported_direct_fs = tuple(profile["supported_direct_fs"])
    evidence = [{"source": "platform_matrix", "detail": f"distro={distro_id}, in_matrix={profile['in_matrix']}"}]
    if probed and probed.get("source"):
        evidence.append({
            "source": probed["source"],
            "detail": f"executed_target_programs={probed.get('executed_target_programs', False)}",
        })

    test_evidence = ctx.get("test_evidence")
    tested_flag = bool(isinstance(test_evidence, dict) and test_evidence.get("state") == "verified")

    read_map = {
        "platform.package_manager": "package_manager",
        "platform.network": "network",
        "platform.grub": "grub",
        "platform.initramfs": "initramfs",
    }
    if capability_id in read_map:
        key = read_map[capability_id]
        comp = (probed or {}).get("components", {}).get(key)
        status = comp.get("status", "unknown") if comp else "unprobed"
        return {
            "allowed": status in ("detected", "partial"),
            "authorized": False,
            "capability": capability_id,
            "mode": "read_only",
            "prerequisites_met": status in ("detected", "partial"),
            "missing_prerequisites": [] if status in ("detected", "partial") else ["未取得可安全读取的目标根目录探测结果"],
            "unverified_scope": ["仅完成静态路径存在性核对，未验证组件可用性或可修复性"],
            "reason": (comp or {}).get("reason", "尚未对目标根文件系统执行只读探测"),
            "evidence": evidence + ((comp or {}).get("evidence", [])),
            "prerequisites": ["需要可安全读取的根目录访问器（拒绝符号链接，不执行目标程序）"],
            "tested": tested_flag,
        }

    # 以下均为写/注入类能力：只报告静态前提与未验证范围，绝不报告授权。
    if capability_id in ("repair.package_manager", "repair.network", "repair.grub", "repair.initramfs"):
        policy = profile["write_policies"][capability_id]
        return {
            "allowed": False,
            "authorized": False,
            "capability": capability_id,
            "mode": "prerequisite_check_only",
            "prerequisites_met": False,
            "missing_prerequisites": [policy["reason"]],
            "unverified_scope": ["当前代码未开放该能力的自动写入路径，仅输出需人工审批建议"],
            "reason": policy["reason"],
            "evidence": evidence,
            "prerequisites": ["需要对应写入实现、独立备份、回读校验与人工显式审批"],
            "tested": tested_flag,
        }

    target_fs = str(ctx.get("fs") or "").lower()
    target_type = str(ctx.get("type") or "").lower()
    prerequisites = [
        "platform==linux",
        "target_unmounted",
        "not_protected",
        "stable_uuid_and_partuuid_or_linear_lvm",
        f"direct_fs_in_{'/'.join(supported_direct_fs)}",
        "explicit_backup_lock_and_confirm",
    ]
    missing = []
    unverified_scope = []

    if ctx.get("platform", os.name) not in ("linux",):
        missing.append("当前运行平台非 Linux")
    if ctx.get("protected", True):
        missing.append("目标处于保护状态或保护状态未核实")
    if ctx.get("mounts"):
        missing.append("目标仍处于挂载状态")
    if target_fs not in supported_direct_fs:
        missing.append(
            f"目标文件系统 {target_fs or '未知'} 不在当前受控直接写入集合（{'/'.join(supported_direct_fs)}）内"
        )
    if target_type == "lvm":
        if not ctx.get("uuid"):
            missing.append("LVM 逻辑卷缺少稳定 UUID")
        if ctx.get("lvm_single_disk") is not True:
            missing.append("未核实 LVM 逻辑卷为单盘线性已激活 LV")
    else:
        if not (ctx.get("uuid") and ctx.get("partuuid")):
            missing.append("缺少稳定的 UUID 或 PARTUUID")
    if target_fs == "xfs":
        unverified_scope.append("XFS 写入前须额外实机核验日志 clean（xfs_logprint）")
    elif target_fs == "btrfs":
        unverified_scope.append("Btrfs 写入前须额外实机核验单设备、日志树 clean 与唯一根子卷")
    if not ctx.get("verified_backup"):
        missing.append("尚未完成写前备份与显式确认绑定")

    if capability_id == "repair.updates":
        update_policy = profile["write_policies"]["repair.updates"]
        if update_policy["policy"] != "conditional":
            missing.insert(0, update_policy["reason"])
    elif capability_id not in ("repair.boot", "repair.config"):
        return {
            "allowed": False,
            "authorized": False,
            "capability": capability_id,
            "mode": "unknown",
            "prerequisites_met": False,
            "missing_prerequisites": ["未登记的能力标识"],
            "unverified_scope": ["未知能力无对应实现与验证"],
            "reason": "未登记的能力标识，保守拒绝",
            "evidence": evidence,
            "prerequisites": prerequisites,
            "tested": tested_flag,
        }

    unverified_scope.append("自检与兼容矩阵绝不授予写入权限；实际执行须走带锁、身份令牌复核、备份与交互确认通道")
    if capability_id == "repair.boot":
        unverified_scope.append("若仅修改 /boot/efi（vfat），当前代码仅做回读复查，需另行核验 UEFI 启动能力")

    if missing:
        return {
            "allowed": False,
            "authorized": False,
            "capability": capability_id,
            "mode": "prerequisite_check_only",
            "prerequisites_met": False,
            "missing_prerequisites": missing,
            "unverified_scope": unverified_scope,
            "reason": "；".join(missing),
            "evidence": evidence,
            "prerequisites": prerequisites,
            "tested": tested_flag,
        }

    return {
        "allowed": False,
        "authorized": False,
        "capability": capability_id,
        "mode": "prerequisites_met_requires_approval",
        "prerequisites_met": True,
        "missing_prerequisites": [],
        "unverified_scope": unverified_scope,
        "reason": "静态前提已满足，但自检不报告授权；实际写入须经过锁、身份令牌复核、备份与人工显式确认",
        "evidence": evidence,
        "prerequisites": prerequisites,
        "tested": tested_flag,
    }
