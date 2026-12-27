"""诊断库路由。先按目标属性和采集方式限制范围，再生成查询和候选索引。"""
from kb import boot_files, common, platform, runtime, simulation, static

LIVE = ("live", "check")
STATIC = ("offline", "local_static")
MODES = LIVE + STATIC + ("simulation",)
ARCHES = {"amd64": "x86_64", "x86-64": "x86_64", "arm64": "aarch64", "loong64": "loongarch64"}
RPM = ("openeuler", "fedora", "rhel", "rocky", "almalinux", "centos", "amzn", "ol")
DEB = ("ubuntu", "debian", "kali", "raspbian")
WINDOWS = ("windows", "win32", "win64")
MACOS = ("macos", "osx", "darwin")
GROUPS = ((common.CARDS, MODES), (runtime.CARDS, LIVE), (static.CARDS, STATIC),
          (simulation.CARDS, ("simulation",)), (platform.CARDS, MODES), (boot_files.CARDS, STATIC))
CARDS = tuple(c for group, _ in GROUPS for c in group)
SCENES = {c.key: modes for group, modes in GROUPS for c in group}
SCENES.update({"config.updates": STATIC, "deb.lock": LIVE, "x86.grub": STATIC,
               "arm.efi": STATIC, "riscv.efi": STATIC, "loong.efi": STATIC, "rpm.dracut": ("offline", "simulation")})
SYSTEMS = {"apk": ("alpine",), "pacman": ("arch", "archlinux", "manjaro"),
           "zypp": ("opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles"),
           "win": WINDOWS, "mac": MACOS, "deb": DEB, "ubuntu": ("ubuntu",), "rpm": RPM, "euler": ("openeuler",),
           "config.updates": ("ubuntu",)}
ARCH = {"x86": "x86_64", "arm": "aarch64", "riscv": "riscv64", "loong": "loongarch64"}
VERSIONS = {"config.updates": ("22.04", "24.04")}
RUNBOOKS = {
    "disk.inode": "nodefilesystemalmostoutoffiles", "disk.space": "nodefilesystemalmostoutofspace",
    "clock.sync": "nodeclocknotsynchronising", "service.fdglobal": "nodefiledescriptorlimit",
    "network.conntrack": "nodehighnumberconntrackentriesused", "network.rx": "nodenetworkreceiveerrs",
    "network.tx": "nodenetworktransmiterrs", "disk.raid": "noderaiddegraded",
}


def reference(key):
    if key in RUNBOOKS:
        return "https://runbooks.prometheus-operator.dev/runbooks/node/" + RUNBOOKS[key] + "/"
    return "SysTraveler/" + key


def eligible(mode=None, system=None, version=None, arch=None, *, browse=False):
    """只有显式浏览可以跨未知平台搜索。自动诊断缺少属性时不猜测特例。"""
    arch = (arch or "").strip().lower()
    arch = ARCHES.get(arch, arch)
    system = (system or "").strip().lower()
    if system == "freebsd" or mode and mode not in MODES:
        return ()
    selected = []
    for c in CARDS:
        family = c.key.split(".")[0]
        if system in WINDOWS + MACOS and family not in ("win", "mac"):
            continue
        if mode and mode not in SCENES[c.key]:
            continue
        limits = ((system, SYSTEMS.get(c.key, SYSTEMS.get(family))),
                  (version, VERSIONS.get(c.key)),
                  (arch, (ARCH[family],) if family in ARCH else None))
        if any(allowed and (value or not browse) and value not in allowed for value, allowed in limits):
            continue
        selected.append(c)
    return tuple(selected)
