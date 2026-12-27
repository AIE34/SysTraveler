"""固定合成问题，不加载个人卡、密钥或模型。验证首条、禁入项与超时回退。"""
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from retrieval import search

# (问题, 已知目标属性, 期望首条)。None 表示没有合适候选。
CASES = (
    ("NVMe I/O timeout", {}, "disk.io"),
    ("IP 能通域名不通", {}, "network.dns"),
    ("DHCP 获取地址超时", {"mode": "live"}, "network.dhcp"),
    ("还有剩余空间却无法新建文件", {}, "disk.inode"),
    ("内核崩溃 kernel panic", {}, "boot.panic"),
    ("网卡未启用", {}, "network.link"),
    ("找不到 BOOTAA64.EFI", {"mode": "offline", "arch": "arm64"}, "arm.efi"),
    ("dpkg was interrupted", {"system": "debian"}, "deb.dpkg"),
    ("dnf failed to download metadata", {"system": "almalinux"}, "rpm.repo"),
    ("rpmdb open failed", {"system": "ol"}, "rpm.db"),
    ("dracut initqueue timeout", {"system": "amzn", "mode": "offline"}, "rpm.dracut"),
    ("rpmdb open failed", {"system": "centos"}, "rpm.db"),
    ("bootmgfw.efi", {"system": "windows"}, "win.bcd"),
    ("winload.exe", {"system": "win32"}, "win.loader"),
    ("SystemVersion.plist", {"system": "darwin"}, "mac.volume"),
    ("BootKernelExtensions.kc", {"system": "macos"}, "mac.kernel"),
    ("dpkg was interrupted", {"system": "kali"}, "deb.dpkg"),
    ("dpkg was interrupted", {"system": "raspbian"}, "deb.dpkg"),
    ("pacman db.lck", {"system": "manjaro"}, "pacman.lock"),
    ("APKINDEX.tar.gz", {"system": "alpine"}, "apk.index"),
    ("pacman db.lck", {"system": "archlinux"}, "pacman.lock"),
    ("zypper PackageKit", {"system": "opensuse-leap"}, "zypp.lock"),
    ("BOOTRISCV64.EFI", {"mode": "offline", "arch": "riscv64"}, "riscv.efi"),
    ("BOOTLOONGARCH64.EFI", {"mode": "offline", "arch": "loong64"}, "loong.efi"),
    ("zzznotfound", {}, None),
    ("apt update", {"system": "win32"}, None),
    ("dpkg was interrupted", {"system": "macOS"}, None),
)
EXCLUSIONS = (
    ("apt 更新失败", {"system": "raspbian", "version": "24.04"}, "config.updates"),
    ("apt 更新失败", {"system": "kali", "version": "24.04"}, "config.updates"),
    ("APKINDEX.tar.gz", {"system": "ubuntu"}, "apk.index"),
    ("pacman db.lck", {"system": "alpine"}, "pacman.lock"),
    ("zypper PackageKit", {"system": "fedora"}, "zypp.lock"),
    ("BOOTRISCV64.EFI", {"arch": "riscv32"}, "riscv.efi"),
    ("BOOTLOONGARCH64.EFI", {"arch": "arm64"}, "loong.efi"),
    ("找不到 BOOTAA64.EFI", {"mode": "offline", "arch": "amd64"}, "arm.efi"),
    ("apt lock", {"mode": "offline", "system": "ubuntu"}, "deb.lock"),
    ("dpkg was interrupted", {"system": "rocky"}, "deb.dpkg"),
    ("rpmdb open failed", {"system": "ubuntu"}, "rpm.db"),
)


def evaluate():
    failures = []
    positives = sum(key is not None for _, _, key in CASES)
    top1 = abstained = excluded = fallback = 0
    with (patch("library.changes", return_value={}),
          patch("embedding.similarity", side_effect=TimeoutError),
          patch("socket.socket", side_effect=AssertionError("禁止联网")) as network):
        for query, context, expected in CASES:
            results = search(query, **context)
            options = results["options"]
            actual = options[0]["id"] if options else None
            if actual != expected:
                failures.append([query, expected, actual])
            elif expected is None:
                abstained += 1
            else:
                top1 += 1
            simulated = search(query, True, **context)
            if (simulated["options"] == options and
                    simulated["backend"] in ("bm25-fallback", "none")):
                fallback += 1
            else:
                failures.append([query, "fallback"])
        for query, context, forbidden in EXCLUSIONS:
            if forbidden in {c["id"] for c in search(query, **context)["options"]}:
                failures.append([query, "excluded", forbidden])
            else:
                excluded += 1
        network.assert_not_called()
    return {"top1": [top1, positives], "abstained": [abstained, len(CASES) - positives],
            "excluded": [excluded, len(EXCLUSIONS)], "fallback_or_no_candidates": [fallback, len(CASES)],
            "failures": failures}


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps(result, ensure_ascii=False))
    sys.exit(bool(result["failures"]))
