"""固定合成问题，不加载个人卡、密钥或模型。验证首条、禁入项与超时回退。"""
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from casebook import CARDS
from retrieval import search

# (问题, 已知目标属性, 期望首条)。None 表示没有合适候选。
CASES = (
    ("[DEPEND] Dependency failed for boot.mount - /boot.\n[DEPEND] Dependency failed for boot-efi.mount - /boot/efi.",
     {"system": "debian"}, "boot.mount"),
    ("mount: /boot/efi: can't find UUID=C707-7421.", {"system": "debian"}, "boot.mount"),
    ("Dependency failed for boot.mount - /boot.", {"system": "debian"}, "boot.mount"),
    ("Dependency failed for boot-efi.mount - /boot/efi.", {"system": "ubuntu"}, "boot.mount"),
    ("启动分区挂载依赖失败", {"mode": "simulation"}, "boot.mount"),
    ("Timed out waiting for device", {"mode": "offline"}, "boot.emergency"),
    ("status=200/CHDIR", {"system": "debian"}, "service.env"),
    ("status=203/EXEC", {"system": "fedora"}, "service.env"),
    ("status=208/STDIN", {"system": "debian"}, "service.stdio"),
    ("status=209/STDOUT", {"system": "fedora"}, "service.stdio"),
    ("status=222/STDERR", {"system": "ubuntu"}, "service.stdio"),
    ("status=226/NAMESPACE", {"mode": "offline", "system": "debian"}, "service.namespace"),
    ("启用服务隔离后报命名空间设置失败", {"mode": "check", "system": "fedora"}, "service.namespace"),
    ("status=217/USER", {"mode": "offline", "system": "debian"}, "service.identity"),
    ("status=216/GROUP", {"mode": "check", "system": "fedora"}, "service.identity"),
    ("critical medium error", {}, "disk.medium"),
    ("recoverable transport error", {}, "disk.io"),
    ("critical space allocation error", {}, "disk.allocation"),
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
    ("sequence_mismatch", {"system": "win64"}, "win.sequence"),
    ("BCD 写入序号不一致", {"system": "windows"}, "win.sequence"),
    ("Mac 开机出现禁止标志", {"system": "darwin"}, "mac.prohibitory"),
    ("闪烁问号文件夹", {"system": "macos"}, "mac.folder"),
    ("flashing question mark folder", {"system": "osx"}, "mac.folder"),
    ("prohibitory symbol", {"system": "osx"}, "mac.prohibitory"),
    ("bootmgfw.efi", {"system": "windows"}, "win.bcd"),
    ("winload.exe", {"system": "win32"}, "win.loader"),
    ("SystemVersion.plist", {"system": "darwin"}, "mac.volume"),
    ("BootKernelExtensions.kc", {"system": "macos"}, "mac.kernel"),
    ("dpkg was interrupted", {"system": "kali"}, "deb.dpkg"),
    ("dpkg was interrupted", {"system": "raspbian"}, "deb.dpkg"),
    ("pacman db.lck", {"system": "manjaro"}, "pacman.lock"),
    ("APKINDEX.tar.gz", {"system": "alpine"}, "apk.index"),
    ("pacman db.lck", {"system": "archlinux"}, "pacman.lock"),
    ("zypper PackageKit", {"system": "sles"}, "zypp.lock"),
    ("zypper PackageKit", {"system": "opensuse-leap"}, "zypp.lock"),
    ("BOOTRISCV64.EFI", {"mode": "offline", "arch": "riscv64"}, "riscv.efi"),
    ("BOOTLOONGARCH64.EFI", {"mode": "offline", "arch": "loong64"}, "loong.efi"),
    ("zzznotfound", {}, None),
    ("apt update", {"system": "win32"}, None),
    ("dpkg was interrupted", {"system": "macOS"}, None),
)
EXCLUSIONS = (
    ("status=209/STDOUT", {"system": "debian"}, "service.identity"),
    ("status=217/USER", {"system": "fedora"}, "service.namespace"),
    ("status=226/NAMESPACE", {"system": "ubuntu"}, "service.stdio"),
    ("mount: /boot/efi: can't find UUID=C707-7421.", {"system": "debian"}, "loong.efi"),
    ("Dependency failed for boot-efi.mount - /boot/efi.", {"mode": "offline"}, "arm.efi"),
    ("Dependency failed for boot.mount - /boot.", {"system": "ubuntu"}, "riscv.efi"),
    ("mount: /boot/efi: can't find UUID=C707-7421.", {"system": "windows"}, "boot.mount"),
    ("Dependency failed for boot.mount - /boot.", {"system": "windows"}, "boot.mount"),
    ("Dependency failed for boot-efi.mount - /boot/efi.", {"system": "darwin"}, "boot.mount"),
    ("status=209/STDOUT", {"system": "windows"}, "service.stdio"),
    ("status=222/STDERR", {"system": "macos"}, "service.stdio"),
    ("status=226/NAMESPACE", {"system": "windows"}, "service.namespace"),
    ("status=226/NAMESPACE", {"system": "macos"}, "service.namespace"),
    ("dnf failed to download metadata", {"system": "sles"}, "rpm.repo"),
    ("闪烁问号文件夹", {"system": "win64"}, "mac.folder"),
    ("sequence_mismatch", {"system": "darwin"}, "win.sequence"),
    ("prohibitory symbol", {"system": "windows"}, "mac.prohibitory"),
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


# 对历史日志给最高分、对本轮检查给最低分。检索分数不能替代证据。
HISTORY = (
    ("debian", "boot_uuid", "boot.mount"),
    ("debian", "boot_dependency", "boot.mount"),
    ("debian", "env_missing", "service.env"),
    ("debian", "unit_stdio", "service.stdio"),
    ("fedora", "unit_namespace", "service.namespace"),
    ("debian", "dpkg", "deb.dpkg"),
    ("ol", "dnf", "rpm.repo"),
    ("alpine", "apk_signature", "apk.index"),
    ("manjaro", "pacman_lock", "pacman.lock"),
    ("sles", "zypp_lock", "zypp.lock"),
)


def check_history(system, code, key, route, scorer):
    cards = {c.key: c.text for c in CARDS}
    evidence = [
        dict(source="probe", scope="offline", codes=["io_error"], ref="current", status="risk"),
        dict(source="log", scope="history", codes=[code], ref="old", status="risk"),
    ]
    scorer.reset_mock()
    scorer.side_effect = lambda query, texts, *cfg: [1.0 if t == cards[key] else -1.0 for t in texts]
    result = search(cards[key], route, evidence, system=system, mode="offline")
    rows = result["options"]
    current = {"disk.io", "disk.fs"}
    return (result["backend"] == "bm25+fixture" and scorer.call_count == 1
            and set(scorer.call_args.args[1]) == {cards[k] for k in current | {key}}
            and len(rows) == 3 and {r["id"] for r in rows[:-1]} == current
            and all(r["current"] and r["refs"] == ["current"] and r["confidence"] == "中"
                    and r["relevance"] < rows[-1]["relevance"] for r in rows[:-1])
            and rows[-1]["id"] == key and not rows[-1]["current"]
            and rows[-1]["refs"] == ["old"] and rows[-1]["confidence"] == "待核实")


def facts(rows):
    return [{k: v for k, v in row.items() if k != "relevance"} for row in rows]


def evaluate():
    failures = []
    positives = sum(key is not None for _, _, key in CASES)
    top1 = abstained = excluded = fallback = 0
    local_fallback = local_ranked = protected = 0
    with (patch("preferences.load", return_value={"local_embed_model": "fixture", "model": "fixture"}),
          patch("embedding.similarity_local", side_effect=TimeoutError) as local,
          patch("library.changes", return_value={}),
          patch("embedding.similarity", side_effect=TimeoutError) as cloud,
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
        cloud.reset_mock()
        for query, context, _ in CASES:
            baseline = search(query, **context)
            local.side_effect = TimeoutError
            result = search(query, "local", **context)
            if (result["options"] == baseline["options"] and
                    result["backend"] in ("bm25-fallback", "none")):
                local_fallback += 1
            else:
                failures.append([query, "local fallback"])
            # 等分向量只改变分数，不应改变顺序、证据或置信度。
            local.side_effect = lambda q, texts, cfg: [0.0] * len(texts)
            ranked = search(query, "local", **context)
            if (ranked["backend"] in ("bm25+fixture", "none")
                    and facts(ranked["options"]) == facts(baseline["options"])):
                local_ranked += 1
            else:
                failures.append([query, "local ranking"])
        for query, context, forbidden in EXCLUSIONS:
            local.side_effect = lambda q, texts, cfg: [1.0] * len(texts)
            local.reset_mock()
            ranked = search(query, "local", **context)
            blocked = next(card.text for card in CARDS if card.key == forbidden)
            if (forbidden in {c["id"] for c in search(query, **context)["options"] + ranked["options"]}
                    or (local.called and blocked in local.call_args.args[1])):
                failures.append([query, "excluded", forbidden])
            else:
                excluded += 1
        cloud.assert_not_called()
        for route, scorer, other in (("local", local, cloud), (True, cloud, local)):
            other.reset_mock()
            for system, code, key in HISTORY:
                if check_history(system, code, key, route, scorer):
                    protected += 1
                else:
                    failures.append([system, key, route, "history priority"])
            other.assert_not_called()
        network.assert_not_called()
    return {"top1": [top1, positives], "abstained": [abstained, len(CASES) - positives],
            "excluded": [excluded, len(EXCLUSIONS)], "fallback_or_no_candidates": [fallback, len(CASES)],
            "local_fallback_or_no_candidates": [local_fallback, len(CASES)],
            "local_equal_scores_or_no_candidates": [local_ranked, len(CASES)],
            "current_before_history": [protected, 2 * len(HISTORY)],
            "failures": failures}


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps(result, ensure_ascii=False))
    sys.exit(bool(result["failures"]))
