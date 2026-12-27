"""跨发行版兼容矩阵与能力自检单元测试（仅使用内存模拟和独立临时目录）。"""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import capabilities
import platform_matrix as pm
from storage import discover

EXPECTED_DIMENSIONS = {
    "locate",
    "read",
    "diagnose",
    "inject",
    "repair_prerequisites",
    "tested",
}

DISTRO_FIXTURES = {
    "kali": (
        {"usr/bin/apt", "etc/apt/sources.list", "usr/bin/nmcli", "etc/NetworkManager/system-connections",
         "usr/sbin/grub-mkconfig", "boot/grub/grub.cfg", "usr/sbin/update-initramfs", "etc/initramfs-tools/modules"},
        "apt-dpkg", "network-manager", "grub", "initramfs-tools",
    ),
    "raspbian": (
        {"usr/bin/dpkg", "var/lib/dpkg/status", "sbin/ifup", "etc/network/interfaces",
         "usr/sbin/grub-mkconfig", "boot/grub/grub.cfg", "usr/sbin/update-initramfs", "etc/initramfs-tools/modules"},
        "apt-dpkg", "ifupdown", "grub", "initramfs-tools",
    ),
    "manjaro": (
        {"usr/bin/pacman", "etc/pacman.conf", "usr/bin/nmcli", "etc/NetworkManager/system-connections",
         "usr/bin/grub-mkconfig", "boot/grub/grub.cfg", "usr/bin/mkinitcpio", "etc/mkinitcpio.conf"},
        "pacman", "network-manager", "grub", "mkinitcpio",
    ),
    "amzn": (
        {"usr/bin/dnf", "etc/dnf/dnf.conf", "usr/lib/sysimage/rpm",
         "usr/lib/systemd/systemd-networkd", "etc/systemd/network",
         "usr/sbin/grub2-mkconfig", "boot/grub2/grub.cfg", "usr/bin/dracut", "etc/dracut.conf.d"},
        "dnf-rpm", "systemd-networkd", "grub2", "dracut",
    ),
    "ol": (
        {"usr/bin/yum", "etc/yum.conf", "var/lib/rpm", "etc/sysconfig/network-scripts",
         "usr/sbin/grub2-mkconfig", "boot/grub2/grub.cfg", "usr/bin/dracut", "etc/dracut.conf"},
        "dnf-rpm", "ifcfg", "grub2", "dracut",
    ),
    "alpine": (
        {"sbin/apk", "etc/apk/repositories", "etc/apk/world", "sbin/ifup",
         "etc/network/interfaces", "usr/sbin/grub-mkconfig", "boot/grub/grub.cfg",
         "sbin/mkinitfs", "etc/mkinitfs/mkinitfs.conf"},
        "apk", "ifupdown", "grub", "mkinitfs",
    ),
    "ubuntu": (
        {
            "usr/bin/apt",
            "usr/bin/dpkg",
            "etc/apt/sources.list.d/ubuntu.sources",
            "var/lib/dpkg/status",
            "usr/share/keyrings/ubuntu-archive-keyring.gpg",
            "usr/sbin/netplan",
            "etc/netplan/01-netcfg.yaml",
            "usr/sbin/grub-mkconfig",
            "boot/grub/grub.cfg",
            "etc/default/grub",
            "usr/sbin/update-initramfs",
            "etc/initramfs-tools/initramfs.conf",
        },
        "apt-dpkg",
        "netplan",
        "grub",
        "initramfs-tools",
    ),
    "debian": (
        {
            "usr/bin/apt",
            "usr/bin/dpkg",
            "etc/apt/sources.list",
            "var/lib/dpkg/status",
            "usr/sbin/ifup",
            "etc/network/interfaces",
            "usr/sbin/grub-mkconfig",
            "boot/grub/grub.cfg",
            "usr/sbin/update-initramfs",
            "etc/initramfs-tools/initramfs.conf",
        },
        "apt-dpkg",
        "ifupdown",
        "grub",
        "initramfs-tools",
    ),
    "openeuler": (
        {
            "usr/bin/dnf",
            "usr/bin/rpm",
            "etc/yum.repos.d/openEuler.repo",
            "var/lib/rpm",
            "usr/sbin/NetworkManager",
            "etc/NetworkManager/NetworkManager.conf",
            "usr/sbin/grub2-mkconfig",
            "boot/grub2/grub.cfg",
            "usr/bin/dracut",
            "etc/dracut.conf",
        },
        "dnf-rpm",
        "network-manager",
        "grub2",
        "dracut",
    ),
    "almalinux": (
        {"usr/bin/dnf", "usr/lib/sysimage/rpm", "usr/bin/nmcli",
         "etc/NetworkManager/system-connections", "usr/sbin/grub2-mkconfig",
         "boot/grub2/grub.cfg", "usr/bin/dracut", "etc/dracut.conf.d"},
        "dnf-rpm", "network-manager", "grub2", "dracut",
    ),
    "centos": (
        {"usr/bin/yum", "var/lib/rpm", "usr/sbin/NetworkManager",
         "etc/NetworkManager/NetworkManager.conf", "usr/sbin/grub2-mkconfig",
         "boot/grub2/grub.cfg", "usr/bin/dracut", "etc/dracut.conf"},
        "dnf-rpm", "network-manager", "grub2", "dracut",
    ),
    "rocky": (
        {
            "usr/bin/dnf",
            "usr/bin/rpm",
            "etc/yum.repos.d/rocky.repo",
            "var/lib/rpm",
            "usr/sbin/NetworkManager",
            "etc/NetworkManager/NetworkManager.conf",
            "usr/sbin/grub2-mkconfig",
            "boot/grub2/grub.cfg",
            "usr/bin/dracut",
            "etc/dracut.conf",
        },
        "dnf-rpm",
        "network-manager",
        "grub2",
        "dracut",
    ),
    "rhel": (
        {
            "usr/bin/dnf",
            "usr/bin/rpm",
            "etc/yum.repos.d/redhat.repo",
            "etc/rhsm/rhsm.conf",
            "var/lib/rpm",
            "etc/sysconfig/network-scripts/ifcfg-eth0",
            "usr/sbin/grub2-mkconfig",
            "boot/grub2/grub.cfg",
            "usr/bin/dracut",
            "etc/dracut.conf",
        },
        "dnf-rpm",
        "ifcfg",
        "grub2",
        "dracut",
    ),
    "fedora": (
        {
            "usr/bin/dnf5",
            "usr/bin/rpm",
            "etc/yum.repos.d/fedora.repo",
            "usr/lib/sysimage/rpm",
            "usr/sbin/NetworkManager",
            "etc/NetworkManager/NetworkManager.conf",
            "usr/sbin/grub2-mkconfig",
            "boot/grub2/grub.cfg",
            "usr/bin/dracut",
            "etc/dracut.conf",
        },
        "dnf-rpm",
        "network-manager",
        "grub2",
        "dracut",
    ),
    "arch": (
        {
            "usr/bin/pacman",
            "etc/pacman.conf",
            "etc/pacman.d/mirrorlist",
            "var/lib/pacman/local",
            "usr/lib/systemd/systemd-networkd",
            "etc/systemd/network/20-wired.network",
            "usr/bin/grub-mkconfig",
            "boot/grub/grub.cfg",
            "usr/bin/mkinitcpio",
            "etc/mkinitcpio.conf",
        },
        "pacman",
        "systemd-networkd",
        "grub",
        "mkinitcpio",
    ),
    "sles": (
        {"usr/bin/zypper", "etc/zypp/repos.d/base.repo", "var/lib/rpm",
         "usr/sbin/wicked", "etc/wicked/common.xml", "usr/sbin/grub2-mkconfig",
         "boot/grub2/grub.cfg", "usr/bin/dracut", "etc/dracut.conf.d"},
        "zypper-rpm", "wicked", "grub2", "dracut",
    ),
    "opensuse": (
        {
            "usr/bin/zypper",
            "usr/bin/rpm",
            "etc/zypp/zypp.conf",
            "etc/zypp/repos.d/oss.repo",
            "var/lib/rpm",
            "usr/sbin/wicked",
            "etc/wicked/common.xml",
            "usr/sbin/grub2-mkconfig",
            "boot/grub2/grub.cfg",
            "usr/bin/dracut",
            "etc/dracut.conf",
        },
        "zypper-rpm",
        "wicked",
        "grub2",
        "dracut",
    ),
}


def _fake_block_tree():
    """构造仅存在于内存中的块设备树，供 storage.discover 测试。"""
    return [
        {
            "name": "sda",
            "path": "/dev/sda",
            "maj:min": "8:0",
            "type": "disk",
            "size": 40 * 2**30,
            "mountpoints": [],
            "children": [
                {
                    "name": "sda1",
                    "path": "/dev/sda1",
                    "maj:min": "8:1",
                    "type": "part",
                    "size": 40 * 2**30,
                    "fstype": "ext4",
                    "uuid": "00000000-0000-0000-0000-000000000001",
                    "partuuid": "part-host-1",
                    "mountpoints": ["/"],
                }
            ],
        },
        {
            "name": "sdb",
            "path": "/dev/sdb",
            "maj:min": "8:16",
            "type": "disk",
            "size": 20 * 2**30,
            "mountpoints": [],
            "children": [
                {
                    "name": "sdb1",
                    "path": "/dev/sdb1",
                    "maj:min": "8:17",
                    "type": "part",
                    "size": 20 * 2**30,
                    "fstype": "ext4",
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "partuuid": "part-target-1",
                    "mountpoints": [],
                }
            ],
        },
    ]


class PlatformMatrixTests(unittest.TestCase):
    """验证发行版矩阵、探测安全性与机器验证接口。"""

    def test_supported_distros_covers_all_fixtures_and_returns_copy(self):
        distros = pm.supported_distros()
        ids = {d["id"] for d in distros}
        self.assertEqual(ids, set(DISTRO_FIXTURES.keys()))
        distros[0]["name"] = "TAMPERED"
        self.assertNotEqual(pm.supported_distros()[0]["name"], "TAMPERED")

    def test_rpm_profiles_keep_vendor_evidence_separate(self):
        for distro in ("almalinux", "centos"):
            with self.subTest(distro=distro):
                entries = {"usr/bin/apt", "etc/apt/sources.list", "usr/bin/rpm",
                           "boot/efi/EFI/rocky", "boot/efi/EFI/" + distro}
                report = pm.probe_platform(pm.make_memory_accessor(entries), {"id": distro})
                self.assertEqual(report["distro_id"], distro)
                self.assertEqual(report["tested_level"], "untested")
                pkg = report["components"]["package_manager"]
                self.assertEqual(pkg["status"], "partial")
                self.assertEqual(pkg["detected"][0]["present_tools"], ["usr/bin/rpm"])
                grub = report["components"]["grub"]["detected"][0]
                self.assertNotIn("boot/efi/EFI/rocky", grub["present_efi_paths"])
                self.assertIn("boot/efi/EFI/" + distro, grub["present_efi_paths"])
                self.assertEqual(pm.dispatch_profile({"id": distro}, report)["authorization"],
                                 "never_granted_by_matrix")

    def test_amazon_and_oracle_do_not_infer_vendor_or_dnf_from_id(self):
        for distro in ("amzn", "ol"):
            entries = {"usr/bin/apt", "etc/apt/sources.list", "boot/efi/EFI/rocky",
                       "boot/efi/EFI/" + distro, "usr/bin/yum", "etc/yum.conf"}
            report = pm.probe_platform(pm.make_memory_accessor(entries), {"id": distro})
            self.assertEqual(report["distro_id"], distro)
            self.assertEqual(report["tested_level"], "untested")
            pkg, = report["components"]["package_manager"]["detected"]
            self.assertEqual(pkg["present_tools"], ["usr/bin/yum"])
            self.assertEqual(pkg["present_configs"], ["etc/yum.conf"])
            grub, = report["components"]["grub"]["detected"]
            self.assertEqual(grub["present_efi_paths"], ["boot/efi/EFI"])
            self.assertEqual(pm.dispatch_profile({"id": distro}, report)["authorization"],
                             "never_granted_by_matrix")

    def test_derived_profiles_do_not_inherit_parent_identity(self):
        for distro in ("kali", "raspbian", "manjaro"):
            files = {"usr/bin/dpkg", "usr/bin/pacman", "usr/share/keyrings/debian-archive-keyring.gpg",
                     "boot/efi/EFI/debian", "boot/efi/EFI/arch"}
            result = pm.probe_platform(pm.make_memory_accessor(files), {"id": distro})
            pkg, = result["components"]["package_manager"]["detected"]
            self.assertEqual(pkg["present_tools"], ["usr/bin/pacman" if distro == "manjaro" else "usr/bin/dpkg"])
            self.assertEqual(pkg["present_keyrings"], [])
            self.assertEqual(pkg["status"], "partial")
            grub, = result["components"]["grub"]["detected"]
            self.assertEqual(grub["present_efi_paths"], ["boot/efi/EFI"])

    def test_sles_keeps_independent_identity_and_repo_is_not_key_material(self):
        from host import release
        # python-distro 32d4566, tests/resources/distros/sles12/etc/os-release
        identity = release('NAME="SLES"\nVERSION="12-SP1"\nVERSION_ID="12.1"\nID="sles"\n')
        files = {"usr/bin/dnf", "etc/zypp/repos.d/sample.repo", "boot/efi/EFI/opensuse"}
        for info in (identity, {"id": "opensuse-leap"}):
            result = pm.probe_platform(pm.make_memory_accessor(files), info)
            pkg, = result["components"]["package_manager"]["detected"]
            self.assertEqual(pkg["status"], "partial")
            self.assertFalse(pkg["present_tools"])
            self.assertFalse(pkg["present_keyrings"])
            if info == identity:
                self.assertEqual(result["distro_id"], "sles")
                self.assertEqual(result["tested_level"], "untested")
                grub, = result["components"]["grub"]["detected"]
                self.assertEqual(grub["present_efi_paths"], ["boot/efi/EFI"])
                self.assertEqual(pm.dispatch_profile(info, result)["authorization"], "never_granted_by_matrix")

    def test_normalize_distro_aliases(self):
        self.assertEqual(pm.normalize_distro_id({"id": "opensuse-leap"}), "opensuse")
        self.assertEqual(pm.normalize_distro_id({"id": "opensuse-tumbleweed"}), "opensuse")
        self.assertEqual(pm.normalize_distro_id({"id": "archlinux"}), "arch")
        self.assertEqual(pm.normalize_distro_id({"id": "unknownos"}), "unknownos")
        self.assertEqual(pm.normalize_distro_id(None), "unknown")

    def test_probe_all_distros_without_executing_programs(self):
        with (
            patch("subprocess.run", side_effect=AssertionError("禁止执行目标程序")) as run_mock,
            patch("subprocess.Popen", side_effect=AssertionError("禁止启动子进程")) as popen_mock,
        ):
            for distro_id, (entries, pkg_id, net_id, grub_var, initrd_id) in DISTRO_FIXTURES.items():
                with self.subTest(distro=distro_id):
                    accessor = pm.make_memory_accessor(entries, source=f"mem:{distro_id}")
                    report = pm.probe_platform(accessor, {"id": distro_id, "name": distro_id})
                    self.assertTrue(report["in_matrix"])
                    self.assertFalse(report["executed_target_programs"])
                    comps = report["components"]
                    self.assertEqual(comps["package_manager"]["status"], "detected")
                    self.assertEqual(comps["package_manager"]["detected"][0]["id"], pkg_id)
                    self.assertEqual(comps["network"]["status"], "detected")
                    self.assertEqual(comps["network"]["detected"][0]["id"], net_id)
                    self.assertEqual(comps["grub"]["status"], "detected")
                    self.assertEqual(comps["grub"]["detected"][0]["variant"], grub_var)
                    self.assertEqual(comps["initramfs"]["status"], "detected")
                    self.assertEqual(comps["initramfs"]["detected"][0]["id"], initrd_id)
                    # 文件存在绝不等同可修复。
                    for comp in comps.values():
                        self.assertFalse(comp["verified_repairable"])
            run_mock.assert_not_called()
            popen_mock.assert_not_called()

    def test_tool_evidence_requires_nonempty_regular_files(self):
        paths = ("usr/bin/dnf", "usr/bin/nmcli", "usr/sbin/grub2-mkconfig", "usr/bin/dracut")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in paths:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).mkdir()
            def found(access):
                report = pm.probe_platform(access, {"id": "fedora"})
                return {tool for comp in report["components"].values()
                        for item in comp["detected"] for tool in item["present_tools"]}
            self.assertFalse(found(pm.make_dir_accessor(root)))
            for name in paths:
                (root / name).rmdir()
                (root / name).touch()
            self.assertFalse(found(pm.make_dir_accessor(root)))
            self.assertFalse(found(pm.make_memory_accessor(paths, sizes=dict.fromkeys(paths, 0))))
            self.assertFalse(found(pm.make_memory_accessor([name + "/child" for name in paths])))
            for name in paths:
                (root / name).write_bytes(b"fixture")
            self.assertEqual(found(pm.make_dir_accessor(root)), set(paths))

    def test_directory_text_rejects_aliases_and_special_paths(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = root / "grub.cfg"
        cfg.write_bytes(b"1234567890")
        access = pm.make_dir_accessor(root, max_bytes=4)
        self.assertEqual(access["read_text"]("grub.cfg"), "1234")
        for path in ("C:/grub.cfg", "grub.cfg:stream", "grub.cfg\x00", "../grub.cfg", "/grub.cfg"):
            self.assertIsNone(access["read_text"](path))
        if hasattr(os, "mkfifo"):
            os.mkfifo(root / "pipe")
            self.assertIsNone(access["read_text"]("pipe"))
        try:
            os.link(cfg, root / "alias")
        except OSError:
            self.skipTest("hard links unavailable")
        self.assertIsNone(access["read_text"]("grub.cfg"))
        self.assertIsNone(access["read_prefix"]("alias"))

    @unittest.skipUnless(pm._CAN_OPEN_BELOW, "requires POSIX dir_fd")
    def test_text_replacement_during_read_discards_result(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "boot").mkdir()
        cfg = root / "boot/grub.cfg"
        cfg.write_bytes(b"original")
        other = root / "new.cfg"
        other.write_bytes(b"changed")
        original_read = os.read

        def replace(fd, limit):
            data = original_read(fd, limit)
            other.replace(cfg)
            return data

        with patch("platform_matrix.os.read", side_effect=replace):
            self.assertIsNone(pm.make_dir_accessor(root)["read_text"]("boot/grub.cfg"))
        self.assertEqual(pm.make_dir_accessor(root)["read_text"]("boot/grub.cfg"), "changed")

    def test_dir_accessor_rejects_symlinks_and_parent_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "etc" / "pacman.conf"
            target.parent.mkdir(parents=True)
            target.write_text("[options]\n", encoding="utf-8")
            (root / "usr" / "bin").mkdir(parents=True)
            (root / "usr" / "bin" / "pacman").write_bytes(b"fixture")
            (root / "etc" / "pacman.d").mkdir(parents=True)
            (root / "etc" / "pacman.d" / "mirrorlist").write_text("", encoding="utf-8")
            (root / "var" / "lib" / "pacman" / "local").mkdir(parents=True)

            accessor = pm.make_dir_accessor(root)
            self.assertTrue(accessor["exists"]("etc/pacman.conf"))
            self.assertFalse(accessor["exists"]("../outside"))
            self.assertFalse(accessor["exists"]("/etc/passwd"))
            report = pm.probe_platform(accessor, {"id": "arch"})
            self.assertEqual(report["components"]["package_manager"]["status"], "detected")
            self.assertFalse(report["components"]["package_manager"]["verified_repairable"])

            # 若平台支持创建符号链接，确认访问器拒绝穿越符号链接。
            link = root / "etc" / "link.conf"
            try:
                os.symlink(target, link)
            except OSError:
                return
            self.assertFalse(accessor["exists"]("etc/link.conf"))
            self.assertIsNone(accessor["read_text"]("etc/link.conf"))

    def test_dispatch_profile_and_validate_dispatch_dynamic_and_no_auth(self):
        ubuntu_noble = {"id": "ubuntu", "version": "24.04.5", "codename": "noble"}
        debian_info = {"id": "debian", "version": "13", "codename": "trixie"}
        accessor = pm.make_memory_accessor(DISTRO_FIXTURES["ubuntu"][0])
        probed = pm.probe_platform(accessor, ubuntu_noble)

        profile = pm.dispatch_profile(ubuntu_noble, probed)
        self.assertEqual(profile["authorization"], "never_granted_by_matrix")
        self.assertEqual(profile["tested_level"], "unverified_in_current_run")
        self.assertEqual(set(profile["supported_direct_fs"]), {"ext4", "xfs", "btrfs"})

        # Ubuntu noble 允许条件式 updates，Debian 拒绝。
        self.assertEqual(profile["write_policies"]["repair.updates"]["policy"], "conditional")
        self.assertEqual(pm.dispatch_profile(debian_info, probed)["write_policies"]["repair.updates"]["policy"], "denied")

        # 包管理、网络、GRUB、initramfs 写能力一律不授权。
        for cap_id in ("repair.package_manager", "repair.network", "repair.grub", "repair.initramfs"):
            res = pm.validate_dispatch(cap_id, {"platform": "linux", "os": ubuntu_noble}, probed)
            self.assertFalse(res["allowed"])
            self.assertFalse(res["authorized"])
            self.assertFalse(res["prerequisites_met"])

        # 未提供备份与确认绑定时，repair.boot 前提未满足且不授权。
        unbacked = {
            "platform": "linux",
            "os": ubuntu_noble,
            "protected": False,
            "mounts": [],
            "fs": "xfs",
            "uuid": "11111111-1111-1111-1111-111111111111",
            "partuuid": "part-1",
            "verified_backup": False,
        }
        v_unbacked = pm.validate_dispatch("repair.boot", unbacked, probed)
        self.assertFalse(v_unbacked["allowed"])
        self.assertFalse(v_unbacked["authorized"])
        self.assertFalse(v_unbacked["prerequisites_met"])

        # 即便所有静态前提都满足（含 XFS / Btrfs / 单盘线性 LV），仍绝不报告授权！
        backed_xfs = dict(unbacked, verified_backup=True)
        verdict = pm.validate_dispatch("repair.boot", backed_xfs, probed)
        self.assertTrue(verdict["prerequisites_met"])
        self.assertFalse(verdict["allowed"])
        self.assertFalse(verdict["authorized"])
        self.assertEqual(verdict["mode"], "prerequisites_met_requires_approval")
        self.assertFalse(verdict["tested"])
        self.assertTrue(any("XFS" in s for s in verdict["unverified_scope"]))

        backed_lvm = {
            "platform": "linux",
            "os": ubuntu_noble,
            "type": "lvm",
            "lvm_single_disk": True,
            "protected": False,
            "mounts": [],
            "fs": "btrfs",
            "uuid": "22222222-2222-2222-2222-222222222222",
            "partuuid": "",
            "verified_backup": True,
        }
        lvm_verdict = pm.validate_dispatch("repair.config", backed_lvm, probed)
        self.assertTrue(lvm_verdict["prerequisites_met"])
        self.assertFalse(lvm_verdict["authorized"])
        self.assertTrue(any("Btrfs" in s for s in lvm_verdict["unverified_scope"]))


class CapabilitiesCliTests(unittest.TestCase):
    """验证能力自检报告结构、六维度区分与 capabilities.main CLI。"""

    def test_inventory_failure_keeps_device_target_blocked(self):
        for error, hint in ((subprocess.CalledProcessError(1, ["lsblk"]), "退出码 1"),
                            (subprocess.TimeoutExpired(["lsblk"], 12), "超时")):
            with self.subTest(hint=hint), patch.object(capabilities.sys, "platform", "linux"), \
                    patch.object(capabilities, "inventory", side_effect=error), \
                    patch.object(capabilities, "discover") as discover_mock:
                with tempfile.TemporaryDirectory() as root:
                    report = capabilities.inspect_capabilities(
                        target_path="/dev/missing", rescue_root=root, host_info={}, host_tools={})
                discover_mock.assert_not_called()
                self.assertEqual(report["discovery"]["device_count"], 0)
                self.assertIn(hint, report["discovery"]["gap"])
                self.assertIn(hint, capabilities.format_brief(report, explicit=True))
                self.assertIn("清单", report["discovery"]["target_error"])
                self.assertIsNone(report["discovery"]["target"])
                self.assertTrue(report["read_only"])
                self.assertFalse(report["authorized"])

    def test_inspect_capabilities_with_discover_and_six_dimensions(self):
        def fake_reader(row):
            if row["path"] == "/dev/sdb1":
                return {"id": "ubuntu", "name": "Ubuntu 24.04.5 LTS", "version": "24.04.5"}
            return None

        rows = discover(_fake_block_tree(), reader=fake_reader)
        accessor = pm.make_memory_accessor(DISTRO_FIXTURES["ubuntu"][0], source="mem:ubuntu")
        report = capabilities.inspect_capabilities(
            devices=rows,
            host_info={"os": {"id": "openeuler", "name": "openEuler 24.03"}, "architecture": "x86_64", "firmware": "UEFI"},
            accessor=accessor,
        )
        self.assertEqual(report["schema"], "syst.capabilities/1")
        self.assertTrue(report["read_only"])
        self.assertFalse(report["authorized"])
        self.assertFalse(report["executed_target_programs"])
        self.assertFalse(report["executed_host_commands"])
        self.assertFalse(report["evidence_separation"]["mixed"])
        self.assertEqual(report["discovery"]["device_count"], 4)
        self.assertEqual(report["discovery"]["target"]["path"], "/dev/sdb1")

        by_id = {c["id"]: c for c in report["capabilities"]}
        for item in report["capabilities"]:
            self.assertEqual(set(item["dimensions"].keys()), EXPECTED_DIMENSIONS)
            self.assertTrue(item["reason"])
            self.assertFalse(item["authorized"])
            # 未提供实测证据时不得伪造已实测状态。
            self.assertEqual(item["dimensions"]["tested"]["state"], "unverified")

        # 自检阶段所有写/注入能力都必须不授权。
        for write_id in ("repair.boot", "repair.config", "repair.updates", "lab.inject", "disk.publish"):
            self.assertFalse(by_id[write_id]["allowed"])
            self.assertFalse(by_id[write_id]["authorized"])
            self.assertEqual(by_id[write_id]["status"], "blocked")

        self.assertEqual(report["platform"]["evidence_scope"], "none")
        self.assertEqual(report["platform"]["source"], "none")
        self.assertEqual(report["platform"]["distro_id"], "ubuntu")
        self.assertEqual(report["host_platform"]["distro_id"], "openeuler")
        self.assertEqual(by_id["platform.package_manager"]["status"], "blocked")

        # 未提供 target_accessor 时不得将救援机根目录误判为离线目标 boot_health。
        self.assertEqual(report["boot_health"]["evidence_scope"], "none")
        self.assertEqual(report["boot_health"]["status"], "unknown")

        # 离线读取与诊断在模拟未挂载 Ubuntu ext4 分区上可用（非 Linux 下检查缺少 debugfs 时如实受阻）。
        self.assertEqual(by_id["target.read_offline"]["allowed"], sys.platform == "linux" and report["host"]["tools"].get("debugfs", False))

    def test_target_and_rescue_evidence_strictly_separated_with_boot_health(self):
        with tempfile.TemporaryDirectory() as tmp_target, tempfile.TemporaryDirectory() as tmp_rescue:
            target = Path(tmp_target)
            rescue = Path(tmp_rescue)
            # 目标为 Arch 离线根目录样本
            (target / "etc").mkdir(parents=True)
            (target / "etc" / "os-release").write_text('ID=arch\nNAME="Arch Linux"\n', encoding="utf-8")
            (target / "boot" / "grub").mkdir(parents=True)
            (target / "usr" / "lib" / "modules" / "6.10.9-arch1-2").mkdir(parents=True)
            (target / "boot" / "vmlinuz-linux").write_bytes(b"kernel")
            (target / "boot" / "initramfs-linux.img").write_bytes(b"initrd")
            (target / "boot" / "grub" / "grub.cfg").write_text(
                "linux /boot/vmlinuz-linux\ninitrd /boot/initramfs-linux.img\n",
                encoding="utf-8",
            )
            (target / "usr" / "bin").mkdir(parents=True)
            (target / "usr" / "bin" / "pacman").write_bytes(b"fixture")
            (target / "etc" / "pacman.conf").write_text("", encoding="utf-8")
            (target / "var" / "lib" / "pacman" / "local").mkdir(parents=True)

            # 救援机为 openEuler（拥有 dnf，没有 pacman）
            (rescue / "usr" / "bin").mkdir(parents=True)
            (rescue / "usr" / "bin" / "dnf").write_bytes(b"fixture")
            (rescue / "usr" / "bin" / "rpm").write_bytes(b"fixture")
            (rescue / "etc" / "yum.repos.d").mkdir(parents=True)
            (rescue / "var" / "lib" / "rpm").mkdir(parents=True)

            json_buf = io.StringIO()
            with patch("sys.stdout", json_buf):
                rc = capabilities.main([
                    "--json",
                    "--target", str(target),
                    "--rescue-root", str(rescue),
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(json_buf.getvalue())
            self.assertFalse(payload["evidence_separation"]["mixed"])
            self.assertEqual(payload["platform"]["evidence_scope"], "offline_target")
            self.assertEqual(payload["host_platform"]["evidence_scope"], "rescue_host")
            self.assertEqual(payload["platform"]["components"]["package_manager"]["detected"][0]["id"], "pacman")
            self.assertEqual(payload["host_platform"]["components"]["package_manager"]["detected"][0]["id"], "dnf-rpm")
            self.assertEqual(payload["boot_health"]["evidence_scope"], "offline_target")
            self.assertEqual(payload["boot_health"]["status"], "clear")
            self.assertEqual(payload["boot_health"]["distro_id"], "arch")

    @patch.object(sys, "platform", "linux")
    def test_boot_requires_x86_host_even_with_all_tools_and_x86_target(self):
        target = dict(device="8:1", path="/dev/mock", selectable=True, fs="ext4",
                      protected=False, uuid="fs", partuuid="part", mounts=[],
                      os={"id": "ubuntu", "arch": "x86_64"})
        for arch in ("x86_64", "aarch64", "arm64", "riscv64", None):
            with self.subTest(arch=arch):
                report = capabilities.inspect_capabilities(
                    devices=[target], host_info={"os": {"id": "debian"}, "architecture": arch},
                    host_tools=dict.fromkeys(capabilities.HOST_TOOL_PATHS, True),
                )
                by_id = {c["id"]: c for c in report["capabilities"]}
                for key in ("simulation.qemu", "simulation.uefi_lab"):
                    item = by_id[key]
                    self.assertEqual(item["allowed"], arch == "x86_64")
                    self.assertFalse(item["authorized"])
                    if arch != "x86_64":
                        self.assertIn("x86_64", item["reason"])
                        self.assertEqual(item["status"], "blocked")

    def test_windows_and_ovmf_dynamic_reporting(self):
        win_row = {
            "path": "C:\\",
            "type": "root",
            "name": "Windows",
            "os": {"id": "windows", "name": "Windows", "version": ""},
            "status": "系统目录候选",
            "protected": False,
            "selectable": True,
        }
        report = capabilities.inspect_capabilities(
            devices=[],
            host_info={"os": {"id": "openeuler"}, "architecture": "x86_64", "firmware": "UEFI"},
            host_tools={"ntfsls": True, "ovmf_firmware": True, "qemu": True, "qemu_img": True, "setpriv": True},
            test_evidence={"target.locate": {"state": "verified", "detail": "单测证据", "source": "unit"}},
        )
        by_id = {c["id"]: c for c in report["capabilities"]}
        self.assertEqual(by_id["target.locate"]["dimensions"]["tested"]["state"], "verified")
        self.assertIn("OVMF", by_id["simulation.qemu"]["unverified_scope"][0])
        self.assertEqual(by_id["repair.boot"]["dimensions"]["tested"]["state"], "unverified")

        win_report = capabilities.inspect_capabilities(
            devices=[win_row],
            host_info={"os": {"id": "openeuler"}, "architecture": "x86_64", "firmware": "UEFI"},
            host_tools={"ntfsls": True},
        )
        win_by_id = {c["id"]: c for c in win_report["capabilities"]}
        self.assertIn("Windows", win_by_id["target.read_offline"]["reason"])
        self.assertEqual(win_by_id["target.read_offline"]["status"], "limited")
        self.assertNotIn("仅支持定位", win_by_id["target.read_offline"]["reason"])
        self.assertFalse(win_by_id["windows.forensics"]["allowed"])
        self.assertFalse(win_by_id["windows.forensics"]["authorized"])
        self.assertEqual(win_by_id["windows.forensics"]["status"], "unsupported")
        self.assertEqual(win_by_id["windows.forensics"]["dimensions"]["repair_prerequisites"]["state"], "not_satisfied")
        self.assertIn("当前不适配 Windows", win_by_id["windows.forensics"]["reason"])

    def test_no_inspect_getsource_and_seabios_vs_uefi_lab_dynamic(self):
        cap_source = Path(capabilities.__file__).read_text(encoding="utf-8")
        self.assertNotIn("getsource", cap_source)

        # 仅提供 OVMF_CODE、缺少 OVMF_VARS 时，UEFI 验证必须受阻
        with patch.object(sys, "platform", "linux"):
            r_no_vars = capabilities.inspect_capabilities(
                devices=[],
                host_info={"os": {"id": "openeuler"}, "architecture": "x86_64", "firmware": "UEFI"},
                host_tools={
                    "qemu": True,
                    "qemu_img": True,
                    "setpriv": True,
                    "ovmf_firmware": True,
                    "ovmf_vars": False,
                },
            )
            by_no_vars = {c["id"]: c for c in r_no_vars["capabilities"]}
            self.assertTrue(r_no_vars["code_capabilities"]["qemu_seabios_wired"])
            self.assertTrue(r_no_vars["code_capabilities"]["uefi_lab_wired"])
            self.assertNotIn("sandbox.lab", by_no_vars)
            self.assertIn("SeaBIOS", by_no_vars["simulation.qemu"]["unverified_scope"][0])
            self.assertIn("OVMF_VARS", by_no_vars["simulation.qemu"]["unverified_scope"][0])
            self.assertEqual(by_no_vars["simulation.uefi_lab"]["status"], "blocked")
            self.assertFalse(by_no_vars["simulation.uefi_lab"]["allowed"])
            self.assertFalse(by_no_vars["simulation.uefi_lab"]["authorized"])

            # 提供 OVMF_CODE + OVMF_VARS 工具齐全时为 available，但仍不授权且未实测
            r_full = capabilities.inspect_capabilities(
                devices=[],
                host_info={"os": {"id": "openeuler"}, "architecture": "x86_64", "firmware": "UEFI"},
                host_tools={
                    "qemu": True,
                    "qemu_img": True,
                    "setpriv": True,
                    "ovmf_firmware": True,
                    "ovmf_vars": True,
                },
            )
            by_full = {c["id"]: c for c in r_full["capabilities"]}
            self.assertEqual(by_full["simulation.uefi_lab"]["status"], "available")
            self.assertTrue(by_full["simulation.uefi_lab"]["allowed"])
            self.assertFalse(by_full["simulation.uefi_lab"]["authorized"])
            self.assertEqual(by_full["simulation.uefi_lab"]["dimensions"]["tested"]["state"], "unverified")

            # VMware 独立实验不等于直接修复
            self.assertFalse(r_full["code_capabilities"]["vmware_lab_is_direct_repair"])
            self.assertEqual(by_full["lab.vmware_standalone"]["status"], "limited")
            self.assertFalse(by_full["lab.vmware_standalone"]["allowed"])
            self.assertFalse(by_full["lab.vmware_standalone"]["authorized"])
            self.assertEqual(by_full["lab.vmware_standalone"]["dimensions"]["repair_prerequisites"]["state"], "not_satisfied")
            self.assertIn("不等于直接修复", by_full["lab.vmware_standalone"]["reason"])

    def test_target_offline_sample_is_strictly_read_only(self):
        with tempfile.TemporaryDirectory() as tmp_target:
            target = Path(tmp_target)
            (target / "etc").mkdir(parents=True)
            os_rel = target / "etc" / "os-release"
            os_rel.write_text('ID=debian\nNAME="Debian GNU/Linux"\n', encoding="utf-8")
            before_snapshot = {
                str(p.relative_to(target)): (p.read_bytes() if p.is_file() else None)
                for p in sorted(target.rglob("*"))
            }

            json_buf = io.StringIO()
            with patch("sys.stdout", json_buf):
                rc = capabilities.main(["--json", "--target", str(target)])
            self.assertEqual(rc, 0)
            payload = json.loads(json_buf.getvalue())
            self.assertTrue(payload["read_only"])
            self.assertFalse(payload["authorized"])
            self.assertTrue(payload["code_capabilities"]["target_sample_read_only"])

            after_snapshot = {
                str(p.relative_to(target)): (p.read_bytes() if p.is_file() else None)
                for p in sorted(target.rglob("*"))
            }
            self.assertEqual(before_snapshot, after_snapshot)

    def test_unidentified_target_accessor_does_not_inherit_host(self):
        report = capabilities.inspect_capabilities(
            devices=[], host_info={"os": {"id": "ubuntu"}},
            accessor=pm.make_memory_accessor(DISTRO_FIXTURES["ubuntu"][0]),
            target_accessor=pm.make_memory_accessor({"usr/bin/pacman", "etc/pacman.conf"}))
        self.assertEqual(report["platform"]["distro_id"], "unknown")
        self.assertEqual(report["host_platform"]["distro_id"], "ubuntu")
        self.assertEqual(report["platform"]["components"]["package_manager"]["detected"][0]["id"], "pacman")

    def test_rescue_sample_does_not_inherit_runner_distro(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/lib").mkdir(parents=True)
            args = dict(devices=[], rescue_root=tmp, host_info={"os": {"id": "ubuntu"}})
            report = capabilities.inspect_capabilities(**args)
            self.assertEqual(report["host_platform"]["distro_id"], "unknown")
            (root / "usr/lib/os-release").write_text("ID=openeuler\nNAME=openEuler\n", encoding="utf-8")
            report = capabilities.inspect_capabilities(**args)
            self.assertEqual(report["host_platform"]["distro_id"], "openeuler")
            self.assertEqual(report["platform"]["distro_id"], "openeuler")
            self.assertEqual(report["host"]["os"]["id"], "ubuntu")

    def test_main_cli_json_and_text_with_rescue_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr" / "bin").mkdir(parents=True)
            (root / "usr" / "bin" / "dnf").write_bytes(b"fixture")
            (root / "usr" / "bin" / "rpm").write_bytes(b"fixture")
            (root / "etc" / "yum.repos.d").mkdir(parents=True)
            (root / "var" / "lib" / "rpm").mkdir(parents=True)

            json_buf = io.StringIO()
            with patch("sys.stdout", json_buf):
                rc = capabilities.main(["--json", "--distro", "openeuler", "--rescue-root", str(root)])
            self.assertEqual(rc, 0)
            payload = json.loads(json_buf.getvalue())
            self.assertEqual(payload["schema"], "syst.capabilities/1")
            self.assertEqual(payload["platform"]["distro_id"], "openeuler")
            self.assertEqual(payload["platform"]["components"]["package_manager"]["status"], "detected")
            self.assertFalse(payload["platform"]["components"]["package_manager"]["verified_repairable"])

            text_buf = io.StringIO()
            with patch("sys.stdout", text_buf):
                rc = capabilities.main(["--distro", "openeuler", "--rescue-root", str(root)])
            self.assertEqual(rc, 0)
            text = text_buf.getvalue()
            self.assertIn("SysTraveler 能力自检", text)
            self.assertIn("定位 / 读取 / 诊断 / 注入 / 可修复前提 / 实测", text)
            self.assertIn("platform.package_manager", text)

    @patch.object(sys, "platform", "linux")
    def test_invalid_explicit_target_never_uses_another_candidate(self):
        other = dict(path="/dev/other", selectable=True, protected=False, device="8:1",
                     os={"id": "debian"}, fs="ext4", uuid="a", partuuid="b")
        args = dict(devices=[other], host_info={"os": {"id": "ubuntu"}}, host_tools={})
        default = capabilities.inspect_capabilities(**args)
        self.assertEqual(default["discovery"]["target"]["path"], "/dev/other")
        report = capabilities.inspect_capabilities(target_path="/dev/missing", **args)
        self.assertIsNone(report["discovery"]["target"])
        self.assertEqual(report["discovery"]["selectable_count"], 1)
        self.assertEqual(report["platform"]["evidence_scope"], "none")
        self.assertEqual(report["platform"]["distro_id"], "unknown")
        by_id = {item["id"]: item for item in report["capabilities"]}
        for key in ("target.locate", "target.read_offline", "target.diagnose_offline"):
            self.assertFalse(by_id[key]["allowed"])

    def test_boot_file_directories_are_not_linux_targets(self):
        for system, markers in (
                ("windows", ("WINDOWS/system32/NTOSKRNL.EXE", "WINDOWS/system32/WinLoad.EFI")),
                ("macos", ("System/Library/CoreServices/SystemVersion.plist", "sbin/launchd"))):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for relative in markers:
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"sample")
                context = dict(target_path=str(root), devices=[], host_info={}, host_tools={},
                               distro="ubuntu", rescue_root=tmp)
                report = capabilities.inspect_capabilities(**context)
                target = report["discovery"]["target"]
                self.assertTrue(target["protected"])
                self.assertEqual(target["os"]["id"], system)
                self.assertEqual(report["boot_files"]["system"], system)
                self.assertEqual(report["platform"]["source"], "none")
                self.assertEqual(report["platform"]["distro_id"], system)
                self.assertFalse(report["authorized"])
                brief = capabilities.format_brief(report, explicit=True)
                self.assertIn("syst boot-files", brief)
                self.assertNotIn("qemu", brief)
                self.assertNotIn("OVMF", brief)
                for item in report["capabilities"]:
                    if item["id"].startswith(("repair.", "simulation.", "target.read", "target.boot")):
                        self.assertFalse(item["allowed"], item["id"])
                (root / "etc").mkdir()
                (root / "etc/os-release").write_text("ID=debian\nNAME=Debian\n")
                mixed = capabilities.inspect_capabilities(**context)
                self.assertIsNone(mixed["discovery"]["target"])
                self.assertIn("多种系统", mixed["discovery"]["target_error"])

    def test_brief_wrap_preserves_paths_and_double_width_characters(self):
        line = "目标  /mnt/测试系统/长目录/target"
        wrapped = capabilities.wrap_brief(line, 12)
        self.assertEqual(wrapped.replace("\n", ""), line)
        for part in wrapped.splitlines():
            self.assertLessEqual(sum(1 if c.isascii() else 2 for c in part), 12)

    def test_brief_groups_missing_tools_only_on_supported_runtime(self):
        for runtime, arch in (("linux", "x86_64"), ("linux", "aarch64"), ("win32", "AMD64")):
            with self.subTest(runtime=runtime, arch=arch), patch.object(sys, "platform", runtime):
                report = capabilities.inspect_capabilities(
                    devices=[], host_tools={"setpriv": True}, host_info={"architecture": arch})
            brief = capabilities.format_brief(report)
            if arch == "x86_64":
                for name in ("qemu-img", "qemu-kvm", "OVMF_CODE", "OVMF_VARS"):
                    self.assertEqual(brief.count(name), 1)
                self.assertNotIn("setpriv", brief)
            else:
                self.assertIn("需要 x86_64 Linux", brief)
                self.assertNotIn("qemu-img", brief)

    def test_brief_distinguishes_missing_and_automatic_targets(self):
        args = dict(devices=[], host_info={"os": {"id": "debian"}}, host_tools={})
        report = capabilities.inspect_capabilities(**args)
        self.assertIn("未选择", capabilities.format_brief(report))
        report["discovery"]["target"] = {"path": "/tmp/test\nother"}
        text = capabilities.format_brief(report)
        self.assertIn("自动候选  /tmp/test?other", text)
        self.assertIn("未授权写入", text)
        self.assertNotIn("自动候选", capabilities.format_brief(report, explicit=True))
        for mode, expected in (("zh", "定位失败"), ("en", "Not found or not allowed"),
                               ("ascii", "Not found or not allowed")):
            with (self.subTest(mode=mode), patch("i18n.get_mode", return_value=mode),
                  patch.dict(os.environ, COLUMNS="80"), patch("sys.stdout", new_callable=io.StringIO) as buf,
                  patch.object(capabilities, "_collect_devices", return_value=([], None))):
                self.assertEqual(capabilities.main(["--brief", "--target", "/dev/missing"]), 0)
                self.assertIn(expected, buf.getvalue())
                self.assertNotIn("能力清单", buf.getvalue())

    def test_main_cli_rejects_unlisted_dev_target(self):
        json_buf = io.StringIO()
        with patch("sys.stdout", json_buf):
            rc = capabilities.main(["--json", "--target", "/dev/nonexistent99"])
        self.assertEqual(rc, 0)
        payload = json.loads(json_buf.getvalue())
        self.assertIn("清单", payload["discovery"]["target_error"])
        self.assertEqual(payload["platform"]["evidence_scope"], "none")
        self.assertEqual(payload["boot_health"]["evidence_scope"], "none")


if __name__ == "__main__":
    unittest.main()
