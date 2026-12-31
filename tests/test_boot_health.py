"""跨发行版 GRUB / initramfs / 内核版本配对诊断单元测试。"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import boot_health as bh
import platform_matrix as pm


EIGHT_DISTRO_BOOT_SAMPLES = {
    "ubuntu": {
        "entries": {"usr/lib/modules/6.8.0-45-generic", "etc/default/grub"},
        "files": {
            "boot/grub/grub.cfg": (
                "linux /boot/vmlinuz-6.8.0-45-generic root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initrd.img-6.8.0-45-generic\n"
            ),
            "etc/default/grub": "GRUB_DEFAULT=0\n",
        },
        "sizes": {
            "boot/vmlinuz-6.8.0-45-generic": 14000000,
            "boot/initrd.img-6.8.0-45-generic": 64000000,
        },
        "expected_grub": "grub",
        "expected_tool": "update-initramfs",
    },
    "debian": {
        "entries": {"usr/lib/modules/6.1.0-25-amd64"},
        "files": {
            "boot/grub/grub.cfg": (
                "linux /boot/vmlinuz-6.1.0-25-amd64 root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initrd.img-6.1.0-25-amd64\n"
            ),
        },
        "sizes": {
            "boot/vmlinuz-6.1.0-25-amd64": 9000000,
            "boot/initrd.img-6.1.0-25-amd64": 42000000,
        },
        "expected_grub": "grub",
        "expected_tool": "update-initramfs",
    },
    "openeuler": {
        "entries": {"usr/lib/modules/6.6.0-28.0.0.34.oe2403.x86_64"},
        "files": {
            "boot/grub2/grub.cfg": (
                "linuxefi /boot/vmlinuz-6.6.0-28.0.0.34.oe2403.x86_64 root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrdefi /boot/initramfs-6.6.0-28.0.0.34.oe2403.x86_64.img\n"
            ),
        },
        "sizes": {
            "boot/vmlinuz-6.6.0-28.0.0.34.oe2403.x86_64": 13000000,
            "boot/initramfs-6.6.0-28.0.0.34.oe2403.x86_64.img": 38000000,
            "boot/initramfs-0-rescue-abcdef.img": 80000000,
        },
        "expected_grub": "grub2",
        "expected_tool": "dracut",
    },
    "rocky": {
        "entries": {"usr/lib/modules/5.14.0-427.el9.x86_64"},
        "files": {
            "boot/grub2/grub.cfg": (
                "linux /boot/vmlinuz-5.14.0-427.el9.x86_64 root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initramfs-5.14.0-427.el9.x86_64.img\n"
            ),
            "etc/default/grub": "GRUB_ENABLE_BLSCFG=true\n",
            "boot/loader/entries/rocky.conf": (
                "version 5.14.0-427.el9.x86_64\n"
                "linux /vmlinuz-5.14.0-427.el9.x86_64\n"
                "initrd /initramfs-5.14.0-427.el9.x86_64.img\n"
            ),
        },
        "sizes": {
            "boot/vmlinuz-5.14.0-427.el9.x86_64": 12000000,
            "boot/initramfs-5.14.0-427.el9.x86_64.img": 36000000,
        },
        "expected_grub": "grub2",
        "expected_tool": "dracut",
    },
    "rhel": {
        "entries": {"usr/lib/modules/5.14.0-362.el9.x86_64"},
        "files": {
            "boot/grub2/grub.cfg": (
                "linux /boot/vmlinuz-5.14.0-362.el9.x86_64 root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initramfs-5.14.0-362.el9.x86_64.img\n"
            ),
            "etc/default/grub": "GRUB_ENABLE_BLSCFG=true\n",
        },
        "sizes": {
            "boot/vmlinuz-5.14.0-362.el9.x86_64": 12000000,
            "boot/initramfs-5.14.0-362.el9.x86_64.img": 35000000,
        },
        "expected_grub": "grub2",
        "expected_tool": "dracut",
    },
    "fedora": {
        "entries": {"usr/lib/modules/6.10.10-200.fc40.x86_64"},
        "files": {
            "boot/grub2/grub.cfg": (
                "linux /boot/vmlinuz-6.10.10-200.fc40.x86_64 root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initramfs-6.10.10-200.fc40.x86_64.img\n"
            ),
            "etc/default/grub": "GRUB_ENABLE_BLSCFG=true\n",
            "boot/loader/entries/fedora.conf": (
                "version 6.10.10-200.fc40.x86_64\n"
                "linux /vmlinuz-6.10.10-200.fc40.x86_64\n"
                "initrd /initramfs-6.10.10-200.fc40.x86_64.img\n"
            ),
        },
        "sizes": {
            "boot/vmlinuz-6.10.10-200.fc40.x86_64": 15000000,
            "boot/initramfs-6.10.10-200.fc40.x86_64.img": 40000000,
        },
        "expected_grub": "grub2",
        "expected_tool": "dracut",
    },
    "arch": {
        "entries": {"usr/lib/modules/6.10.9-arch1-2"},
        "files": {
            "boot/grub/grub.cfg": (
                "linux /boot/vmlinuz-linux root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initramfs-linux.img\n"
            ),
        },
        "sizes": {
            "boot/vmlinuz-linux": 14000000,
            "boot/initramfs-linux.img": 18000000,
            "boot/initramfs-linux-fallback.img": 52000000,
        },
        "expected_grub": "grub",
        "expected_tool": "mkinitcpio",
    },
    "opensuse": {
        "entries": {"lib/modules/6.4.0-150600.21-default"},
        "files": {
            "boot/grub2/grub.cfg": (
                "linux /boot/vmlinuz-6.4.0-150600.21-default root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                "initrd /boot/initrd-6.4.0-150600.21-default\n"
            ),
        },
        "sizes": {
            "boot/vmlinuz-6.4.0-150600.21-default": 12000000,
            "boot/initrd-6.4.0-150600.21-default": 34000000,
        },
        "expected_grub": "grub2",
        "expected_tool": "dracut",
    },
}


class BootHealthTests(unittest.TestCase):
    """验证八大发行版引导配对、缺证处理、安全边界与审批建议。"""

    def test_all_eight_distros_clear_without_executing_commands(self):
        root_info = {"uuid": "11111111-1111-1111-1111-111111111111"}
        with (
            patch("subprocess.run", side_effect=AssertionError("禁止执行宿主机命令")),
            patch("subprocess.Popen", side_effect=AssertionError("禁止启动子进程")),
        ):
            for distro_id, sample in EIGHT_DISTRO_BOOT_SAMPLES.items():
                with self.subTest(distro=distro_id):
                    acc = pm.make_memory_accessor(
                        sample["entries"],
                        files=sample["files"],
                        sizes=sample["sizes"],
                        source=f"mem:{distro_id}",
                    )
                    res = bh.diagnose_boot_health(acc, {"id": distro_id}, root_info=root_info)
                    self.assertEqual(res["schema"], bh.SCHEMA_VERSION)
                    self.assertEqual(res["status"], "clear", msg=res["summary"])
                    self.assertEqual(res["evidence_scope"], "offline_target")
                    self.assertEqual(res["grub"]["variant"], sample["expected_grub"])
                    self.assertEqual(len(res["pairing"]["paired_kernels"]), 1)
                    self.assertFalse(res["pairing"]["orphan_initramfs"])
                    self.assertFalse(res["executed_target_programs"])
                    self.assertFalse(res["executed_host_commands"])
                    self.assertFalse(res["auto_execute"])
                    self.assertIn(sample["expected_tool"], bh.DISTRO_REPAIR_PLANS[distro_id]["initramfs_cmd"])

    def test_bls_arm64_root_evidence(self):
        version = "5.14.0-427.el9.aarch64"
        entry = "boot/loader/entries/arm64.conf"
        kernel = "vmlinuz-" + version
        initrd = "initramfs-" + version + ".img"

        def inspect(distro, options, root=None):
            files = {"boot/grub2/grub.cfg": "blscfg\n",
                     entry: f"linux /{kernel}\ninitrd /{initrd}\n{options}\n"}
            acc = pm.make_memory_accessor(
                {"usr/lib/modules/" + version}, files=files,
                sizes={"boot/" + kernel: 100, "boot/" + initrd: 200})
            return bh.diagnose_boot_health(acc, {"id": distro}, root_info=root)

        for distro in ("centos", "almalinux"):
            with self.subTest(distro=distro):
                good = inspect(distro, "options root=PARTUUID=abcd-01 ro", {"partuuid": "ABCD-01"})
                self.assertEqual(good["status"], "clear", good["summary"])
                self.assertTrue(good["grub"]["bls"]["entries"][0]["root_match"])
                bad = inspect(distro, "options root=LABEL=Root ro", {"label": "root"})
                self.assertEqual(bad["status"], "risk")
                ref, = bad["pairing"]["root_mismatches"]
                self.assertEqual((ref["file"], ref["line"]), (entry, 3))
                self.assertEqual([item["id"] for item in bad["suggestions"]], ["boot.review_bls_root"])
                self.assertTrue(bad["suggestions"][0]["approval_required"])
                self.assertFalse(bad["auto_execute"])
                for option in ("options root=UUID=abcd", "options $kernelopts", "options root=LABEL=",
                               "options root=LABEL=root root=LABEL=other",
                               "options root=LABEL=root\noptions root=LABEL=other"):
                    gap = inspect(distro, option, {"label": "root"})
                    self.assertEqual(gap["status"], "unknown", option)
                    self.assertFalse(gap["pairing"]["root_mismatches"])

    def test_grub_duplicate_or_empty_root_is_not_clear(self):
        for args in ("root=UUID=abc root=UUID=def", "root=UUID=", "root=$rootdev"):
            parsed = bh._parse_grub_cfg("linux /vmlinuz " + args, {"vmlinuz": 100}, {"uuid": "abc"})
            self.assertTrue(parsed["unresolved"])
            self.assertFalse(parsed["root_mismatches"])

    def test_grub_root_is_consistent_across_read_only_entry_points(self):
        from skills.boot import inspect
        from skills.probe_ops import _grub_references
        root = dict(uuid="abc", path="/dev/sample")
        files = {"vmlinuz": 100, "initrd": 150}
        for args, expected in (
            ("root=UUID=ABC # root=UUID=old", True),
            ('"root=UUID=abc" ro', True),
            ("root=UUID=old", False),
            ("root=UUID=old root=UUID=abc", None),
            ('root=UUID=old "root=UUID=abc"', None),
            ("root=UUID=old $kernelopts", None),
            ("root=UUID=old' ro", None),
            ("-- root=UUID=old", None),
        ):
            with self.subTest(args=args):
                text = f"linux /vmlinuz {args}\ninitrd /initrd # /absent\n"
                cfg = bh._parse_grub_cfg(text, files, root)
                self.assertIs(cfg["entries"][0].get("root_match"), expected)
                self.assertEqual(bool(cfg["root_mismatches"]), expected is False)
                probe = _grub_references(text, [root], root["path"])
                self.assertEqual(bool(probe["unverified"]), expected is None)
                self.assertEqual(bool(probe["mismatched"]), expected is False)
                result = inspect(dict(artifacts=dict(text=text, files=files, root=root,
                                                     source="fixture", config="grub.cfg")))
                self.assertEqual(result.status, {True: "clear", False: "risk", None: "unknown"}[expected])

    def test_dracut_rescue_pairs_by_full_id_without_module_directory(self):
        sample = EIGHT_DISTRO_BOOT_SAMPLES["openeuler"]
        kernel = "boot/vmlinuz-0-rescue-abcdef"
        image = "boot/initramfs-0-rescue-abcdef.img"

        def inspect(sizes):
            acc = pm.make_memory_accessor(sample["entries"], files=sample["files"], sizes=sizes)
            return bh.diagnose_boot_health(acc, {"id": "openeuler"},
                                           root_info={"uuid": "11111111-1111-1111-1111-111111111111"})

        sizes = {**sample["sizes"], kernel: 5000}
        report = inspect(sizes)
        self.assertEqual(report["status"], "clear", report["summary"])
        self.assertFalse(report["pairing"]["missing_modules"])
        self.assertEqual(len(report["pairing"]["paired_kernels"]), 2)
        self.assertEqual(inspect({**sizes, image: 0})["status"], "risk")
        del sizes[image]
        sizes["boot/initramfs-0-rescue-other.img"] = 9000
        mismatch = inspect(sizes)
        self.assertEqual(mismatch["pairing"]["missing_initramfs"][0]["key"], "0-rescue-abcdef")
        self.assertEqual(mismatch["status"], "risk")

    def test_rescue_only_does_not_confirm_normal_boot(self):
        acc = pm.make_memory_accessor({"usr/lib/modules/6.1"}, sizes={
            "boot/vmlinuz-0-rescue-a": 500, "boot/initramfs-0-rescue-a.img": 600},
            files={"boot/grub2/grub.cfg": "linux /vmlinuz-0-rescue-a\ninitrd /initramfs-0-rescue-a.img\n"})
        report = bh.diagnose_boot_health(acc, {"id": "fedora"})
        self.assertEqual(report["status"], "unknown", report["summary"])
        self.assertIn("仅发现救援内核", report["summary"])

    def test_entry_does_not_pair_different_versions_just_because_both_exist(self):
        sizes = {"boot/" + name: 40 for name in (
            "vmlinuz-6.1", "vmlinuz-6.2", "initrd.img-6.1", "initrd.img-6.2", "intel-ucode.img")}
        modules = {"usr/lib/modules/6.1", "usr/lib/modules/6.2"}
        for bls in (False, True):
            for version in ("6.1", "6.2"):
                text = f"linux /boot/vmlinuz-6.1\ninitrd /intel-ucode.img /boot/initrd.img-{version}\n"
                files = {"boot/grub/grub.cfg": "blscfg\n" if bls else text}
                if bls:
                    files["boot/loader/entries/linux.conf"] = text
                acc = pm.make_memory_accessor(modules, files=files, sizes=sizes)
                report = bh.diagnose_boot_health(acc, {"id": "debian"})
                self.assertEqual(len(report["pairing"]["paired_kernels"]), 2)
                self.assertEqual(report["status"], "clear" if version == "6.1" else "unknown")
                self.assertFalse(report["auto_execute"])
                if version == "6.2":
                    self.assertIn("版本名不一致", report["summary"])
                    self.assertIn("BLS" if bls else "GRUB L1", report["gaps"][0])
                    self.assertFalse(report["pairing"]["missing_initramfs"])

    def test_unversioned_grub_image_does_not_prove_absence_or_a_match(self):
        def scan(text, size=30):
            acc = pm.make_memory_accessor({"usr/lib/modules/6.1"}, files={"boot/grub/grub.cfg": text},
                                          sizes={"boot/vmlinuz-6.1": 20, "boot/initrd.gz": size})
            return bh.diagnose_boot_health(acc, {"id": "debian"})

        config = "linux /vmlinuz-6.1 ro\ninitrd /initrd.gz\n"
        report = scan(config)
        self.assertEqual(report["status"], "unknown")
        self.assertFalse(report["pairing"]["paired_kernels"])
        self.assertFalse(report["pairing"]["missing_initramfs"])
        self.assertTrue(any("initrd.gz" in gap for gap in report["gaps"]))
        self.assertNotIn("boot.rebuild_initramfs", [s["id"] for s in report["suggestions"]])
        for text, size in ((config, 0), (config * 2, 30), ("linux /vmlinuz-6.1", 30),
                           (config.replace("initrd /", "boot\ninitrd /"), 30),
                           (config.replace("initrd.gz", "absent"), 30)):
            self.assertTrue(scan(text, size)["pairing"]["missing_initramfs"])
        self.assertTrue(scan("blscfg\n" + config)["pairing"]["missing_initramfs"])

    def test_grub_quotes_comments_and_multiple_images(self):
        text = ("linux '/vmlinuz-6.1' ro # root=UUID=old\n"
                'initrd "/intel-ucode.img" /initrd.img-6.1 # /absent\n')
        files = {"vmlinuz-6.1": 20, "initrd.img-6.1": 30, "intel-ucode.img": 10}
        parsed = bh._parse_grub_cfg(text, files, {"uuid": "new"})
        self.assertEqual(len(parsed["entries"]), 3)
        for field in ("missing_targets", "root_mismatches", "unresolved"):
            self.assertFalse(parsed[field])
        dynamic = bh._parse_grub_cfg("linux /$kernel\ninitrd # no path", files)
        self.assertEqual(len(dynamic["unresolved"]), 2)
        limited = bh._parse_grub_cfg("initrd" + " /image" * 1000, files)
        self.assertEqual(len(limited["entries"]), bh.MAX_GRUB_ENTRIES)
        self.assertTrue(limited["unresolved"])

    def test_bls_missing_dynamic_empty_and_multiple_initrd(self):
        sample = EIGHT_DISTRO_BOOT_SAMPLES["fedora"]
        entry = "boot/loader/entries/fedora.conf"
        valid = sample["files"][entry]

        def inspect(text):
            files = {"boot/grub2/grub.cfg": "insmod blscfg\nblscfg\n"}
            if text is not None:
                files[entry] = text
            sizes = {**sample["sizes"], "boot/microcode.img": 200, "boot/empty.img": 0}
            acc = pm.make_memory_accessor(sample["entries"], files=files, sizes=sizes)
            return bh.diagnose_boot_health(acc, {"id": "fedora"})

        for text in (None, "", "linux $kernel", valid + "initrd $extra", valid + "#" * bh.MAX_BLS_BYTES):
            self.assertEqual(inspect(text)["status"], "unknown")
        self.assertEqual(inspect(valid + "initrd /microcode.img\n")["status"], "clear")
        for name in ("empty.img", "missing.img"):
            self.assertEqual(inspect(valid + "initrd /" + name)["status"], "risk")

    def test_missing_grub_config_or_bls_only_does_not_prompt_regeneration(self):
        for distro in pm.MATRIX:
            for acc in (None, pm.make_memory_accessor(set())):
                result = bh.diagnose_boot_health(acc, {"id": distro})
                self.assertEqual([s["id"] for s in result["suggestions"]], ["boot.collect_missing_evidence"])
        for grub in (None, "blscfg", "linux /absent"):
            files = {"boot/loader/entries/other.conf": "linux /other\ninitrd /missing.img"}
            if grub:
                files["boot/grub2/grub.cfg"] = grub
            report = bh.diagnose_boot_health(pm.make_memory_accessor(set(), files=files), {"id": "fedora"})
            actions = {s["id"] for s in report["suggestions"]}
            self.assertIn("boot.review_bls_files", actions)
            self.assertEqual("boot.regenerate_grub" in actions, grub == "linux /absent")
            self.assertTrue(all(s["approval_required"] and not s["auto_execute"] for s in report["suggestions"]))

    def test_armbian_keeps_base_distro_and_does_not_read_board_scripts(self):
        for distro in ("debian", "ubuntu"):
            sizes = {"etc/armbian-release": 260, "boot/armbianEnv.txt": 90, "boot/uInitrd": 0,
                     "boot/boot.scr": 85, "boot/Image": 332, "boot/vmlinuz-6.6": 300}
            files = {"boot/grub/grub.cfg": "linux /vmlinuz-absent"}
            acc = pm.make_memory_accessor(set(), files=files, sizes=sizes)
            read = acc["read_text"]
            def read_config(path):
                self.assertNotIn(path, sizes)
                return read(path)
            acc["read_text"] = read_config
            report = bh.diagnose_boot_health(acc, {"id": distro})
            self.assertEqual(report["distro_id"], distro)
            self.assertEqual(report["armbian_files"]["boot/uInitrd"], "empty")
            self.assertEqual(report["armbian_files"]["boot/Image"], "present")
            self.assertNotIn("boot/vmlinuz-6.6", report["armbian_files"])
            self.assertEqual([s["id"] for s in report["suggestions"]], ["boot.review_armbian"])
            self.assertFalse(report["suggestions"][0]["auto_execute"])
            self.assertNotIn("armbian_files", bh.diagnose_boot_health(acc, {"id": "fedora"}))
            for marker in (0, None):
                acc = pm.make_memory_accessor(set(), sizes={"etc/armbian-release": marker, "boot/Image": 65})
                self.assertNotIn("armbian_files", bh.diagnose_boot_health(acc, {"id": distro}))

    def test_raspbian_firmware_keeps_layouts_separate_and_does_not_assume_grub(self):
        sizes = {"boot/config.txt": 0, "boot/firmware/kernel8.img": 1234,
                 "boot/firmware/kernel_2712.img": 0, "boot/secret.img": 100}
        acc = pm.make_memory_accessor([], sizes=sizes)
        report = bh.diagnose_boot_health(acc, {"id": "raspbian"})
        self.assertEqual(report["raspberry_pi_files"], {
            "boot": {"config.txt": "empty"},
            "boot/firmware": {"kernel8.img": "present", "kernel_2712.img": "empty"},
        })
        self.assertEqual(report["status"], "unknown")
        self.assertFalse(report["auto_execute"])
        self.assertNotIn("boot.regenerate_grub", {s["id"] for s in report["suggestions"]})
        self.assertNotIn("raspberry_pi_files", bh.diagnose_boot_health(acc, {"id": "debian"}))

    def test_alpine_flavors_do_not_cross_match(self):
        for flavor in ("lts", "virt"):
            def inspect(image, distro="alpine"):
                acc = pm.make_memory_accessor({"lib/modules/6.12-" + flavor},
                    sizes={"boot/vmlinuz-" + flavor: 10, "boot/initramfs-" + image: 20},
                    files={"boot/grub/grub.cfg": f"linux /vmlinuz-{flavor}\ninitrd /initramfs-{image}\n"})
                return bh.diagnose_boot_health(acc, {"id": distro})

            self.assertEqual(inspect(flavor)["status"], "clear")
            mismatch = inspect("virt" if flavor == "lts" else "lts")
            self.assertEqual(mismatch["status"], "risk")
            self.assertFalse(mismatch["auto_execute"])
            self.assertFalse(inspect(flavor, "debian")["pairing"]["paired_kernels"])

    def test_grub_without_kernel_or_truncated_line_is_not_clear(self):
        sample = EIGHT_DISTRO_BOOT_SAMPLES["debian"]

        def inspect(text):
            acc = pm.make_memory_accessor(sample["entries"], files={"boot/grub/grub.cfg": text},
                                          sizes=sample["sizes"])
            return bh.diagnose_boot_health(acc, {"id": "debian"})

        for text in ("", "# linux /vmlinuz-6.1", "configfile /other/grub.cfg",
                     "initrd /initrd.img-6.1.0-25-amd64"):
            self.assertEqual(inspect(text)["status"], "unknown")
        first = "linux /vmlinuz-6.1.0-25-amd64\n"
        padding = "#" * (bh.MAX_CONFIG_BYTES - len(first) - 13)
        report = inspect(first + padding + "\nlinux /vmlinuz-6.1.0-25-amd64\n")
        self.assertEqual(report["status"], "unknown")
        self.assertFalse(report["pairing"]["missing_grub_targets"])
        self.assertEqual(len(report["grub"]["entries"]), 1)

    def test_directory_names_are_not_kernel_or_initrd_evidence(self):
        for wrong in ("vmlinuz-1", "initrd.img-1"):
            with self.subTest(wrong=wrong), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "usr/lib/modules/1").mkdir(parents=True)
                (root / "boot/grub").mkdir(parents=True)
                (root / "boot/grub/grub.cfg").write_text("linux /vmlinuz-1\ninitrd /initrd.img-1\n")
                for name in ("vmlinuz-1", "initrd.img-1"):
                    path = root / "boot" / name
                    if name == wrong:
                        path.mkdir()
                    else:
                        path.write_bytes(b"sample")
                res = bh.diagnose_boot_health(pm.make_dir_accessor(root), {"id": "ubuntu"})
                self.assertEqual(res["status"], "unknown")
                for field in ("paired_kernels", "missing_initramfs", "missing_grub_targets", "orphan_initramfs"):
                    self.assertFalse(res["pairing"][field])

    def test_incomplete_listing_never_proves_missing_grub_or_bls_files(self):
        files = {"boot/grub/grub.cfg": "linux /vmlinuz-1\ninitrd /initrd.img-1\n",
                 "boot/loader/entries/a.conf": "linux /vmlinuz-1\ninitrd /initrd.img-1\n",
                 "boot/vmlinuz-1": "kernel", "boot/initrd.img-1": "image"}
        def check(acc):
            report = bh.diagnose_boot_health(acc, {"id": "ubuntu"})
            self.assertEqual(report["status"], "unknown")
            for key in ("missing_grub_targets", "missing_initramfs", "missing_modules"):
                self.assertFalse(report["pairing"][key])
            self.assertNotIn("boot.regenerate_grub", {s["id"] for s in report["suggestions"]})

        with tempfile.TemporaryDirectory() as tmp:
            for name, body in files.items():
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
            self.assertEqual(len(pm.make_dir_accessor(tmp, max_entries=4)["list_dir"]("boot")), 4)
            check(pm.make_dir_accessor(tmp, max_entries=3))
        check(pm.make_memory_accessor({f"boot/extra{i}" for i in range(pm.MAX_LIST_ENTRIES)}, files=files))
        acc = pm.make_memory_accessor(set(), files=files)
        original = acc["list_dir"]
        acc["list_dir"] = lambda name: (iter(str(i) for i in range(bh.MAX_DIR_ENTRIES + 1))
                                          if name == "boot" else original(name))
        check(acc)

    def test_missing_evidence_reports_unknown_not_clear(self):
        # 1. 无访问器
        none_res = bh.diagnose_boot_health(None, {"id": "ubuntu"})
        self.assertEqual(none_res["status"], "unknown")
        self.assertEqual(none_res["evidence_scope"], "none")
        self.assertTrue(none_res["gaps"])
        self.assertTrue(all(s["approval_required"] and not s["auto_execute"] for s in none_res["suggestions"]))

        # 2. 缺少 boot/ 与 grub.cfg 与 modules
        empty_acc = pm.make_memory_accessor({"etc/hostname"}, source="mem:empty")
        empty_res = bh.diagnose_boot_health(empty_acc, {"id": "fedora"})
        self.assertEqual(empty_res["status"], "unknown")
        self.assertGreaterEqual(len(empty_res["gaps"]), 2)

        # 3. GRUB 含动态变量引用时应标记为 unknown/gaps，而非误判丢失
        dyn_acc = pm.make_memory_accessor(
            {"usr/lib/modules/6.8.0-45-generic"},
            files={"boot/grub/grub.cfg": "linux ${kernel_path} root=${root_dev}\n"},
            sizes={
                "boot/vmlinuz-6.8.0-45-generic": 1000,
                "boot/initrd.img-6.8.0-45-generic": 2000,
            },
            source="mem:dyn",
        )
        dyn_res = bh.diagnose_boot_health(dyn_acc, {"id": "ubuntu"})
        self.assertEqual(dyn_res["status"], "unknown")
        self.assertTrue(dyn_res["grub"]["unresolved"])
        self.assertFalse(dyn_res["pairing"]["missing_grub_targets"])

    def test_detects_missing_initramfs_empty_media_and_root_mismatch(self):
        acc = pm.make_memory_accessor(
            {"usr/lib/modules/6.6.0-1.oe2403.x86_64"},
            files={
                "boot/grub2/grub.cfg": (
                    "linux /boot/vmlinuz-6.6.0-1.oe2403.x86_64 root=UUID=deadbeef-0000-0000-0000-000000000000 ro\n"
                    "initrd /boot/initramfs-missing.img\n"
                ),
            },
            sizes={
                "boot/vmlinuz-6.6.0-1.oe2403.x86_64": 0,
            },
            source="mem:broken-oe",
        )
        res = bh.diagnose_boot_health(
            acc,
            {"id": "openeuler"},
            root_info={"uuid": "11111111-1111-1111-1111-111111111111"},
        )
        self.assertEqual(res["status"], "risk")
        self.assertEqual(len(res["pairing"]["missing_initramfs"]), 1)
        self.assertEqual(len(res["pairing"]["empty_media"]), 1)
        self.assertEqual(len(res["pairing"]["missing_grub_targets"]), 1)
        self.assertEqual(len(res["pairing"]["root_mismatches"]), 1)
        ids = {s["id"] for s in res["suggestions"]}
        self.assertIn("boot.rebuild_initramfs", ids)
        self.assertIn("boot.regenerate_grub", ids)
        for sug in res["suggestions"]:
            self.assertTrue(sug["approval_required"])
            self.assertFalse(sug["auto_execute"])
        self.assertIn("dracut", next(s["command_hint"] for s in res["suggestions"] if s["id"] == "boot.rebuild_initramfs"))

    def test_detects_missing_modules_and_orphan_initramfs(self):
        acc = pm.make_memory_accessor(
            {"usr/lib/modules/6.8.0-10-generic"},
            files={
                "boot/grub/grub.cfg": (
                    "linux /boot/vmlinuz-6.8.0-45-generic root=UUID=11111111-1111-1111-1111-111111111111 ro\n"
                    "initrd /boot/initrd.img-6.8.0-45-generic\n"
                ),
            },
            sizes={
                "boot/vmlinuz-6.8.0-45-generic": 12000,
                "boot/initrd.img-6.8.0-45-generic": 24000,
                "boot/initrd.img-6.8.0-10-generic": 20000,
            },
            source="mem:orphan",
        )
        res = bh.diagnose_boot_health(acc, {"id": "ubuntu"})
        self.assertEqual(res["status"], "risk")
        self.assertEqual(res["pairing"]["missing_modules"], ["6.8.0-45-generic"])
        self.assertEqual(len(res["pairing"]["orphan_initramfs"]), 1)
        ids = {s["id"] for s in res["suggestions"]}
        self.assertIn("boot.verify_kernel_modules", ids)
        self.assertIn("boot.review_orphan_initramfs", ids)

    def test_dir_accessor_blocks_symlinks_and_parent_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            boot_dir = root / "boot"
            grub_dir = boot_dir / "grub"
            grub_dir.mkdir(parents=True)
            (root / "usr" / "lib" / "modules" / "6.8.0-1-generic").mkdir(parents=True)
            (boot_dir / "vmlinuz-6.8.0-1-generic").write_bytes(b"kernel")
            (boot_dir / "initrd.img-6.8.0-1-generic").write_bytes(b"initrd")
            (grub_dir / "grub.cfg").write_text(
                "linux /boot/vmlinuz-6.8.0-1-generic\ninitrd /boot/initrd.img-6.8.0-1-generic\n",
                encoding="utf-8",
            )
            acc = pm.make_dir_accessor(root)
            self.assertIsNone(acc["list_dir"]("../outside"))
            res = bh.diagnose_boot_health(acc, {"id": "ubuntu"})
            self.assertEqual(res["status"], "clear")

            # 若平台支持创建符号链接，确认 list_dir/read_text 忽略或拒绝链接文件。
            link = boot_dir / "vmlinuz-6.8.0-link"
            try:
                os.symlink(boot_dir / "vmlinuz-6.8.0-1-generic", link)
            except OSError:
                return
            self.assertNotIn("vmlinuz-6.8.0-link", acc["list_dir"]("boot"))
            self.assertIsNone(acc["file_size"]("boot/vmlinuz-6.8.0-link"))


class ExtlinuxTests(unittest.TestCase):
    def test_extlinux_keeps_labels_separate_and_never_rebuilds_grub(self):
        files = {"boot/extlinux/extlinux.conf": (
            "default l0\nmenu title U-Boot menu\nprompt 0\ntimeout 50\n"
            "label l0\n menu label Debian\n linux /boot/vmlinuz-6.1\n initrd /boot/initrd.img-6.1\n"
            " append root=SECRET\nlabel l0r\n kernel /vmlinuz-6.2\n initrd /initrd.img-6.1\n"),
            "boot/grub/grub.cfg": "linux /vmlinuz-6.1\ninitrd /initrd.img-6.1\n"}
        sizes = {"boot/" + name: 41 for name in ("vmlinuz-6.1", "vmlinuz-6.2", "initrd.img-6.1", "initrd.img-6.2")}
        acc = pm.make_memory_accessor({"lib/modules/6.1", "lib/modules/6.2"}, files=files, sizes=sizes)
        report = bh.diagnose_boot_health(acc, {"id": "debian"})
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["extlinux"]["status"], "review")
        first, second = report["extlinux"]["entries"]
        self.assertEqual((first["line"], first["declared_default"], first["pairing"]), (5, True, "same_version"))
        self.assertEqual((second["line"], second["declared_default"], second["pairing"]), (10, False, "version_mismatch"))
        self.assertNotIn("SECRET", str(report))
        self.assertEqual([s["id"] for s in report["suggestions"]], ["boot.review_extlinux"])
        self.assertFalse(report["suggestions"][0]["auto_execute"])

    def test_extlinux_does_not_follow_dynamic_or_ambiguous_entries(self):
        def inspect(text):
            acc = pm.make_memory_accessor(set(), files={"boot/extlinux/extlinux.conf": text},
                                          sizes={"boot/vmlinuz-6.1": 61, "boot/initrd.img-6.1": 30, "boot/Image": 0})
            return bh._scan_extlinux(acc)
        line = "LABEL primary\nLINUX /vmlinuz-6.1\nINITRD /initrd.img-6.1\n"
        self.assertEqual(inspect(line)["status"], "same_version")
        self.assertEqual(inspect(line.replace("vmlinuz-6.1", "Image"))["status"], "review")
        for path in ("../private", "/boot/../private", "/$kernel", "/missing", "/.", "//vmlinuz-6.1"):
            self.assertEqual(inspect(line.replace("/vmlinuz-6.1", path))["entries"][0]["kernel"], "unconfirmed")
        for text in ("", line * 2, "default absent\n" + line, "INCLUDE private\n" + line,
                     line + "kernel /Image", line + "\x00", line + "#" * 32768,
                     "".join("label l%d\n" % n for n in range(33))):
            self.assertEqual(inspect(text), {"status": "unconfirmed", "entries": []})


if __name__ == "__main__":
    unittest.main()
