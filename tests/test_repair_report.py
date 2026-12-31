import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import test_fstab_cycle as lab

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
from repair_report import FILES, MANIFEST, STAGES, compare


class Compare(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "私有 case"
        self.case = "a" * 32
        self.generate()

    def generate(self):
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        raw = (f"UUID=C707-7421 /boot/efi vfat ro 0 2\n# syst-case {self.case} efi\n").encode()
        fixture.evidence(efi=True, custom=raw)
        for stage in STAGES:
            p = self.root / (stage + ".log")
            header = f"SYSTCASE {self.case} efi {stage}\nprivate-content\n"
            p.write_bytes(header.encode() + p.read_bytes())
        self.seal()

    def seal(self):
        lines = [hashlib.sha256((self.root / name).read_bytes()).hexdigest() + "  " + name for name in FILES]
        (self.root / MANIFEST).write_bytes(("\n".join(lines) + "\n").encode())

    def cli(self, *flags, code=0):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(SRC), "--lang", "ascii",
             "repair-report", "compare", str(self.root), *flags], cwd=self.root,
            env=dict(os.environ, XDG_CONFIG_HOME=str(self.root)), timeout=20, capture_output=True)
        self.assertEqual(result.returncode, code, result.stderr)
        text = result.stdout.decode("ascii")
        for private in (self.case, "private-content", "C707", str(self.root), "Traceback"):
            self.assertNotIn(private, text + result.stderr.decode("utf8"))
        return text

    def test_handoff_verifies_the_directory_and_omits_the_identifier(self):
        import review
        doc = review.summarize(self.root, cycle=True)
        self.assertEqual(doc["cycle"]["status"], "verified")
        self.assertNotIn(self.case, review.html(doc))
        self.assertNotIn("private-content", str(doc))
        (self.root / "fix.log").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            review.summarize(self.root, cycle=True)

    def test_cli_verified_read_only(self):
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        report = json.loads(self.cli("--json"))
        self.assertTrue(report["recovered"] and report["rollback_consistent"])
        self.assertEqual(report["status"], "verified")
        self.assertTrue(report["read_only"])
        self.assertFalse(report["authorized"])
        self.assertIn("mount failed", self.cli())
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_refuse_mixed_cases_even_with_updated_checksums(self):
        path = self.root / "restored.log"
        path.write_bytes(path.read_bytes().replace(b"a" * 32, b"b" * 32))
        self.seal()
        report = json.loads(self.cli("--json", code=1))
        self.assertEqual(report["status"], "rejected")
        self.assertIsNone(report["rollback_consistent"])

    def test_tampering_and_stage_swaps(self):
        self.assertEqual(compare(self.root, "arm64-efi")["status"], "rejected")
        for name in ("original.bak", "audit.jsonl", "fixed.log"):
            self.generate()
            (self.root / name).write_bytes(b"bad")
            self.assertEqual(compare(self.root)["status"], "rejected")
            self.seal()
            expected = "inconclusive" if name == "fixed.log" else "rejected"
            self.assertEqual(compare(self.root)["status"], expected)
        self.generate()
        (self.root / "restored.log").write_bytes((self.root / "baseline.log").read_bytes())
        self.seal()
        self.assertEqual(compare(self.root)["status"], "rejected")

    def test_legacy_missing_and_partial(self):
        (self.root / "back.log").unlink()
        self.assertEqual(compare(self.root)["status"], "inconclusive")
        (self.root / MANIFEST).unlink()
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        fixture.evidence(efi=True)
        report = compare(self.root, "efi")
        self.assertEqual(report["stages"]["fixed"], "mounted")
        self.assertIsNone(report["recovered"])
        self.assertFalse(report["bound"])
        self.generate()
        (self.root / "fixed.log").write_bytes((self.root / "fixed.log").read_bytes()[:-12])
        self.seal()
        self.assertEqual(compare(self.root)["status"], "inconclusive")

    def test_riscv_cycle_requires_guest_markers_including_rescue(self):
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        row = "UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro 0 2\n"
        fixture.evidence(custom=(row + f"# syst-case {self.case} riscv64\n").encode())
        for stage in STAGES:
            path = self.root / (stage + ".log")
            header = f"SYSTCASE {self.case} riscv64 {stage}\n"
            path.write_bytes((header + path.read_text().replace("SYST-INIT", "SYST-INIT\nSYST-RISCV64")).encode())
        self.seal()
        report = json.loads(self.cli("--json"))
        self.assertEqual(report["architecture"], "riscv64")
        self.assertEqual(report["status"], "verified")
        for stage in STAGES:
            path = self.root / (stage + ".log")
            raw = path.read_bytes()
            path.write_bytes(raw.replace(b"SYST-RISCV64", b"SYST-ARM64"))
            self.seal()
            self.assertEqual(compare(self.root)["status"], "inconclusive")
            path.write_bytes(raw)

    def test_riscv_systemd_needs_login_arch_and_mount_on_correct_console(self):
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        profile = "riscv64-debian"
        row = "UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro 0 2\n"
        fixture.evidence(custom=(row + f"# syst-case {self.case} {profile}\n").encode())
        for stage in STAGES:
            path = self.root / (stage + ".log")
            head = f"SYSTCASE {self.case} {profile} {stage}\nSYST-INIT\nSYST-RISCV64\n"
            if stage in ("fix", "back"):
                body = path.read_text().split("SYST-INIT\n", 1)[1]
            else:
                body = "Welcome to Debian GNU/Linux 13 (trixie)!\n"
                if stage == "fixed":
                    body += ("/boot 22222222-2222-4222-8222-222222222222 ext4\n"
                             "Debian GNU/Linux 13 syst-lab ttyS0\nsyst-lab login: \n")
                else:
                    body += ("Timed out waiting for device dev-d…333333-3333-4333-8333-333333333333.\n"
                             "Dependency failed for boot.mount - /boot.\n")
                body += "reboot: Power down\n"
            path.write_bytes((head + body).encode())
        self.seal()
        result = json.loads(self.cli("--json"))
        self.assertEqual((result["architecture"], result["status"]), ("riscv64", "verified"))
        for stage, token in (("baseline", b"boot.mount"), ("fix", b"SYST-RISCV64"),
                             ("fixed", b"ttyS0"), ("fixed", b"login:"), ("fixed", b"ext4"),
                             ("back", b"SYST-APPLIED"), ("restored", b"8333-333333333333")):
            path = self.root / (stage + ".log")
            raw = path.read_bytes()
            path.write_bytes(raw.replace(token, b"invalid"))
            self.seal()
            with self.subTest(stage=stage, token=token):
                self.assertEqual(compare(self.root)["status"], "inconclusive")
            path.write_bytes(raw)

    def test_opensbi_requires_partition_menu_image_and_initrd(self):
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        profile = "riscv64-uboot"
        row = "UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro 0 2\n"
        fixture.evidence(custom=(row + f"# syst-case {self.case} {profile}\n").encode())
        boot = ("OpenSBI v1.6\nU-Boot 2025.01-3+deb13u1 (demo)\nScanning virtio 0:2...\n"
                "Found /extlinux/extlinux.conf\nRetrieving file: /extlinux/extlinux.conf\n"
                "Retrieving file: /vmlinux-6.12.117+deb13-riscv64\n"
                "Retrieving file: /initrd.img-6.12.117+deb13-riscv64\n"
                "append: console=ttyS0 panic=-1 quiet stage=boot syst_extlinux\nStarting kernel ...\n")
        for stage in STAGES:
            path = self.root / (stage + ".log")
            head = f"SYSTCASE {self.case} {profile} {stage}\n"
            marker = "SYST-INIT\nSYST-RISCV64"
            if stage not in ("fix", "back"):
                head += boot
                marker += "\nSYST-EXTLINUX"
            path.write_bytes((head + path.read_text().replace("SYST-INIT", marker)).encode())
        self.seal()
        self.assertEqual(json.loads(self.cli("--json"))["architecture"], "riscv64")
        self.assertIn("U-Boot / extlinux", self.cli())
        path = self.root / "fixed.log"
        raw = path.read_bytes()
        for old, new in ((b"OpenSBI", b""), (b"0:2...", b"0:1..."), (b"vmlinux", b"vmlinuz"),
                         (b"initrd.img-6.12", b"initrd.img-6.11"), (b"ttyS0", b"ttyAMA0"),
                         (b"Found /extlinux", b"Found /other"), (b"append:", b"Retrieving file: extra\nappend:"),
                         (b"SYST-RISCV64", b"SYST-ARM64")):
            path.write_bytes(raw.replace(old, new))
            self.seal()
            self.assertEqual(compare(self.root)["status"], "inconclusive")

    def test_uboot_profile_needs_ordered_disk_loading_and_matching_versions(self):
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        row = "UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro 0 2\n"
        fixture.evidence(custom=(row + f"# syst-case {self.case} arm64-uboot\n").encode())
        boot = ("U-Boot 2025.01-3+deb13u1 (demo)\n"
                "  1  extlinux     ready   virtio       2  virtio-blk#32.bootdev.par /extlinux/extlinux.conf\n"
                "** Booting bootflow 'virtio-blk#32.bootdev.part_2' with extlinux\n"
                "Retrieving file: /vmlinuz-6.12.117+deb13-arm64\n"
                "Retrieving file: /initrd.img-6.12.117+deb13-arm64\n"
                "append: console=ttyAMA0 panic=-1 quiet stage=boot syst_extlinux\n"
                "Starting kernel ...\n")
        for stage in STAGES:
            path = self.root / (stage + ".log")
            head = f"SYSTCASE {self.case} arm64-uboot {stage}\n"
            marker = "SYST-INIT\nSYST-ARM64"
            if stage not in ("fix", "back"):
                head += boot
                marker += "\nSYST-EXTLINUX"
            path.write_bytes((head + path.read_text().replace("SYST-INIT", marker)).encode())
        self.seal()
        self.assertIn("U-Boot / extlinux", self.cli())
        path = self.root / "fixed.log"
        raw = path.read_bytes()
        for source, replacement in ((b"part_2", b"part_1"), (b"initrd.img-6.12", b"initrd.img-6.11"),
                                    (b"SYST-EXTLINUX\n", b""), (b"U-Boot", b"Other"),
                                    (b"Starting kernel ...", b""), (b"append:", b"Retrieving file: extra\nappend:")):
            path.write_bytes(raw.replace(source, replacement))
            self.seal()
            result = compare(self.root)
            self.assertEqual(result["status"], "inconclusive")
            self.assertIsNone(result["recovered"])

    def test_parent_failure_masks_the_injected_esp_fault(self):
        profile = "arm64-debian-split-efi"
        fixture = lab.CycleEvidence()
        fixture.root = self.root
        uuid = "22222222-2222-4222-8222-222222222222"
        fixture.evidence(efi=True, custom=(f"UUID={uuid} /boot ext4 ro 0 0\n"
                                          "UUID=C707-7421 /boot/efi vfat ro 0 0\n"
                                          f"# syst-case {self.case} {profile}\n").encode())
        for stage in STAGES:
            prefix = f"SYSTCASE {self.case} {profile} {stage}\nSYST-INIT\nSYST-ARM64\n"
            if stage in ("fix", "back"):
                body = "SYST-PREVIEW-UNCHANGED\nSYST-APPLIED\nSYST-CLEAN\n"
            else:
                prefix += "SYST-UEFI\nWelcome to Debian GNU/Linux 13 (trixie)!\n"
                body = ("[  OK  ] Mounted boot.mount - /boot.\n"
                        "[ TIME ] Timed out waiting for device dev-d…vice - /dev/disk/by-uuid/C707-7421.\n"
                        "[DEPEND] Dependency failed for boot-efi.mount - /boot/efi.\n")
                if stage == "fixed":
                    body = (f"/boot {uuid} ext4\n/boot/efi C707-7420 vfat\n"
                            "Debian GNU/Linux 13 syst-lab ttyAMA0\nsyst-lab login:\n")
            (self.root / (stage + ".log")).write_bytes((prefix + body + "reboot: Power down\n").encode())
        self.seal()
        self.assertEqual(compare(self.root)["status"], "verified")
        log = self.root / "restored.log"
        failure = b"[\x1b[31mDEPEND\x1b[0m] Dependency failed for boot.mount - /boot."
        log.write_bytes(log.read_bytes().replace(b"[  OK  ] Mounted boot.mount - /boot.", failure))
        self.seal()
        result = compare(self.root)
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["stages"]["restored"], "parent_dependency_seen")
        self.assertIsNone(result["rollback_consistent"])

    def test_observed_failure_is_not_missing_evidence(self):
        for dest, src, flag in (("fixed", "baseline", "recovered"), ("restored", "fixed", "rollback_consistent")):
            self.generate()
            data = (self.root / (src + ".log")).read_bytes().replace(src.encode(), dest.encode(), 1)
            (self.root / (dest + ".log")).write_bytes(data)
            self.seal()
            report = compare(self.root)
            self.assertEqual(report["status"], "failed")
            self.assertIs(report[flag], False)

    def test_limits_and_manifest_paths(self):
        (self.root / MANIFEST).write_text("a" * 64 + "  ../private\n")
        self.assertEqual(compare(self.root)["status"], "rejected")
        self.seal()
        (self.root / "fixed.log").write_bytes(b"x" * 131073)
        self.assertEqual(compare(self.root)["status"], "inconclusive")

    @unittest.skipUnless(os.name == "posix", "POSIX links")
    def test_no_links_or_pipes(self):
        path = self.root / "fixed.log"
        copy = self.root / "other"
        path.rename(copy)
        for create in (lambda: path.symlink_to(copy), lambda: os.link(copy, path), lambda: os.mkfifo(path)):
            create()
            self.assertEqual(compare(self.root)["status"], "inconclusive")
            path.unlink()
