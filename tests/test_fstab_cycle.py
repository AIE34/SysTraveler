"""Negative controls for the optional VM lab, without launching a VM."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))
from check_fstab_cycle import check


class CycleEvidence(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.evidence()

    def evidence(self, efi=False, *, custom=None):
        root = self.root
        (root / "bootroot/etc").mkdir(parents=True, exist_ok=True)
        bad = "C707-7421" if efi else "33333333-3333-4333-8333-333333333333"
        mount = "/boot/efi vfat" if efi else "/boot ext4"
        raw = custom or f"UUID={bad} {mount} ro 0 2\n".encode()
        fixed = raw.replace(b"7421", b"7420") if efi else raw.replace(b"3", b"2")
        for name in ("bootroot/etc/fstab", "restored.fstab", "original.bak"):
            (root / name).write_bytes(raw)
        (root / "fixed.fstab").write_bytes(fixed)
        old, new = (hashlib.sha256(data).hexdigest() for data in (raw, fixed))
        with (root / "audit.jsonl").open("w") as audit:
            for action, before, after in (("repair", old, new), ("rollback", new, old)):
                for suffix in ("-begin", ""):
                    print(json.dumps(dict(action=action + suffix, before=before, after=after)), file=audit)
        for stage in ("baseline", "fix", "fixed", "back", "restored"):
            if stage in ("fix", "back"):
                body = "SYST-PREVIEW-UNCHANGED\nSYST-APPLIED\nSYST-CLEAN"
            elif stage == "fixed":
                body = "SYST-TARGET-INIT\nSYST-TARGET-MOUNTED"
            else:
                body = f"SYST-TARGET-INIT\nmount: {mount.split()[0]}: can't find UUID={bad}.\nSYST-TARGET-FAILED"
            if efi:
                body = body.replace("SYST-TARGET-INIT", "SYST-TARGET-INIT\nSYST-UEFI")
            (root / (stage + ".log")).write_text(f"SYST-INIT\n{body}\nreboot: Power down\n")

    def test_consistent_audit_cannot_validate_a_wrong_fstab_target(self):
        row = b"UUID=C707-7421 /boot/efi vfat ro 0 2\n"
        for wrong in (b"#" + row, row.replace(b"/boot/efi", b"/data"),
                      row.replace(b"vfat", b"ext4"), row + b"LABEL=other /boot/efi vfat ro 0 2\n"):
            self.evidence(efi=True, custom=wrong)
            with self.assertRaisesRegex(ValueError, "unexpected fstab diff"):
                check(self.root, "efi")

    def test_failure_must_identify_the_expected_mount_and_only_on_failure(self):
        self.evidence(efi=True)
        error = b"mount: /boot/efi: can't find UUID=C707-7421."
        for stage in ("baseline", "restored", "fixed"):
            path = self.root / (stage + ".log")
            raw = path.read_bytes()
            if stage == "fixed":
                path.write_bytes(error + b"\n" + raw)
            else:
                path.write_bytes(raw.replace(error, error.replace(b"/boot/efi", b"/data")))
            with self.assertRaisesRegex(ValueError, "inconsistent missing UUID"):
                check(self.root, "efi")
            path.write_bytes(raw)

    def test_cycle(self):
        check(self.root)

    def test_debian_requires_getty_findmnt_and_mount_failure(self):
        prefix = "SYST-INIT\nWelcome to Debian GNU/Linux 13 (trixie)!\n"
        failure = ("Timed out waiting for device dev-d…333333-3333-4333-8333-333333333333.\n"
                   "Dependency failed for \x1b[0;1;39mboot.mount\x1b[0m - /boot.\n")
        passed = "/boot 22222222-2222-4222-8222-222222222222 ext4\nDebian GNU/Linux 13 syst-lab ttyS0\nsyst-lab login: \n"
        for stage in ("baseline", "fixed", "restored"):
            body = passed if stage == "fixed" else failure
            (self.root / (stage + ".log")).write_text(prefix + body + "reboot: Power down\n")
        check(self.root, "debian")
        for stage, token in (("baseline", "boot.mount"), ("fixed", "login:"),
                             ("fixed", "ext4"), ("restored", "Timed out waiting for device"),
                             ("baseline", "8333-333333333333"), ("fixed", "syst-lab")):
            with self.subTest(stage=stage, token=token):
                path = self.root / (stage + ".log")
                original = path.read_bytes()
                path.write_bytes(original.replace(token.encode(), b"invalid"))
                with self.assertRaises(ValueError):
                    check(self.root, "debian")
                path.write_bytes(original)

        with self.assertRaises(ValueError):
            check(self.root, "arm64-debian")
        logs = list(self.root.glob("*.log"))
        for path in logs:
            path.write_bytes(path.read_bytes().replace(b"SYST-INIT", b"SYST-INIT\nSYST-ARM64"))
        with self.assertRaisesRegex(ValueError, "wrong serial"):
            check(self.root, "arm64-debian")
        fixed = self.root / "fixed.log"
        fixed.write_bytes(fixed.read_bytes().replace(b"ttyS0", b"ttyAMA0"))
        check(self.root, "arm64-debian")
        for path in logs:
            original = path.read_bytes()
            path.write_bytes(original.replace(b"SYST-ARM64\n", b""))
            with self.assertRaises(ValueError):
                check(self.root, "arm64-debian")
            path.write_bytes(original)
        for path in logs:
            path.write_bytes(path.read_bytes().replace(b"SYST-ARM64\n", b""))

        fixed.write_bytes(fixed.read_bytes().replace(b"ttyAMA0", b"ttyS0"))
        fixed.write_text(fixed.read_text().replace("syst-lab login:", "[FAILED] dbus.service\nsyst-lab login:"))
        with self.assertRaises(ValueError):
            check(self.root, "debian")

    def test_parent_uuid_failure_requires_valid_esp_and_both_fixed_mounts(self):
        profile = "debian-parent-efi"
        raw = (b"UUID=33333333-3333-4333-8333-333333333333 /boot ext4 ro 0 0\n"
               b"UUID=C707-7420 /boot/efi vfat ro 0 0\n")
        prefix = "SYST-INIT\nSYST-UEFI\nWelcome to Debian GNU/Linux 13 (trixie)!\n"
        failure = ("Timed out waiting for device dev-d…333333-3333-4333-8333-333333333333.\n"
                   "Dependency failed for boot.mount - /boot.\n"
                   "Dependency failed for boot-efi.mount - /boot/efi.\n")
        passed = ("/boot/efi C707-7420 vfat\n/boot 22222222-2222-4222-8222-222222222222 ext4\n"
                  "Debian GNU/Linux 13 syst-lab ttyS0\nsyst-lab login: \n")
        self.evidence(custom=raw.replace(b"7420", b"7421"))
        with self.assertRaisesRegex(ValueError, "unexpected ESP"):
            check(self.root, profile)
        self.evidence(custom=raw)
        for stage in ("baseline", "fixed", "restored"):
            body = passed if stage == "fixed" else failure
            (self.root / (stage + ".log")).write_text(prefix + body + "reboot: Power down\n")
        check(self.root, profile)
        for stage, bad in (("baseline", "boot.mount"), ("restored", "boot-efi.mount"),
                           ("fixed", "C707-7420"),
                           ("fixed", "22222222"), ("restored", "33333333")):
            log = self.root / (stage + ".log")
            original = log.read_text()
            log.write_text(original.replace(bad, "other"))
            with self.assertRaises(ValueError):
                check(self.root, profile)
            log.write_text(original)

        arm = "arm64-" + profile
        for stage in ("baseline", "fix", "fixed", "back", "restored"):
            log = self.root / (stage + ".log")
            log.write_text(log.read_text().replace("SYST-INIT", "SYST-INIT\nSYST-ARM64"))
        with self.assertRaisesRegex(ValueError, "wrong serial"):
            check(self.root, arm)
        fixed = self.root / "fixed.log"
        fixed.write_text(fixed.read_text().replace("ttyS0", "ttyAMA0"))
        check(self.root, arm)
        back = self.root / "back.log"
        back.write_text(back.read_text().replace("SYST-ARM64\n", ""))
        with self.assertRaises(ValueError):
            check(self.root, arm)

    def test_split_efi_needs_both_mounts_and_matching_config(self):
        self.evidence(efi=True)
        prefix = "SYST-INIT\nSYST-UEFI\nWelcome to Debian GNU/Linux 13 (trixie)!\n"
        failure = ("[  OK  ] Mounted boot.mount - /boot.\n"
                   "Timed out waiting for device dev-d…vice - /dev/disk/by-uuid/C707-7421.\n"
                   "Dependency failed for boot-efi.mount - /boot/efi.\n")
        uuid = "22222222-2222-4222-8222-222222222222"
        boot = f"/boot {uuid} ext4\n"
        esp = "/boot/efi C707-7420 vfat\n"
        passed = boot + esp + "Debian GNU/Linux 13 syst-lab ttyS0\nsyst-lab login: \n"
        with self.assertRaisesRegex(ValueError, "separate /boot"):
            check(self.root, "debian-split-efi")
        self.evidence(efi=True, custom=(f"UUID={uuid} /boot ext4 ro 0 0\n"
                                        "UUID=C707-7421 /boot/efi vfat ro 0 0\n").encode())
        for stage in ("baseline", "fixed", "restored"):
            body = passed if stage == "fixed" else failure
            (self.root / (stage + ".log")).write_text(prefix + body + "reboot: Power down\n")
        check(self.root, "debian-split-efi")
        for stage in ("baseline", "restored"):
            path = self.root / (stage + ".log")
            original = path.read_text()
            path.write_text(original.replace("Mounted boot.mount", "Mounting boot.mount"))
            with self.assertRaisesRegex(ValueError, "parent mount"):
                check(self.root, "debian-split-efi")
            path.write_text(original)
        path = self.root / "fixed.log"
        raw = path.read_text()
        for missing in (boot, esp, "ttyS0", "SYST-UEFI"):
            path.write_text(raw.replace(missing, ""))
            with self.assertRaises(ValueError):
                check(self.root, "debian-split-efi")

        path.write_text(raw)
        arm = "arm64-debian-split-efi"
        for log in self.root.glob("*.log"):
            log.write_text(log.read_text().replace("SYST-INIT", "SYST-INIT\nSYST-ARM64"))
        with self.assertRaisesRegex(ValueError, "wrong serial"):
            check(self.root, arm)
        path.write_text(path.read_text().replace("ttyS0", "ttyAMA0"))
        check(self.root, arm)
        for log in self.root.glob("*.log"):
            original = log.read_text()
            log.write_text(original.replace("SYST-ARM64\n", ""))
            with self.assertRaises(ValueError):
                check(self.root, arm)
            log.write_text(original)

    def test_debian_efi_requires_firmware_getty_and_expected_volume(self):
        self.evidence(efi=True)
        prefix = "SYST-INIT\nSYST-UEFI\nWelcome to Debian GNU/Linux 13 (trixie)!\n"
        failure = ("Timed out waiting for device dev-d…vice - /dev/disk/by-uuid/C707-7421.\n"
                   "Dependency failed for boot-efi.mount - /boot/efi.\n")
        passed = "/boot/efi C707-7420 vfat\nDebian GNU/Linux 13 syst-lab ttyS0\nsyst-lab login: \n"
        for stage in ("baseline", "fixed", "restored"):
            body = passed if stage == "fixed" else failure
            (self.root / (stage + ".log")).write_text(prefix + body + "reboot: Power down\n")
        check(self.root, "debian-efi")
        for stage, token in (("baseline", "SYST-UEFI"), ("restored", "C707-7421"),
                             ("baseline", "/dev/disk/by-uuid/"),
                             ("fixed", "vfat"), ("fixed", "C707-7420"), ("fixed", "login:"),
                             ("fixed", "SYST-UEFI"), ("restored", "boot-efi.mount")):
            with self.subTest(stage=stage, token=token):
                path = self.root / (stage + ".log")
                original = path.read_bytes()
                path.write_bytes(original.replace(token.encode(), b"invalid"))
                with self.assertRaises(ValueError):
                    check(self.root, "debian-efi")
                path.write_bytes(original)

        logs = list(self.root.glob("*.log"))
        for path in logs:
            path.write_bytes(path.read_bytes().replace(b"SYST-INIT", b"SYST-INIT\nSYST-ARM64"))
        with self.assertRaisesRegex(ValueError, "wrong serial"):
            check(self.root, "arm64-debian-efi")
        fixed = self.root / "fixed.log"
        fixed.write_bytes(fixed.read_bytes().replace(b"ttyS0", b"ttyAMA0"))
        check(self.root, "arm64-debian-efi")
        for path in logs:
            for token in (b"SYST-ARM64", b"SYST-UEFI"):
                original = path.read_bytes()
                if token not in original:
                    continue
                with self.subTest(stage=path.name, token=token):
                    path.write_bytes(original.replace(token, b"missing"))
                    with self.assertRaises(ValueError):
                        check(self.root, "arm64-debian-efi")
                    path.write_bytes(original)

    def test_arm64_requires_guest_architecture_at_every_stage(self):
        logs = list(self.root.glob("*.log"))
        self.assertEqual(len(logs), 5)
        for path in logs:
            path.write_bytes(path.read_bytes().replace(b"SYST-INIT", b"SYST-INIT\nSYST-ARM64"))
        check(self.root, "arm64")
        for path in logs:
            with self.subTest(stage=path.name):
                original = path.read_bytes()
                path.write_bytes(original.replace(b"SYST-ARM64", b""))
                with self.assertRaises(ValueError):
                    check(self.root, "arm64")
                path.write_bytes(original)

    def test_arm64_efi_requires_both_evidence_types(self):
        self.evidence(efi=True)
        with self.assertRaises(ValueError):
            check(self.root, "arm64-efi")
        for path in self.root.glob("*.log"):
            path.write_bytes(path.read_bytes().replace(b"SYST-INIT", b"SYST-INIT\nSYST-ARM64"))
        check(self.root, "arm64-efi")
        for profile in ("efi", "arm64"):
            with self.assertRaises(ValueError):
                check(self.root, profile)
        path = self.root / "fixed.log"
        path.write_bytes(path.read_bytes().replace(b"SYST-UEFI", b""))
        with self.assertRaises(ValueError):
            check(self.root, "arm64-efi")

    def test_efi_requires_firmware_for_all_boots(self):
        self.evidence(efi=True)
        check(self.root, "efi")
        with self.assertRaises(ValueError):
            check(self.root, "ext4")
        for stage in ("baseline", "fixed", "restored"):
            with self.subTest(stage=stage):
                path = self.root / (stage + ".log")
                original = path.read_bytes()
                path.write_bytes(original.replace(b"SYST-UEFI", b""))
                with self.assertRaises(ValueError):
                    check(self.root, "efi")
                path.write_bytes(original)

    def test_missing_or_corrupt_evidence(self):
        for name, token in (("back.log", b"SYST-PREVIEW-UNCHANGED"), ("fixed.log", b"SYST-TARGET-MOUNTED"),
                            ("restored.log", b"can't find"), ("baseline.log", b"Power down"),
                            ("audit.jsonl", b"rollback"), ("fixed.fstab", b"ro"),
                            ("original.bak", b"ro"), ("restored.fstab", b"ro")):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original.replace(token, b"INVALID"))
                with self.assertRaises(ValueError):
                    check(self.root)
                path.write_bytes(original)
