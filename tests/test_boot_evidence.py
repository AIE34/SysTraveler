"""Serial evidence shared by repair and isolated boot. No block devices."""
import base64
from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import repair
import simulation
from uefi_lab import classify_boot_log, serial_window

BOOT = "22222222-2222-4222-8222-222222222222"
ESP = "C707-7420"
ROW = f"/boot {BOOT} ext4"
LOGIN = "syst-lab login: "


class BootEvidenceTests(unittest.TestCase):
    def test_only_complete_mount_rows_with_login(self):
        for bad in (f"Mounted /boot {BOOT} xfs", f"echo {ROW}", f"# {ROW}",
                    f"/old{ROW}", ROW + "backup", ROW + " failed", ROW.upper(),
                    ROW + "\n/boot other ext4", ROW.replace("ext4", "vfat")):
            with self.subTest(row=bad):
                result = classify_boot_log(bad + "\n" + LOGIN, expected_boot_uuid=BOOT)
                self.assertFalse(result.passed)
                self.assertEqual(result.level, "login_only")
        for login in ("echo syst-lab login:", "failed login:", "Last login:", "host login: incorrect", ""):
            self.assertFalse(classify_boot_log(ROW + "\n" + login, expected_boot_uuid=BOOT).passed)

    def test_truncated_rows_are_not_evidence(self):
        for text in (ROW + "\n" + LOGIN, LOGIN + "\n" + ROW + "\n"):
            raw = text.encode()
            for prefix in (b"echo ", b"# "):
                clipped = serial_window(prefix, raw, len(raw))
                self.assertFalse(classify_boot_log(clipped, expected_boot_uuid=BOOT).passed)
            self.assertEqual(serial_window(b"noise\n", raw, len(raw)), raw)
        tail = serial_window(b"long-line", b"echo ", 5)
        self.assertFalse(classify_boot_log(serial_window(tail, raw), expected_boot_uuid=BOOT).passed)
        self.assertFalse(classify_boot_log(LOGIN + "\n" + ROW, expected_boot_uuid=BOOT).passed)

    def test_failed_mount_name_has_a_boundary(self):
        def check(unit):
            error = "Dependency failed for \x1b[0;1;38:5:185m" + unit + "\x1b[0m."
            return classify_boot_log(f"{error}\r\n{ROW}\n{LOGIN}", expected_boot_uuid=BOOT)

        for unit in ("boot.mount", "boot-efi.mount - /boot/efi", "/boot/efi", "/boot"):
            self.assertTrue(check(unit).emergency_seen, unit)
            self.assertFalse(check(unit).passed, unit)
        for unit in ("boot.mount-backup", "boot-efi.mount.old", "/bootleg", "/boot/efi-old", "/boot/archive"):
            self.assertFalse(check(unit).emergency_seen, unit)
            self.assertTrue(check(unit).passed, unit)
        self.assertFalse(classify_boot_log("Dependency failed for /bootleg").passed)

    def test_uefi_requires_both_requested_mounts(self):
        def evidence(line):
            return classify_boot_log(f"{ROW}\r\n{line}\r\n{LOGIN}", firmware="uefi",
                                     expected_boot_uuid=BOOT, expected_esp_uuid=ESP)
        self.assertTrue(evidence("/boot/efi\tc707-7420 vfat").passed)
        for line in ("", f"/boot/efi {ESP} ext4", f"Mounted /boot/efi UUID={ESP}",
                     f"/boot/efi {ESP}0 vfat", f"/boot/efi {ESP} vfat\nKernel panic"):
            self.assertFalse(evidence(line).passed)

    def test_repair_reads_split_console_and_ignores_echo(self):
        disk = Path(self.enterContext(tempfile.TemporaryDirectory())) / "blank"
        disk.touch()
        with (patch.object(simulation, "layer", return_value=nullcontext(None)),
              patch.object(simulation, "machine", return_value=nullcontext(None)),
              patch.object(simulation, "accelerator", return_value="tcg"),
              patch.object(simulation, "Monitor") as monitor, patch("repair.time.sleep")):
            read = monitor.return_value.query
            chunks = [f"echo {ROW}\n{LOGIN}\n", ROW[:10], ROW[10:] + "\n"]
            read.side_effect = [base64.b64encode(chunk.encode()) for chunk in chunks]
            self.assertTrue(repair.boot(disk, BOOT, quiet=True))
            self.assertEqual(read.call_count, 3)
            suffix = (ROW + "\n" + LOGIN + "\n").encode()
            raw = b"echo " + suffix + b" " * (262144 - len(suffix))
            read.side_effect = [base64.b64encode(raw), base64.b64encode(b"\nKernel panic")]
            self.assertFalse(repair.boot(disk, BOOT, quiet=True))
            read.side_effect = [base64.b64encode(f"{ROW}\n{LOGIN}\nKernel panic".encode())]
            self.assertFalse(repair.boot(disk, BOOT, quiet=True))
