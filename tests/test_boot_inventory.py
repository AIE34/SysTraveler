import io
import os
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import boot_inventory as boot
import i18n


@unittest.skipUnless(os.environ.get("GITHUB_ACTIONS") == "true"
                     and os.environ.get("GITHUB_WORKFLOW") == "Portable checks"
                     and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                     and sys.platform in ("win32", "darwin"),
                     "requires an ephemeral GitHub-hosted Windows or macOS runner")
class HostedBootFiles(unittest.TestCase):
    """Only OS headers in disposable fixtures. Never pass a live volume to syst."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.cli = Path(__file__).resolve().parents[1] / "portable" / "运行 样本" / "syst"
        self.assertTrue(self.cli.is_file())

    def sample(self, source, relative):
        import stat
        self.assertFalse(source.is_symlink())
        with source.open("rb") as stream:
            meta = os.fstat(stream.fileno())
            self.assertTrue(stat.S_ISREG(meta.st_mode))
            self.assertTrue(0 < meta.st_size <= 64 * 1024 * 1024)
            prefix = stream.read(4096)
        dest = self.root / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(prefix)
            stream.truncate(meta.st_size)
        return dest

    def inspect(self):
        import subprocess
        output = subprocess.check_output([sys.executable, "-I", "-X", "utf8", str(self.cli),
                                          "boot-files", str(self.root), "--architecture",
                                          "--macos-version", "--json"])
        report = json.loads(output)
        self.assertIs(report["read_only"], True)
        self.assertIs(report["authorized"], False)
        return report

    def test_hosted_memory_rollback(self):
        import subprocess
        if sys.platform == "win32":
            # /createstore targets a new, empty standalone file. Never open the system BCD.
            source = self.root / "standalone.bcd"
            subprocess.run([r"C:\Windows\System32\bcdedit.exe", "/createstore", str(source)],
                           check=True, timeout=30, stdout=subprocess.DEVNULL)
            self.assertTrue(0 < source.stat().st_size <= 4 * 1024 * 1024)
            reference = source.read_bytes()
            self.assertEqual(reference[:4], b"regf")
            self.exercise_rollback("bcd", "BCD", reference, reference[:512])
        else:
            source = self.sample(Path("/") / boot.MACOS["version_plist"][0], "version.plist")
            self.assertLess(source.stat().st_size, 4096)
            self.exercise_rollback("macos-version", "SystemVersion.plist", source.read_bytes(), b"")

    def exercise_rollback(self, kind, filename, reference, damaged):
        import hashlib
        import subprocess
        folder = self.root / "memory lab"
        good = folder / "reference" / filename
        bad = folder / "broken" / filename
        good.parent.mkdir(parents=True)
        bad.parent.mkdir()
        good.write_bytes(reference)
        bad.write_bytes(damaged)
        args = [sys.executable, "-I", "-X", "utf8", str(self.cli), "boot-lab", kind, str(folder),
                "--reference-sha256", hashlib.sha256(reference).hexdigest(), "--json"]
        preview = subprocess.run(args, capture_output=True, timeout=30)
        if kind == "bcd" and len(reference) > 4096 + int.from_bytes(reference[40:44], "little"):
            # Some tools preallocate a tail outside the declared bins. Do not truncate it to pass.
            self.assertEqual(preview.returncode, 1)
            self.assertEqual(preview.stdout, b"")
            print("Hosted boot-lab rejected BCD with bytes outside declared bins")
        else:
            preview.check_returncode()
            plan = json.loads(preview.stdout)
            self.assertFalse(plan["simulated"])
            self.assertFalse(plan["authorized"])
            confirmed = args + ["--confirm", plan["confirmation"]]
            result = json.loads(subprocess.check_output(confirmed, timeout=30))
            self.assertEqual(result["scope"], "memory")
            self.assertTrue(result["read_only"] and result["simulated"] and result["rolled_back"])
            self.assertFalse(result["authorized"])
            self.assertEqual(result["restored_sha256"], hashlib.sha256(damaged).hexdigest())
            self.assertEqual(result["after"], "consistent_header" if kind == "bcd" else "reported")
            print("Hosted boot-lab memory rollback passed", kind)
            if kind == "bcd":
                from test_boot_lab import lab_volume
                image = bad.parent / "esp.img"
                data = lab_volume(reference)
                expected = hashlib.sha256(data).hexdigest()
                data[2054 * 512 + 508] ^= 1
                before = hashlib.sha256(data).hexdigest()
                image.write_bytes(data)
                del data
                volume = [("bcd-esp" if arg == "bcd" else arg) for arg in args]
                plan = json.loads(subprocess.check_output(volume, timeout=30))
                result = json.loads(subprocess.check_output(volume + ["--confirm", plan["confirmation"]], timeout=30))
                self.assertEqual(result["after_image_sha256"], expected)
                self.assertEqual(result["restored_sha256"], before)
                self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), before)
                self.assertFalse(result["authorized"])
                print("Hosted standalone BCD in synthetic FAT32 rollback passed")
                from test_boot_lab import gpt_fixture
                disk = gpt_fixture(image.read_bytes())
                gpt = bad.parent / "disk.img"
                gpt.write_bytes(disk)
                before = hashlib.sha256(disk).hexdigest()
                disk[2100224 + 508] ^= 1
                expected = hashlib.sha256(disk).hexdigest()
                del disk
                args_gpt = ["bcd-gpt" if arg == "bcd" else arg for arg in args]
                plan = json.loads(subprocess.check_output(args_gpt, timeout=30))
                result = json.loads(subprocess.check_output(args_gpt + ["--confirm", plan["confirmation"]], timeout=30))
                self.assertEqual(result["after_image_sha256"], expected)
                self.assertEqual(result["restored_sha256"], before)
                self.assertEqual(hashlib.sha256(gpt.read_bytes()).hexdigest(), before)
                self.assertFalse(result["authorized"])
                print("Hosted standalone BCD in synthetic GPT rollback passed")
            elif kind == "macos-version" and len(reference) <= 2048:
                from test_boot_lab import hfs_fixture
                image = bad.parent / "version.hfs"
                data = hfs_fixture(len(reference))
                image.write_bytes(data)
                before = hashlib.sha256(data).hexdigest()
                data[14336:14336 + len(reference)] = reference
                expected = hashlib.sha256(data).hexdigest()
                volume = [("macos-hfs" if arg == "macos-version" else arg) for arg in args]
                plan = json.loads(subprocess.check_output(volume, timeout=30))
                result = json.loads(subprocess.check_output(volume + ["--confirm", plan["confirmation"]], timeout=30))
                self.assertEqual(result["after_image_sha256"], expected)
                self.assertEqual(result["restored_sha256"], before)
                self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(), before)
                self.assertFalse(result["authorized"])
                print("Hosted macOS version in synthetic HFS+ rollback passed")
                from test_boot_lab import hybrid_fixture
                hybrid = hybrid_fixture(len(reference))
                iso = bad.parent / "lab.iso"
                iso.write_bytes(hybrid)
                before = hashlib.sha256(hybrid).hexdigest()
                hybrid[79872:79872 + len(reference)] = reference
                expected = hashlib.sha256(hybrid).hexdigest()
                cmd = ["macos-hybrid" if arg == "macos-version" else arg for arg in args]
                plan = json.loads(subprocess.check_output(cmd, timeout=30))
                result = json.loads(subprocess.check_output(cmd + ["--confirm", plan["confirmation"]], timeout=30))
                self.assertEqual(result["after_image_sha256"], expected)
                self.assertEqual(result["restored_sha256"], before)
                self.assertEqual(hashlib.sha256(iso.read_bytes()).hexdigest(), before)
                self.assertFalse(result["authorized"])
                print("Hosted macOS version in synthetic hybrid rollback passed")
        self.assertEqual(bad.read_bytes(), damaged)
        self.assertEqual(good.read_bytes(), reference)

    def test_hosted_headers_and_damaged_copy(self):
        if sys.platform == "win32":
            kernel = boot.WINDOWS["kernel"][0]
            loader = boot.WINDOWS["loader"][0]
            base = Path("C:/Windows/System32")
            damaged = self.sample(base / "ntoskrnl.exe", kernel)
            self.sample(base / "winload.efi", loader)
            report = self.inspect()
            self.assertEqual(report["system"], "windows")
            arches = report["architectures"]["system"]
            self.assertEqual(arches[kernel], "x86_64")
            self.assertEqual(arches[loader], "x86_64")
            self.assertEqual(report["architecture_conflicts"], [])
            # Change only the PE machine field of our temporary header copy.
            with damaged.open("r+b") as stream:
                stream.seek(60)
                offset = int.from_bytes(stream.read(4), "little")
                self.assertLessEqual(offset + 6, 4096)
                stream.seek(offset)
                self.assertEqual(stream.read(4), b"PE\x00\x00")
                stream.write(struct.pack("<H", 0xAA64))
            clash, = self.inspect()["architecture_conflicts"]
            self.assertEqual((clash["kernel_arch"], clash["component_arch"]), ("aarch64", "x86_64"))
            damaged.write_bytes(b"MZ")
            self.assertEqual(self.inspect()["architectures"]["system"][kernel], "unconfirmed")
        else:
            import plistlib
            version = boot.MACOS["version_plist"][0]
            launchd = boot.MACOS["launchd"][0]
            damaged = self.sample(Path("/") / version, version)
            self.sample(Path("/") / launchd, launchd)
            reference = plistlib.loads(damaged.read_bytes())
            report = self.inspect()
            self.assertEqual(report["system"], "macos")
            self.assertEqual(report["macos_version"]["version"], reference["ProductVersion"])
            self.assertEqual(report["macos_version"]["build"], reference["ProductBuildVersion"])
            import platform
            expected = "aarch64" if platform.machine().lower() == "arm64" else "x86_64"
            self.assertIn(expected, report["architectures"]["system"][launchd].split("+"))
            damaged.write_bytes(b"")
            self.assertEqual(self.inspect()["macos_version"]["status"], "unconfirmed")
        print("Hosted boot-files OS header and damaged-copy check passed", sys.platform)


class BootInventory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def put(self, relative, content=b"sample"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def test_windows_and_separate_efi(self):
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][1])
        self.put("esp/" + boot.EFI["bcd"][0], b"")
        self.assertIsNone(boot.inspect_root(self.root)["windows_efi"])
        out = io.StringIO()
        with patch("sys.stdout", out):
            boot.main([str(self.root), "--efi", str(self.root / "esp"), "--json"])
        report = json.loads(out.getvalue())
        self.assertEqual(report["system"], "windows")
        self.assertEqual(report["windows_efi"], {"bcd": "empty", "boot_manager": "unconfirmed"})
        self.assertFalse(report["authorized"])

    @staticmethod
    def pe(machine):
        data = bytearray(512)
        data[:2] = b"MZ"
        data[60:64] = (128).to_bytes(4, "little")
        data[128:132] = bytes([80, 69, 0, 0])
        struct.pack_into("<HH", data, 132, machine, 1)
        narrow = machine in (0x014C, 0x01C2, 0x01C4, 0x5032, 0x6232)
        struct.pack_into("<H", data, 148, 224 if narrow else 240)
        struct.pack_into("<H", data, 152, 0x10B if narrow else 0x20B)
        struct.pack_into("<I", data, 152 + (92 if narrow else 108), 16)
        struct.pack_into("<H", data, 150, 0x02)
        struct.pack_into("<H", data, 220, 10)
        section = 152 + (224 if narrow else 240)
        struct.pack_into("<I", data, 168, 4096)
        struct.pack_into("<4I", data, section + 8, 64, 4096, 64, 448)
        struct.pack_into("<I", data, section + 36, 0x60000020)
        return bytes(data)

    def test_riscv_kernel_requires_image_and_matching_efi_code(self):
        from boot_health import diagnose_boot_health
        from platform_matrix import make_dir_accessor
        from treatment import has_kernel

        key = "6.12.117+deb13-riscv64"
        name = "boot/vmlinux-" + key
        self.put("boot/initrd.img-" + key)
        data = bytearray(self.pe(0x5064))
        struct.pack_into("<Q", data, 16, 4096)
        data[32] = 2
        data[48:60] = b"RISCV\0\0\0RSC\x05"

        def check(valid):
            self.assertEqual(has_kernel(self.root / "boot"), valid)
            result = diagnose_boot_health(make_dir_accessor(self.root), {"id": "debian"})
            self.assertEqual([k["key"] for k in result["kernels"]], [key] if valid else [])
            self.assertEqual(result["extlinux"]["status"], "same_version" if valid else "unconfirmed")

        self.put(name, data)
        from script_checks import _check_kernel_pairs
        (self.root / "usr/lib/modules" / key).mkdir(parents=True)
        self.put("boot/grub/grub.cfg", f"linux /vmlinux-{key}\ninitrd /initrd.img-{key}\n".encode())
        boot_report = diagnose_boot_health(make_dir_accessor(self.root), {"id": "debian"})
        self.assertIn(boot_report["status"], ("clear", "clue"))
        _check_kernel_pairs(boot_report)
        self.put("boot/extlinux/extlinux.conf",
                 f"default lab\nlabel lab\n linux /vmlinux-{key}\n initrd /initrd.img-{key}\n".encode())
        check(True)
        for offset in (17, 24, 32, 48, 56, 132, 220):
            bad = data.copy()
            bad[offset] ^= 1
            if offset == 17:
                bad[17] = 0
            self.put(name, bad)
            check(False)
        self.put(name, data[:-1])
        check(False)
        path = self.root / name
        other = self.root / "boot/vmlinux-6.12-amd64"
        path.rename(other)
        other.write_bytes(data)
        check(False)
        if os.name == "posix":
            path.symlink_to(other)
            check(False)

    def test_repair_requires_an_entry_backed_by_executable_file_data(self):
        for machine in (0x8664, 0xAA64, 0x014C, 0x5064, 0x6264):
            data = self.pe(machine)
            self.assertTrue(boot.efi_application(data, len(data), "loader.efi"))
        data = self.pe(0x8664)
        self.assertFalse(boot.efi_application(data[:-1], len(data) - 1, "loader.efi"))
        self.assertFalse(boot.efi_application(data[:431], len(data), "loader.efi"))
        for offset, value in ((168, 0), (168, 4160), (400, 0), (408, 0),
                              (412, 431), (412, 449), (428, 0x40000040)):
            with self.subTest(offset=offset, value=value):
                changed = bytearray(data)
                struct.pack_into("<I", changed, offset, value)
                self.assertFalse(boot.efi_application(changed, len(data), "loader.efi"))
                self.assertEqual(boot.pe_architecture(changed), "x86_64")

    def test_boot_file_handoff_without_original_directory(self):
        import subprocess
        self.put("Windows/System32/ntoskrnl.exe", self.pe(0x8664))
        self.put("Windows/System32/winload.efi", self.pe(0xAA64))
        root = self.root.resolve()
        source = root / "PRIVATE.json"
        source.write_text(json.dumps(boot.inspect_root(root, architecture=True)))
        (root / "Windows").rename(root / "unavailable")
        cli = [sys.executable, "-I", "-B", "-X", "utf8", str(Path(__file__).resolve().parents[1] / "src"),
               "--lang", "ascii", "report", "brief", str(source)]
        doc = json.loads(subprocess.check_output(cli + ["--json"]))
        self.assertEqual(doc["cards"][0]["id"], "win.loader")
        dest = root / "out.html"
        subprocess.check_call(cli + ["--html", str(dest)])
        text = dest.read_text(encoding="ascii")
        self.assertIn("architecture_conflict", text)
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn(str(root), text)
        self.assertNotIn("ntoskrnl.exe", text)
        result = subprocess.run(cli + ["--html", str(dest)], capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(dest.read_text(encoding="ascii"), text)

    def test_compare_windows_headers_without_guessing_efi_ownership(self):
        self.put("WINDOWS/System32/NTOSKRNL.exe", self.pe(0x8664))
        self.put("WINDOWS/System32/WinLoad.EFI", self.pe(0xAA64))
        self.put("WINDOWS/System32/winload.exe", self.pe(0x8664))
        self.put("esp/" + boot.EFI["boot_manager"][0], self.pe(0x014c))
        self.assertNotIn("architecture_conflicts", boot.inspect_root(self.root))

        def inspect():
            return boot.inspect_root(self.root, self.root / "esp", architecture=True)

        report = inspect()
        self.assertEqual(report["architecture_conflicts"], [
            dict(kernel="ntoskrnl.exe", component="winload.efi", kernel_arch="x86_64", component_arch="aarch64")])
        self.assertFalse(report["authorized"])
        self.assertIn("win.loader", boot._manual_search(report))
        self.assertIn("BCD", boot._manual_search(dict(report, bcd_header="checksum_mismatch")))
        self.check_next_step("syst search --system windows --plan win.loader", "--architecture")
        for flags in ([], ["--brief"]):
            with patch("i18n.get_mode", return_value="ascii"), patch("sys.stdout", new_callable=io.StringIO) as out:
                boot.main([str(self.root), "--architecture", *flags])
                self.assertIn("Check file architectures", out.getvalue())
        for data in (b"MZ", self.pe(0x8664), self.pe(0xA641)):
            self.put("WINDOWS/System32/WinLoad.EFI", data)
            self.assertEqual(inspect()["architecture_conflicts"], [])
        self.put("WINDOWS/System32/WinLoad.EFI", self.pe(0xAA64))
        self.put(boot.MACOS["launchd"][0])
        self.assertEqual(inspect()["architecture_conflicts"], [])

    def test_macos_kernel_collection_and_launchd_need_common_cpu(self):
        arm, intel = 0x0100000C, 0x01000007
        self.put(boot.MACOS["version_plist"][0])
        self.put(boot.MACOS["launchd"][0], struct.pack("<II", 0xFEEDFACF, arm) + bytes(24))
        self.put(boot.MACOS["kernel"][1], struct.pack("<II", 0xFEEDFACF, intel) + bytes(24))
        warning, = boot.inspect_root(self.root, architecture=True)["architecture_conflicts"]
        self.assertEqual((warning["kernel"], warning["component"]), ("BootKernelExtensions.kc", "launchd"))
        self.check_next_step("syst search --system macos --plan mac.kernel", "--architecture")

    def test_brief_prioritizes_warnings_without_claiming_bootability(self):
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][0])
        self.put("esp/" + boot.EFI["bcd"][0], b"")
        self.put("esp/EFI/BOOT/BOOTAA64.EFI", self.pe(0x8664))
        args = [str(self.root), "--brief", "--architecture", "--efi", str(self.root / "esp"), "--bcd-header"]
        with (patch("i18n.get_mode", return_value="ascii"),
              patch("shutil.get_terminal_size", return_value=os.terminal_size((36, 25))),
              patch("sys.stdout", new_callable=io.StringIO) as out):
            boot.main(args)
            text = out.getvalue()
            self.assertTrue(text.isascii())
            for part in ("EFI/bcd", "BCD header", "BOOTAA64.EFI", "aarch64", "x86_64",
                         "Bootability unverified", "syst search --system windows"):
                self.assertIn(part, text)
            self.assertLess(text.index("EFI/bcd"), text.index("syst search"))
            self.assertIn("syst search --system windows BCD", text.splitlines())
            self.assertTrue(all(len(line) <= 36 for line in text.splitlines()))
        self.put(boot.MACOS["version_plist"][0])
        with patch("i18n.get_mode", return_value="zh"), patch("sys.stdout", new_callable=io.StringIO) as out:
            boot.main(args)
            self.assertIn("请先核对目录归属", out.getvalue())
            self.assertNotIn("syst search", out.getvalue())
        with self.assertRaises(SystemExit), patch("sys.stderr", new_callable=io.StringIO):
            boot.main(args + ["--json"])

    def test_next_step_tracks_empty_files_and_preserves_bcd_priority(self):
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][1])
        self.put(boot.WINDOWS["loader"][0], b"")
        self.check_next_step("syst search --system windows --plan win.loader")
        self.put("esp/" + boot.EFI["bcd"][0], b"")
        self.check_next_step("syst search --system windows BCD", "--efi", str(self.root / "esp"))

    def test_macos_empty_file_links_to_kernel_guide(self):
        self.put(boot.MACOS["version_plist"][0])
        self.check_next_step(None)
        self.put(boot.MACOS["launchd"][0])
        self.check_next_step("syst search --system macos APFS")
        self.put(boot.MACOS["kernel"][1], b"")
        self.check_next_step("syst search --system macos --plan mac.kernel")

    def check_next_step(self, expected, *args):
        for flags in ([], ["--brief"]):
            with (patch("sys.stdout", new_callable=io.StringIO) as out,
                  patch("shutil.get_terminal_size", return_value=os.terminal_size((80, 25)))):
                boot.main([str(self.root), *args, *flags])
                text = out.getvalue()
                if expected:
                    self.assertIn(expected, text)
                    self.assertEqual(text.count("syst search"), 1)
                else:
                    self.assertNotIn("syst search", text)

    def test_pe_header_limits_and_unknown_types(self):
        data = self.pe(0xAA64)
        for machine, expected in ((0xAA64, "aarch64"), (0x8664, "x86_64"),
                                  (0x014C, "x86"), (0x01C4, "arm")):
            self.assertEqual(boot.pe_architecture(self.pe(machine)), expected)
        for malformed in (None, b"MZ", data[:134], data[2:], self.pe(0xffff),
                          data[:60] + bytes([255] * 4) + data[64:], data[:128] + bytes(32)):
            self.assertEqual(boot.pe_architecture(malformed), "unconfirmed")

    def test_pe_optional_header_and_section_bounds(self):
        for code, wrong in ((0x014C, 0x20B), (0xAA64, 0x10B)):
            for offset, value in ((134, 0), (134, 300), (148, 0), (148, 50),
                                  (152, wrong), (244 if code == 0x014C else 260, 17)):
                data = bytearray(self.pe(code))
                struct.pack_into("<H", data, offset, value)
                self.assertEqual(boot.pe_architecture(data), "unconfirmed")
        data = self.pe(0xAA64)
        self.assertEqual(boot.pe_architecture(data[:431]), "unconfirmed")
        self.assertEqual(boot.pe_architecture(data[:432]), "aarch64")
        self.assertEqual(boot._pe_machine(data[:264], 432), 0xAA64)
        self.assertIsNone(boot._pe_machine(data[:263], 432))

    def test_uefi_removable_architectures_are_checked_independently(self):
        for stem, code in (("BOOTARM", 0x01C2), ("BOOTRISCV64", 0x5064),
                           ("BOOTLOONGARCH64", 0x6264), ("BOOTX64", 0x8664),
                           ("BOOTAA64", 0x8664), ("BOOTIA32", 0xFFFF)):
            self.put(f"esp/EFI/BOOT/{stem}.EFI", self.pe(code))
        args = [str(self.root), "--efi", str(self.root / "esp")]
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            boot.main(args + ["--architecture", "--json"])
        report = json.loads(out.getvalue())
        checks = {Path(row["path"]).stem: row for row in report["removable_checks"]}
        self.assertEqual(len(checks), 6)
        for key in ("BOOTARM", "BOOTRISCV64", "BOOTLOONGARCH64", "BOOTX64"):
            self.assertEqual(checks[key]["status"], "match")
        self.assertEqual(checks["BOOTAA64"]["status"], "mismatch")
        self.assertEqual(checks["BOOTIA32"]["status"], "unconfirmed")
        self.assertEqual(report["system"], "unknown")
        self.assertFalse(report["authorized"])
        for mode in ("zh", "en", "ascii"):
            with self.subTest(mode=mode), patch("i18n.get_mode", return_value=mode), \
                    patch("sys.stdout", new_callable=io.StringIO) as out, i18n.terminal_io():
                boot.main(args + ["--architecture"])
                text = out.getvalue()
                self.assertIn("文件名与架构不符" if mode == "zh" else "Architecture mismatch for filename", text)
                self.assertIn("0xaa64", text)
                self.assertIn("0x8664", text)
                self.assertNotIn("syst search --system windows", text)
                if mode == "ascii":
                    self.assertTrue(text.isascii())
                    self.assertNotIn("\\u", text)

    def test_empty_removable_image_is_visible_without_header_read(self):
        path = "EFI/BOOT/BOOTAA64.EFI"
        self.put("esp/" + path, b"")
        args = [str(self.root), "--efi", str(self.root / "esp"), "--architecture"]
        with patch("platform_matrix.os.read", side_effect=AssertionError("empty image")):
            with patch("sys.stdout", new_callable=io.StringIO) as output:
                boot.main(args + ["--json"])
            report = json.loads(output.getvalue())
            self.assertEqual(report["removable_checks"], [dict(path=path, expected="aarch64",
                             expected_machine=0xAA64, machine=None, status="empty")])
            self.assertFalse(report["architectures"]["efi"])
            self.assertFalse(report["authorized"])
            for flags in ([], ["--brief"]):
                with (patch("sys.stdout", new_callable=io.StringIO) as output,
                      patch("i18n.get_mode", return_value="ascii"), i18n.terminal_io(),
                      patch("shutil.get_terminal_size", return_value=os.terminal_size((36, 25)))):
                    boot.main(args + flags)
                    text = output.getvalue()
                    self.assertTrue(text.isascii())
                    self.assertIn("Empty file", text)
                    self.assertIn("BOOTAA64.EFI", text)
                    self.assertNotIn("mismatch", text)
                    self.assertNotIn("BOOTX64.EFI", text)
                    if flags:
                        self.assertTrue(all(len(line) <= 36 for line in text.splitlines()))

    def test_pe_cli_explicit_only_and_per_file(self):
        self.put("Windows/System32/ntoskrnl.exe", self.pe(0xAA64))
        self.put("Windows/System32/winload.efi", self.pe(0x8664))
        self.put("Windows/System32/config/SYSTEM", self.pe(0x014C))
        self.put("esp/efi/boot/bootaa64.efi", self.pe(0xAA64))
        self.put("esp/efi/Microsoft/Boot/BCD", self.pe(0x014C))
        with patch("platform_matrix.os.read", side_effect=AssertionError("默认不读取头部")):
            self.assertNotIn("architectures", boot.inspect_root(self.root, self.root / "esp"))
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            boot.main([str(self.root), "--efi", str(self.root / "esp"), "--architecture", "--json"])
        report = json.loads(out.getvalue())
        self.assertFalse(report["authorized"])
        self.assertEqual(report["architectures"]["system"],
                         {"Windows/System32/ntoskrnl.exe": "aarch64",
                          "Windows/System32/winload.efi": "x86_64"})
        self.assertEqual(list(report["architectures"]["efi"].values()), ["aarch64"])

    def test_header_never_follows_external_link(self):
        self.put("outside.exe", self.pe(0xAA64))
        marker = self.root / "Windows/System32/ntoskrnl.exe"
        marker.parent.mkdir(parents=True)
        try:
            marker.symlink_to(self.root / "outside.exe")
        except OSError as error:
            self.skipTest(str(error))
        self.assertFalse(boot.inspect_root(self.root, architecture=True)["architectures"]["system"])

    def test_macho_thin_and_universal_files(self):
        arm, intel = 0x0100000C, 0x01000007
        thin = struct.pack("<II", 0xFEEDFACF, arm) + bytes(24)
        self.put(boot.MACOS["launchd"][0], thin)
        self.put(boot.MACOS["version_plist"][0], b"sample")
        fat = struct.pack(">II", 0xCAFEBABE, 2)
        fat += struct.pack(">IIIII", intel, 0, 64, 32, 4)
        fat += struct.pack(">IIIII", arm, 0, 96, 32, 4)
        self.put(boot.MACOS["kernel"][1], fat + bytes(80))
        report = boot.inspect_root(self.root, architecture=True)
        self.assertEqual(report["system"], "macos")
        self.assertEqual(report["architecture_conflicts"], [])
        self.assertEqual(report["architectures"]["system"], {
            "sbin/launchd": "aarch64", boot.MACOS["kernel"][1]: "aarch64+x86_64"})
        self.assertFalse(report["authorized"])
        wide = struct.pack(">IIIIQQII", 0xCAFEBABF, 1, intel, 0, 4096, 8192, 12, 0)
        self.assertEqual(boot.macho_architecture(wide, 12288), "x86_64")

    def test_macho_declared_commands_fit_file_not_just_prefix(self):
        for order, magic, cpu, header, align in (("<", 0xFEEDFACF, 0x0100000C, 32, 8),
                                                 (">", 0xFEEDFACE, 7, 28, 4)):
            for count, length in ((1, 16), (0, 8), (2, 8), (1, 8 + align // 2), (0xffffffff, 8)):
                data = struct.pack(order + "6I", magic, cpu, 0, 2, count, length).ljust(header, b"0")
                self.assertEqual(boot.macho_architecture(data, header + 15), "unconfirmed")
                if count == 1 and length == 16:
                    self.assertEqual(boot.macho_architecture(data, header + 16), boot.MACH_CPUS[cpu])

    def test_macho_slice_identity_includes_cpu_subtype(self):
        arm = 0x0100000C
        fat = struct.pack(">II", 0xCAFEBABE, 2)
        fat += struct.pack(">IIIII", arm, 0, 64, 32, 4)
        for subtype, result in ((0, "unconfirmed"), (2, "aarch64")):
            data = fat + struct.pack(">IIIII", arm, subtype, 96, 32, 4)
            self.assertEqual(boot.macho_architecture(data, 128), result)
        reserved = struct.pack(">IIIIQQII", 0xCAFEBABF, 1, arm, 0, 4096, 8192, 12, 1)
        self.assertEqual(boot.macho_architecture(reserved, 12288), "unconfirmed")

    def test_macho_truncated_unknown_misaligned_or_overlapping(self):
        cpu = 0x0100000C
        header = struct.pack(">II", 0xCAFEBABE, 2)
        row = struct.pack(">IIIII", cpu, 0, 64, 64, 4)
        for data in (None, header, header + row, header + row + row,
                     header + row + struct.pack(">IIIII", cpu, 0, 129, 32, 4),
                     header + row + struct.pack(">IIIII", cpu, 0, 240, 32, 4),
                     struct.pack("<II", 0xFEEDFACF, cpu),
                     struct.pack("<II", 0xFEEDFACE, cpu) + bytes(32),
                     struct.pack("<II", 0xFEEDFACF, 0x010000FF) + bytes(32)):
            self.assertEqual(boot.macho_architecture(data, 256), "unconfirmed")

    def test_mixed_case_windows_and_efi_paths(self):
        self.put("WINDOWS/system32/WinLoad.EFI")
        partial = boot.inspect_root(self.root)
        self.assertEqual(partial["system"], "unknown")
        self.assertEqual(partial["candidates"]["windows"]["loader"], "present")
        self.put("WINDOWS/system32/NTOSKRNL.EXE")
        self.put("esp/efi/MICROSOFT/Boot/bcd")
        report = boot.inspect_root(self.root, self.root / "esp")
        self.assertEqual(report["system"], "windows")
        self.assertEqual(report["windows_efi"]["bcd"], "present")

    def test_ambiguous_case_fallback(self):
        self.put("WINDOWS/system32/ntoskrnl.exe")
        if (self.root / "Windows").exists():
            return  # 不区分大小写的卷上无法同时创建两种拼写
        self.put("windows/system32/winload.efi")
        self.assertEqual(boot.inspect_root(self.root)["system"], "unknown")

    def test_alternative_file_does_not_hide_empty_sibling(self):
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][0], b"")
        self.put(boot.WINDOWS["loader"][1])
        self.put(boot.MACOS["version_plist"][0])
        self.put(boot.MACOS["kernel"][0])
        self.put(boot.MACOS["kernel"][1], b"")
        candidates = boot.inspect_root(self.root)["candidates"]
        win, mac = candidates["windows"], candidates["macos"]
        self.assertEqual(win["loader"], "present")
        self.assertEqual(win["winload_efi"], "empty")
        self.assertEqual(win["winload_exe"], "present")
        self.assertNotIn("kernel_collection", win)
        self.assertEqual(mac["kernel"], "present")
        self.assertEqual(mac["kernel_file"], "present")
        self.assertEqual(mac["kernel_collection"], "empty")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            boot.main([str(self.root)])
        self.assertIn("winload_efi 空文件", out.getvalue())
        self.assertIn("kernel_collection 空文件", out.getvalue())

    def test_partial_macos_without_version_plist(self):
        self.put(boot.MACOS["kernel"][1])
        self.put(boot.MACOS["launchd"][0], b"")
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(boot.main([str(self.root), "--json"]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["system"], "unknown")
        self.assertTrue(report["read_only"])
        self.assertFalse(report["authorized"])
        mac = report["candidates"]["macos"]
        self.assertEqual(mac["version_plist"], "unconfirmed")
        self.assertEqual(mac["kernel_collection"], "present")
        self.assertEqual(mac["launchd"], "empty")
        self.put(boot.WINDOWS["kernel"][0])
        self.put(boot.WINDOWS["loader"][0])
        self.assertEqual(boot.inspect_root(self.root)["system"], "ambiguous")

    def test_macos_and_mixed_markers(self):
        self.put(boot.MACOS["version_plist"][0])
        self.assertEqual(boot.inspect_root(self.root)["system"], "unknown")
        self.put(boot.MACOS["kernel"][1])
        self.assertEqual(boot.inspect_root(self.root)["system"], "macos")
        self.put(boot.WINDOWS["kernel"][0])
        self.assertEqual(boot.inspect_root(self.root)["system"], "ambiguous")

    def test_empty_kernel_and_no_marker(self):
        self.assertEqual(boot.inspect_root(self.root)["candidates"], {})
        self.put(boot.WINDOWS["kernel"][0], b"")
        self.put(boot.WINDOWS["loader"][0])
        report = boot.inspect_root(self.root)
        self.assertEqual(report["system"], "unknown")
        self.assertEqual(report["candidates"]["windows"]["kernel"], "empty")


class BcdHeaderTests(unittest.TestCase):
    @staticmethod
    def header(**changes):
        data = bytearray(512)
        data[:4] = b"regf"
        data[48:56] = b"PRIVATE!"
        fields = dict(first=1, second=1, major=1, minor=5, kind=0, fmt=1, root=32, bins=4096)
        fields.update(changes)
        struct.pack_into("<II", data, 4, fields["first"], fields["second"])
        struct.pack_into("<6I", data, 20, *list(fields.values())[2:])
        for i in range(508):
            data[508 + i % 4] ^= data[i]
        return bytes(data)

    def test_header_signals_do_not_verify_records(self):
        valid = self.header()
        for data, size, state in (
            (valid, 8192, "consistent_header"), (None, 8192, "unconfirmed"),
            (valid, 8191, "truncated"), (b"", 0, "truncated"),
            (valid[:128], 8192, "unconfirmed"), (bytes(512), 8192, "unexpected_signature"),
            (valid[:508] + bytes(4), 8192, "checksum_mismatch"),
            (self.header(second=2), 8192, "sequence_mismatch"),
            (self.header(root=33), 8192, "unexpected_layout"),
            (self.header(root=4024), 8192, "unexpected_layout"),
            (self.header(root=4016), 8192, "unexpected_layout"),
            (self.header(root=4008), 8192, "consistent_header"),
            (self.header(root=4096), 8192, "unexpected_layout"),
            (self.header(bins=1), 8192, "unexpected_layout"),
            (self.header(kind=1), 8192, "unconfirmed"),
        ):
            with self.subTest(state=state):
                self.assertEqual(boot.bcd_header(data, size), state)

    def test_opt_in_only_and_no_embedded_data_in_output(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        file = root / "efi/microsoft/boot/bcd"
        file.parent.mkdir(parents=True)
        original = self.header(second=2).ljust(8192, b"X")
        file.write_bytes(original)
        with patch.object(boot, "bcd_header", wraps=boot.bcd_header) as parse:
            self.assertNotIn("bcd_header", boot.inspect_root(root, root, architecture=True))
            parse.assert_not_called()
            with patch("sys.stdout", new_callable=io.StringIO) as output:
                boot.main([str(root), "--efi", str(root), "--bcd-header", "--json"])
            parse.assert_called_once_with(original[:512], 8192)
            report = json.loads(output.getvalue())
            self.assertEqual(report["bcd_header"], "sequence_mismatch")
            self.assertNotIn("PRIVATE", output.getvalue())
            self.assertFalse(report["authorized"])
            self.assertEqual(file.read_bytes(), original)
        for key in ("kernel", "loader"):
            path = root / boot.WINDOWS[key][0]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"sample")
        for flags in ([], ["--brief"]):
            with (patch("sys.stdout", new_callable=io.StringIO) as output,
                  patch("shutil.get_terminal_size", return_value=os.terminal_size((80, 25)))):
                boot.main([str(root), "--efi", str(root), "--bcd-header", *flags])
                self.assertIn("syst search --system windows sequence_mismatch", output.getvalue())


class MacVersionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / boot.MACOS["version_plist"][0]
        self.path.parent.mkdir(parents=True)

    def test_only_requested_values_and_no_system_upgrade(self):
        import plistlib
        raw = plistlib.dumps(dict(ProductVersion="15.1.2", ProductBuildVersion="24B83", Private="SECRET"))
        self.path.write_bytes(raw)
        with patch.object(boot, "mac_version", wraps=boot.mac_version) as read:
            self.assertNotIn("macos_version", boot.inspect_root(self.root, architecture=True))
            read.assert_not_called()
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                boot.main([str(self.root), "--macos-version", "--json"])
            result = json.loads(out.getvalue())
            self.assertEqual(result["macos_version"], dict(status="reported", version="15.1.2", build="24B83"))
            self.assertEqual(result["system"], "unknown")
            self.assertFalse(result["authorized"])
            self.assertNotIn("SECRET", out.getvalue())
            self.assertEqual(self.path.read_bytes(), raw)

    def test_binary_plist_only_reports_version_strings(self):
        import plistlib
        raw = plistlib.dumps({"ProductVersion": "15.4", "ProductBuildVersion": "24E248",
                              "Private": "隐私" * 99, "Alias": "15.4"}, fmt=plistlib.FMT_BINARY)
        self.path.write_bytes(raw)
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            boot.main([str(self.root), "--macos-version", "--json"])
        result = json.loads(out.getvalue())
        self.assertEqual(result["macos_version"], dict(status="reported", version="15.4", build="24E248"))
        self.assertFalse(result["authorized"])
        self.assertNotIn("Private", out.getvalue())
        self.assertEqual(result["system"], "unknown")
        self.assertEqual(self.path.read_bytes(), raw)

    def test_binary_plist_invalid_records(self):
        import plistlib
        def dump(fields):
            return plistlib.dumps(fields, fmt=plistlib.FMT_BINARY)
        valid = dump(dict(ProductVersion="15.4", ProductBuildVersion="24E248"))
        self.assertEqual(boot.parse_mac_version(valid)["status"], "reported")
        bad = [valid[:-1], valid + b"x", valid.ljust(4096),
               dump(dict(ProductVersion="15.4", Nested={})), dump(dict(ProductVersion=15)),
               dump(dict(ProductVersion="15.4", ProductBuildVersion="bad")),
               dump(dict(ProductVersion="15.4", InvalidVersion="14.0")).replace(b"InvalidVersion", b"ProductVersion")]
        table = int.from_bytes(valid[-8:], "big")
        for i, value in ((-26, 0), (-25, 255), (-17, 255), (-9, 255), (8, 0xdf),
                         (9, 0), (10, 255), (table, 7), (table + 1, 8)):
            corrupt = bytearray(valid)
            corrupt[i] = value
            bad.append(bytes(corrupt))
        for raw in bad:
            with self.subTest(size=len(raw)):
                self.assertEqual(boot.parse_mac_version(raw), {"status": "unconfirmed"})

    def test_bad_plists_are_inconclusive(self):
        pair = b"<key>ProductVersion</key><string>15.2</string>"
        xml = b"<plist><dict>" + pair + b"</dict></plist>"
        self.path.write_bytes(xml)
        self.assertIsNone(boot.mac_version(self.root)["build"])
        for raw in (xml.replace(b"<plist>", b'<plist version="2.0">'),
                    xml.replace(b"<plist>", b'<plist version="1.0" unknown="1">'),
                    xml.replace(b"<dict>", b'<dict property="unsupported">'),
                    xml.replace(pair, pair * 2), xml[:-1], xml.replace(b"15.2", b"15.2&#10;fake"),
                    xml.ljust(4096), b"bplist00", b"\xff", xml.replace(b"15.2", b"15x2"),
                    b'<!DOCTYPE plist [<!ENTITY x "15.2">]>' + xml.replace(b"15.2", b"&x;"),
                    xml.replace(pair, pair + b"<key>ProductBuildVersion</key><string>invalid</string>")):
            self.path.write_bytes(raw)
            self.assertEqual(boot.mac_version(self.root), {"status": "unconfirmed"})
