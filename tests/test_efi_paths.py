"""覆盖 ext4 根 + vfat EFI（无独立 /boot）场景 C707-7421 -> C707-7420 的统一校验与多入口反馈。"""
from contextlib import nullcontext
from types import SimpleNamespace
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import labdisk
import test_boot_inventory as inventory
from remedies import INDEX
import repair
import selective
from simulation import identity
import treatment


def _efi_layout():
    """构造无独立 /boot 分区的 ext4 根 + vfat EFI 模拟布局。"""
    root = dict(
        path="/dev/sda2",
        disk="/dev/sda",
        device="8:2",
        type="part",
        size=20 * 2**30,
        uuid="11111111-1111-1111-1111-111111111111",
        partuuid="part-root-1",
        label="ROOT",
        fs="ext4",
        os={"id": "ubuntu"},
        selectable=True,
        protected=False,
        mounts=[],
        ro=False,
    )
    efi = dict(
        path="/dev/sda1",
        disk="/dev/sda",
        device="8:1",
        type="part",
        size=512 * 2**20,
        uuid="C707-7420",
        partuuid="part-efi-1",
        label="EFI",
        fs="vfat",
        os=None,
        selectable=False,
        protected=False,
        mounts=[],
        ro=False,
    )
    bad_fstab = (
        f"UUID={root['uuid']} / ext4 defaults 0 1\n"
        "UUID=C707-7421 /boot/efi vfat umask=0077 0 1\n"
    ).encode()
    good_fstab = (
        f"UUID={root['uuid']} / ext4 defaults 0 1\n"
        "UUID=C707-7420 /boot/efi vfat umask=0077 0 1\n"
    ).encode()
    return root, efi, bad_fstab, good_fstab


class EfiValidationTests(unittest.TestCase):
    """验证 EFI 统一核验函数与 plan_efi 安全边界。"""

    def test_invalid_application_blocks_manual_and_automatic_repair(self):
        root, efi, bad, good = _efi_layout()
        esp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = esp / "EFI" / "vendor" / "loader.efi"
        app.parent.mkdir(parents=True)

        def proposal():
            return treatment.boot_change(bad, [root, efi], root,
                                         lambda row: treatment.check_boot_media(row, esp))

        for flags, subsystem in ((0, 10), (0x2002, 10), (2, 3), (2, 11), (2, 12)):
            with self.subTest(flags=flags, subsystem=subsystem):
                data = bytearray(inventory.BootInventory.pe(0x8664))
                data[150:152] = flags.to_bytes(2, "little")
                data[220:222] = subsystem.to_bytes(2, "little")
                app.write_bytes(data)
                with patch("repair.mounted", return_value=nullcontext(esp)):
                    with self.assertRaisesRegex(ValueError, "应用文件头"):
                        repair.check_boot_media("copy", efi)
                self.assertIsNone(proposal())
        app.write_bytes(inventory.BootInventory.pe(0xAA64))
        self.assertEqual(proposal(), good)

    def test_efi_rejects_linked_and_deep_evidence(self):
        esp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = esp / "other"
        source.write_bytes(inventory.BootInventory.pe(0x8664))
        folder = esp / "EFI"
        folder.mkdir()
        deep = folder / "1/2/3/4/5/6"
        deep.mkdir(parents=True)
        (deep / "bootx64.efi").write_bytes(source.read_bytes())
        self.assertFalse(treatment.has_efi(esp))
        link = folder / "vendor.efi"
        try:
            link.symlink_to(source)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertFalse(treatment.has_efi(esp))
        link.unlink()
        link.hardlink_to(source)
        self.assertFalse(treatment.has_efi(esp))

    def test_simple_approval_explains_efi_scope_before_cancel(self):
        root, efi, bad, _ = _efi_layout()
        with (patch("repair.layout", return_value=(None, [root, efi], root)),
              patch("repair.read_config", return_value=bad), patch("repair.check_boot_media"),
              patch("repair.audit") as audit, patch("repair.execute_repair") as execute,
              patch("sys.stdout", new_callable=io.StringIO) as output):
            def cancel():
                text = output.getvalue()
                for part in ("lab-copy", "/etc/fstab", "/boot/efi", efi["path"], "备份",
                             "不验证 UEFI 启动", "[2] 不修复"):
                    self.assertIn(part, text)
                self.assertNotIn("\x1b", text)
                return "2"

            with patch("builtins.input", side_effect=cancel):
                self.assertEqual(repair.simple_case(Path("lab-copy")), 0)
            execute.assert_not_called()
            audit.assert_called_once_with(Path("lab-copy"), "repair-cancelled", bad, bad)

    def test_probe_case_efi_only_and_separate_boot(self):
        root, efi, bad, good = _efi_layout()
        boot = dict(efi, fs="ext4", path="/dev/sda3", uuid="aaaa")
        for data, rows, options in ((bad, [root, efi], [efi]), (good, [root, efi], []),
                                    (bad + b"UUID=aaaa /boot ext4 defaults 0 2\n",
                                     [root, efi, boot], [efi])):
            with self.subTest(data=data), patch("builtins.input", return_value="1"), \
                    patch("sys.stdout", new_callable=io.StringIO) as output, \
                    patch("repair.check_efi") as check_efi, patch("repair.check_kernel") as check_kernel:
                repair.probe_case("copy", rows, root, repair.diagnose(data, rows, root), options)
                check_efi.assert_called_once_with("copy", efi)
                self.assertEqual(check_kernel.call_count, int(boot in rows))
                self.assertIn("EFI 引导文件", output.getvalue())

    def test_probe_case_without_unique_efi_does_not_mount(self):
        root, efi, bad, _ = _efi_layout()
        rows = [root, efi, dict(efi, path="other", uuid="1234-ABCD")]
        with patch("builtins.input", return_value="1"), patch("sys.stdout"), patch("repair.mounted") as mount:
            repair.probe_case("copy", rows, root, repair.diagnose(bad, rows, root), [])
            mount.assert_not_called()

    def test_plan_efi_replaces_c707_7421_to_c707_7420(self):
        root, efi, bad_fstab, good_fstab = _efi_layout()
        after, chosen = repair.plan_efi(bad_fstab, [root, efi], root, "C707-7420")
        self.assertEqual(chosen, efi)
        self.assertEqual(after, good_fstab)
        self.assertEqual(repair.diagnose(after, [root, efi], root).status, "clear")

    def test_candidate_identity_is_checked_before_media_probe(self):
        root, efi, bad, _ = _efi_layout()
        for change in (dict(disk="/dev/sdb"), dict(disk=None), dict(protected=True),
                       dict(conflict=True), dict(device=root["device"]), dict(mounts=["/mnt"])):
            with self.subTest(change=change):
                row = dict(efi, **change)
                with self.assertRaises(ValueError):
                    repair.plan_efi(bad, [root, row], root, row["uuid"])
                with patch("repair.check_boot_media") as probe:
                    self.assertEqual(repair.repair_options("copy", [root, row], root, bad), ([], None))
                    probe.assert_not_called()
                self.assertIsNone(treatment.boot_change(
                    bad, [root, row], root, lambda _: self.fail("不应核验已排除的分区")))

    def test_plan_efi_rejects_invalid_or_protected_candidates(self):
        root, efi, bad_fstab, _ = _efi_layout()
        # 受保护分区、非 vfat 分区、畸形 UUID 均必须拒绝
        for bad_efi in (
            dict(efi, protected=True),
            dict(efi, fs="ext4"),
            dict(efi, uuid="NOT-A-FAT"),
        ):
            with self.subTest(bad_efi=bad_efi), self.assertRaises(ValueError):
                repair.plan_efi(bad_fstab, [root, bad_efi], root, bad_efi["uuid"])

    def test_kernel_evidence_consistent_across_copy_and_direct(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vmlinuz-").write_bytes(b"placeholder")
            (root / "vmlinuz-directory").mkdir()
            kernel = root / "vmlinuz-6.8"
            kernel.touch()
            row = {"fs": "ext4"}
            with patch.object(repair, "mounted", return_value=nullcontext(root)):
                self.assertFalse(treatment.check_boot_media(row, root))
                with self.assertRaisesRegex(ValueError, "非空"):
                    repair.check_boot_media("copy", row)
                kernel.write_bytes(b"kernel")
                self.assertTrue(treatment.check_boot_media(row, root))
                repair.check_boot_media("copy", row)

    def test_check_boot_media_handles_vfat_ext4_and_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp) / "esp"
            efi_dir = esp / "efi" / "BOOT"
            efi_dir.mkdir(parents=True)
            bootx64 = efi_dir / "BOOTX64.EFI"
            # 空文件不构成有效引导文件
            bootx64.write_bytes(b"")
            self.assertFalse(treatment.check_boot_media({"fs": "vfat"}, esp))
            for sample in (b"MZ", inventory.BootInventory.pe(0xAA64)):
                bootx64.write_bytes(sample)
                self.assertFalse(treatment.check_boot_media({"fs": "vfat"}, esp))
            bootx64.write_bytes(inventory.BootInventory.pe(0x8664))
            self.assertTrue(treatment.check_boot_media({"fs": "vfat"}, esp))

            boot_dir = Path(tmp) / "boot"
            boot_dir.mkdir()
            (boot_dir / "vmlinuz-6.8.0").write_bytes(b"kernel")
            self.assertTrue(treatment.check_boot_media({"fs": "ext4"}, boot_dir))
            self.assertFalse(treatment.check_boot_media({"fs": "xfs"}, boot_dir))

    def test_evaluate_boot_handles_efi_only_and_ambiguity(self):
        root, efi, bad_fstab, good_fstab = _efi_layout()
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            etc = work / "etc"
            etc.mkdir()
            fstab = etc / "fstab"
            fstab.write_bytes(bad_fstab)
            with patch("repair.private_file", side_effect=lambda p: p):
                # 唯一有效 EFI 候选可生成方案
                proposal = treatment.evaluate(INDEX["boot"], work, [root, efi], root, lambda r: r["fs"] == "vfat")
                self.assertIsNotNone(proposal)
                self.assertEqual(proposal.after, good_fstab)
                # 缺少 .efi 引导文件时返回 None（证据不足）
                self.assertIsNone(treatment.evaluate(INDEX["boot"], work, [root, efi], root, lambda r: False))
                # 多个 vfat EFI 候选存在歧义时拒绝自动生成方案
                efi2 = dict(efi, path="/dev/sda3", device="8:3", uuid="C707-7422", partuuid="part-efi-2")
                self.assertIsNone(treatment.evaluate(INDEX["boot"], work, [root, efi, efi2], root, lambda r: True))
                # 已匹配时返回 False（无须修复）
                fstab.write_bytes(good_fstab)
                self.assertIs(
                    treatment.evaluate(INDEX["boot"], work, [root, efi], root, lambda r: True),
                    False,
                )


class EfiEntrypointFeedbackTests(unittest.TestCase):
    """验证 direct_repair、independent、selective 和 repair 入口对 EFI 的统一校验与反馈。"""

    def _run_direct(self, root, rows, bad_fstab, *, user_input, has_media=True,
                    recheck_fail_once=False, guided=False, skills=None):
        token = identity(root)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            etc = work / "etc"
            etc.mkdir()
            fstab = etc / "fstab"
            fstab.write_bytes(bad_fstab)

            # 创建真实只读目录树以走 check_boot_media -> has_efi
            esp = work / "esp"
            if has_media:
                (esp / "EFI" / "ubuntu").mkdir(parents=True)
                (esp / "EFI" / "ubuntu" / "grubx64.efi").write_bytes(inventory.BootInventory.pe(0x8664))
            else:
                esp.mkdir()

            orig_eval = treatment.evaluate
            calls = {"n": 0}

            def maybe_fail_eval(rule, path, r_rows, r_root, kernel):
                res = orig_eval(rule, path, r_rows, r_root, kernel)
                if recheck_fail_once and res is False:
                    calls["n"] += 1
                    if calls["n"] == 1:
                        return None
                return res

            def fake_partition(row, write=False, mount_parent=None):
                return nullcontext(esp if row.get("fs") == "vfat" else work)

            buf = io.StringIO()
            with (
                patch.object(labdisk, "direct_target", return_value=(root, rows)),
                patch.object(labdisk, "direct_folder", return_value=work),
                patch.object(labdisk, "locked_case", return_value=nullcontext()),
                patch.object(labdisk, "partition", side_effect=fake_partition),
                patch("treatment.private_file", side_effect=lambda p: p),
                patch("treatment.sync_directory"),
                patch("treatment.evaluate", side_effect=maybe_fail_eval),
                patch("repair.private_file", side_effect=lambda p: p),
                patch("repair.sync_directory"),
                patch("treatment.atomic", side_effect=lambda f, old, new: f.write_bytes(new)),
                patch("builtins.input", return_value=user_input),
                patch("sys.stdout", buf),
            ):
                rc = labdisk.direct_repair(token, guided=guided, skills=skills)
                after = fstab.read_bytes()
                audit_text = (work / "audit.jsonl").read_text() if (work / "audit.jsonl").exists() else ""
                backups = list(work.glob("*.before"))
                return rc, after, audit_text, backups, buf.getvalue()

    def test_direct_repair_efi_cancel(self):
        root, efi, bad_fstab, _ = _efi_layout()
        rc, after, audit_text, backups, out = self._run_direct(root, [root, efi], bad_fstab, user_input="wrong")
        self.assertEqual(rc, 0)
        self.assertEqual(after, bad_fstab)
        self.assertEqual(backups, [])
        self.assertIn("repair-cancelled", audit_text)
        self.assertIn("已取消", out)

    def test_direct_repair_efi_success_distinguishes_unverified_boot(self):
        root, efi, bad_fstab, good_fstab = _efi_layout()
        rc, after, audit_text, backups, out = self._run_direct(root, [root, efi], bad_fstab, user_input="/dev/sda2")
        self.assertEqual(rc, 0)
        self.assertEqual(after, good_fstab)
        self.assertEqual(len(backups), 1)
        self.assertIn("repair-verified", audit_text)
        self.assertIn("回读复查通过", out)
        self.assertIn("尚未验证启动", out)

    def test_direct_repair_efi_rollback_on_recheck_failure(self):
        root, efi, bad_fstab, _ = _efi_layout()
        token = identity(root)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            etc = work / "etc"
            etc.mkdir()
            fstab = etc / "fstab"
            fstab.write_bytes(bad_fstab)
            esp = work / "esp"
            (esp / "EFI" / "ubuntu").mkdir(parents=True)
            (esp / "EFI" / "ubuntu" / "grubx64.efi").write_bytes(inventory.BootInventory.pe(0x8664))

            orig_eval = treatment.evaluate
            calls = {"n": 0}

            def fail_after_write(rule, path, r_rows, r_root, kernel):
                res = orig_eval(rule, path, r_rows, r_root, kernel)
                if res is False:
                    calls["n"] += 1
                    if calls["n"] == 1:
                        return None
                return res

            def fake_partition(row, write=False, mount_parent=None):
                return nullcontext(esp if row.get("fs") == "vfat" else work)

            with (
                patch.object(labdisk, "direct_target", return_value=(root, [root, efi])),
                patch.object(labdisk, "direct_folder", return_value=work),
                patch.object(labdisk, "locked_case", return_value=nullcontext()),
                patch.object(labdisk, "partition", side_effect=fake_partition),
                patch("treatment.private_file", side_effect=lambda p: p),
                patch("treatment.sync_directory"),
                patch("treatment.evaluate", side_effect=fail_after_write),
                patch("repair.private_file", side_effect=lambda p: p),
                patch("repair.sync_directory"),
                patch("treatment.atomic", side_effect=lambda f, old, new: f.write_bytes(new)),
                patch("builtins.input", return_value="/dev/sda2"),
                patch("sys.stdout", io.StringIO()),
            ):
                with self.assertRaisesRegex(ValueError, "已恢复修复前配置"):
                    labdisk.direct_repair(token)
            self.assertEqual(fstab.read_bytes(), bad_fstab)
            self.assertIn("repair-restored", (work / "audit.jsonl").read_text())

    def test_direct_repair_efi_ambiguity_and_guided_feedback(self):
        root, efi, bad_fstab, _ = _efi_layout()
        efi2 = dict(efi, path="/dev/sda3", device="8:3", uuid="C707-7422", partuuid="part-efi-2")
        for guided in (False, True):
            with self.subTest(guided=guided):
                rc, after, audit_text, backups, out = self._run_direct(
                    root, [root, efi, efi2], bad_fstab, user_input="/dev/sda2", guided=guided
                )
                self.assertEqual(rc, 1)
                self.assertEqual(after, bad_fstab)
                self.assertEqual(backups, [])
                self.assertEqual(audit_text, "")
                self.assertTrue(out.strip())

    def test_direct_repair_batch_empty_returns_nonzero(self):
        root, efi, bad_fstab, _ = _efi_layout()
        with patch("agent.batch", return_value=[]):
            rc, after, _, _, _ = self._run_direct(
                root, [root, efi], bad_fstab, user_input="", skills=["repair.boot"]
            )
        self.assertEqual(rc, 1)
        self.assertEqual(after, bad_fstab)

    def test_independent_and_selective_use_check_boot_media(self):
        root, efi, _, _ = _efi_layout()
        captured = {}

        def fake_run(folder, rows, r_root, access, kernel, recheck, guided):
            captured["efi_ok"] = kernel(efi)
            return None

        with (
            patch.object(labdisk, "partition", return_value=nullcontext(Path("/fake"))),
            patch("treatment.check_boot_media", return_value=True) as check,
            patch("treatment.run", side_effect=fake_run),
        ):
            rc = labdisk.independent({}, "tok", root, [root, efi], False)
            self.assertEqual(rc, 1)
            self.assertTrue(captured["efi_ok"])
            check.assert_called_once_with(efi, Path("/fake"))

        # selective.apply_one 同样必须调用 check_boot_media 而非 has_kernel
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            ctx = type("Ctx", (), dict(binding={}, token="tok", disk=None, root=root, folder=work))()
            with (
                patch.object(labdisk, "inspect_target", return_value=(root, None, [root, efi])),
                patch.object(labdisk, "partition", return_value=nullcontext(work)),
                patch("selective.mounted", return_value=nullcontext(work)),
                patch("selective.check_boot_media", return_value=True) as sel_check,
                patch("selective.eligible") as elig,
                patch("sys.stdout", io.StringIO()),
            ):
                def call_kernel(folder, sim, orig, rows, r_root, kernel):
                    self.assertTrue(kernel(efi))
                    return []
                elig.side_effect = call_kernel
                selective.apply_one(ctx)
                sel_check.assert_called_once_with(efi, work)

    def test_repair_options_and_execute_repair_efi_only(self):
        root, efi, bad_fstab, good_fstab = _efi_layout()
        # 唯一有效 EFI 候选返回推荐项
        with patch.object(repair, "check_efi") as check_efi:
            options, rec = repair.repair_options(None, [root, efi], root, bad_fstab)
            self.assertEqual(options, [efi])
            self.assertEqual(rec, efi)
            check_efi.assert_called_once_with(None, efi)

        # 多个候选存在歧义时必须拒绝，不返回可选列表或推荐项
        efi2 = dict(efi, path="/dev/sda3", device="8:3", uuid="C707-7422", partuuid="part-efi-2")
        options, rec = repair.repair_options(None, [root, efi, efi2], root, bad_fstab)
        self.assertEqual(options, [])
        self.assertIsNone(rec)

        # 缺少 .efi 引导文件时不返回推荐
        with patch.object(repair, "check_efi", side_effect=ValueError("缺少 .efi")):
            options, rec = repair.repair_options(None, [root, efi], root, bad_fstab)
            self.assertEqual(options, [])
            self.assertIsNone(rec)

        # execute_repair 针对 EFI-only 返回回读通过但尚未进行 UEFI 启动验证
        req = repair.argparse.Namespace(uuid="C707-7420", simple=False)
        with (
            patch.object(repair, "run"),
            patch.object(repair, "layout", return_value=(None, [root, efi], root)),
            patch.object(repair, "read_config", return_value=good_fstab),
            patch.object(repair, "audit") as audit,
            patch.object(repair, "boot") as boot,
        ):
            msg = repair.execute_repair(req, Path("demo"), (None, [root, efi], root, bad_fstab))
            boot.assert_not_called()
            audit.assert_called_once_with(Path("demo"), "verification-incomplete", good_fstab, good_fstab)
            self.assertIn("尚未进行 UEFI 启动验证", msg)

    def test_execute_repair_with_independent_boot_and_efi_risk(self):
        """有独立 /boot 且仅 /boot/efi 异常时，必须按修复前挂载点复核，不能误走 SeaBIOS。"""
        root, efi, _, _ = _efi_layout()
        boot_part = dict(
            root,
            path="/dev/sda3",
            device="8:3",
            uuid="22222222-2222-2222-2222-222222222222",
            partuuid="part-boot-1",
            label="BOOT",
        )
        rows = [root, efi, boot_part]
        before = (
            f"UUID={root['uuid']} / ext4 defaults 0 1\n"
            f"UUID={boot_part['uuid']} /boot ext4 defaults 0 2\n"
            "UUID=C707-7421 /boot/efi vfat umask=0077 0 1\n"
        ).encode()
        after = (
            f"UUID={root['uuid']} / ext4 defaults 0 1\n"
            f"UUID={boot_part['uuid']} /boot ext4 defaults 0 2\n"
            "UUID=C707-7420 /boot/efi vfat umask=0077 0 1\n"
        ).encode()
        req = repair.argparse.Namespace(uuid="C707-7420", simple=False)
        with (
            patch.object(repair, "run"),
            patch.object(repair, "layout", return_value=(None, rows, root)),
            patch.object(repair, "read_config", return_value=after),
            patch.object(repair, "audit") as audit,
            patch.object(repair, "boot") as boot,
        ):
            msg = repair.execute_repair(req, Path("demo"), (None, rows, root, before))
            boot.assert_not_called()
            audit.assert_called_once_with(Path("demo"), "verification-incomplete", after, after)
            self.assertIn("尚未进行 UEFI 启动验证", msg)

    def test_execute_repair_boot_risk_still_runs_seabios(self):
        """实际修复的是 /boot 时，即使存在 /boot/efi，仍走 SeaBIOS 验证。"""
        root, efi, _, _ = _efi_layout()
        boot_part = dict(
            root,
            path="/dev/sda3",
            device="8:3",
            uuid="22222222-2222-2222-2222-222222222222",
            partuuid="part-boot-1",
            label="BOOT",
        )
        rows = [root, efi, boot_part]
        before = (
            f"UUID={root['uuid']} / ext4 defaults 0 1\n"
            "UUID=33333333-3333-3333-3333-333333333333 /boot ext4 defaults 0 2\n"
            "UUID=C707-7420 /boot/efi vfat umask=0077 0 1\n"
        ).encode()
        after = (
            f"UUID={root['uuid']} / ext4 defaults 0 1\n"
            f"UUID={boot_part['uuid']} /boot ext4 defaults 0 2\n"
            "UUID=C707-7420 /boot/efi vfat umask=0077 0 1\n"
        ).encode()
        req = repair.argparse.Namespace(uuid=boot_part["uuid"], simple=False)
        with (
            patch.object(repair, "run"),
            patch.object(repair, "layout", return_value=(None, rows, root)),
            patch.object(repair, "read_config", return_value=after),
            patch.object(repair, "audit") as audit,
            patch.object(repair, "boot", return_value=True) as boot,
            patch("sys.stdout", io.StringIO()),
        ):
            msg = repair.execute_repair(req, Path("demo"), (None, rows, root, before))
            boot.assert_called_once_with(None, boot_part["uuid"], quiet=False)
            audit.assert_called_once_with(Path("demo"), "verified", after, after, firmware="bios")
            self.assertIn("已能正常启动", msg)
            self.assertIn("传统 BIOS", msg)
            self.assertIn("未验证 UEFI", msg)

    def test_run_explicit_uuid_rejects_multiple_efi_candidates(self):
        """多个 EFI 候选时，repair.run 显式传入 --uuid 不得绕过歧义拒绝。"""
        root, efi, bad_fstab, _ = _efi_layout()
        efi2 = dict(efi, path="/dev/sda3", device="8:3", uuid="C707-7422", partuuid="part-efi-2")
        fake_disk = type("FakeDisk", (), {"stat": lambda self: None})()
        req = repair.argparse.Namespace(
            case="demo", verify=False, rollback=False, uuid="C707-7420", apply=True, simple=False
        )
        with (
            patch.object(repair, "layout", return_value=(fake_disk, [root, efi, efi2], root)),
            patch.object(repair, "read_config", return_value=bad_fstab),
            patch.object(repair, "check_boot_media") as check_media,
            patch("sys.stdout", io.StringIO()),
        ):
            with self.assertRaisesRegex(ValueError, "多个 /boot/efi"):
                repair.run(req, Path("demo"))
            check_media.assert_not_called()

    def test_case_menu_efi_ambiguity_and_missing_efi_prompts(self):
        """菜单在多 EFI 候选时锁定修复并准确提示歧义；单候选缺 .efi 时提示缺引导文件。"""
        root, efi, bad_fstab, _ = _efi_layout()
        efi2 = dict(efi, path="/dev/sda3", device="8:3", uuid="C707-7422", partuuid="part-efi-2")
        args = repair.argparse.Namespace(case="demo", demo=True, source_uuid=None)

        buf = io.StringIO()
        with (
            patch.object(repair, "layout", return_value=(None, [root, efi, efi2], root)),
            patch.object(repair, "read_config", return_value=bad_fstab),
            patch("builtins.input", return_value="0"),
            patch("sys.stdout", buf),
        ):
            repair.case_menu(args, Path("demo"))
        out = buf.getvalue()
        self.assertIn("多个 /boot/efi vfat 候选", out)
        self.assertIn("修复锁定", out)
        self.assertNotIn("选择方案", out)

        buf2 = io.StringIO()
        with (
            patch.object(repair, "layout", return_value=(None, [root, efi], root)),
            patch.object(repair, "read_config", return_value=bad_fstab),
            patch.object(repair, "check_efi", side_effect=ValueError("缺少 .efi")),
            patch("builtins.input", return_value="0"),
            patch("sys.stdout", buf2),
        ):
            repair.case_menu(args, Path("demo"))
        out2 = buf2.getvalue()
        self.assertIn("缺少有效 .efi 引导文件", out2)
        self.assertIn("修复锁定", out2)

    def test_treatment_run_distinguishes_all_reasons_both_modes(self):
        """guided 和非 guided 都必须区分无风险、根未核实、歧义、缺 .efi、其他配置风险和读取失败。"""
        root, efi, bad_fstab, good_fstab = _efi_layout()
        efi2 = dict(efi, path="/dev/sda3", device="8:3", uuid="C707-7422", partuuid="part-efi-2")
        unverified_root_fstab = (
            "UUID=99999999-9999-9999-9999-999999999999 / ext4 defaults 0 1\n"
            "UUID=C707-7421 /boot/efi vfat umask=0077 0 1\n"
        ).encode()
        other_risk_fstab = (
            f"UUID={root['uuid']} / ext4 defaults 0 1\n"
            "UUID=C707-7420 /boot/efi vfat umask=0077 0 1\n"
            "UUID=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa /home ext4 defaults 0 2\n"
        ).encode()

        cases = [
            ("clear", [root, efi], good_fstab, lambda r: True, False, "未发现需要修复"),
            ("root_unverified", [root, efi], unverified_root_fstab, lambda r: True, None, "根分区尚未核实"),
            ("ambiguous", [root, efi, efi2], bad_fstab, lambda r: True, None, "多个 /boot/efi"),
            ("missing_efi", [root, efi], bad_fstab, lambda r: False, None, ".efi"),
            ("other_risk", [root, efi], other_risk_fstab, lambda r: True, False, "其他配置风险"),
            ("read_error", [root, efi], bad_fstab, None, None, "无法读取"),
        ]

        for name, rows, content, kernel_fn, expected_eval, keyword in cases:
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                etc = work / "etc"
                etc.mkdir()
                fstab = etc / "fstab"
                fstab.write_bytes(content)

                def make_kernel(fn):
                    if fn is None:
                        def broken(_row):
                            raise OSError("disk io error")
                        return broken
                    return fn

                with patch("repair.private_file", side_effect=lambda p: p):
                    # 确认 evaluate 三态契约未被改变
                    ev = treatment.evaluate(INDEX["boot"], work, rows, root, make_kernel(kernel_fn))
                    self.assertIs(ev, expected_eval, msg=f"{name}: evaluate 三态异常")

                    for guided in (False, True):
                        buf = io.StringIO()
                        with patch("sys.stdout", buf):
                            res = treatment.run(
                                work, rows, root,
                                lambda _w: nullcontext(work),
                                make_kernel(kernel_fn),
                                lambda: None,
                                guided=guided,
                                selected="repair.boot",
                            )
                        self.assertIsNone(res)
                        self.assertIn(keyword, buf.getvalue(), msg=f"{name} guided={guided}: {buf.getvalue()}")


@unittest.skipUnless(sys.platform == "linux", "Linux repair CLI")
class CopyEfiRollback(unittest.TestCase):
    """只在临时目录走 repair.main；隔离设备、提权、挂载和 root 属主前提。"""

    def setUp(self):
        import json
        self.events = lambda: [json.loads(line) for line in
                               (self.case / "audit.jsonl").read_text().splitlines()]
        self.case = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.disk = self.case / "copy.raw"
        self.disk.write_bytes(b"fixture")
        self.config = self.case / "etc/fstab"
        self.config.parent.mkdir()
        self.root, self.efi, self.bad, self.good = _efi_layout()
        self.rows = [self.root, self.efi]
        self.config.write_bytes(self.bad)
        self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.enterContext(patch("repair.os.umask"))
        self.enterContext(patch("repair.case_path", return_value=self.case))
        self.enterContext(patch("repair.locked_case", return_value=nullcontext()))
        self.enterContext(patch("repair.layout", return_value=(self.disk, self.rows, self.root)))
        self.enterContext(patch("repair.private_file", side_effect=lambda path: path))
        self.enterContext(patch("repair.mounted", side_effect=lambda *args: nullcontext(self.case)))
        self.enterContext(patch("reports.export"))
        self.probe = self.enterContext(patch("repair.check_boot_media"))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("禁止外部进程")))

    def cli(self, *args, answer="demo"):
        # Only the CLI privilege gate is simulated. Audit files belong to the test user.
        from itertools import chain, repeat
        users = chain([0], repeat(self.case.stat().st_uid))
        with (patch("builtins.input", return_value=answer),
              patch("repair.os.geteuid", side_effect=users)):
            return repair.main(["--case", "demo", *args])

    def apply(self):
        self.assertEqual(self.cli("--uuid", self.efi["uuid"], "--apply"), 0)
        self.assertEqual(self.config.read_bytes(), self.good)
        self.probe.assert_called_once_with(self.disk, self.efi)
        backup = self.case / (repair.digest(self.good) + ".bak")
        self.assertEqual(backup.read_bytes(), self.bad)
        return backup

    def test_repair_preview_cancel_and_restore(self):
        self.assertEqual(self.cli("--uuid", self.efi["uuid"]), 0)
        self.assertFalse(list(self.case.glob("*.bak")))
        self.assertEqual(self.config.read_bytes(), self.bad)
        self.probe.reset_mock()
        backup = self.apply()
        self.assertEqual(self.cli("--rollback"), 0)
        self.assertEqual(self.config.read_bytes(), self.good)
        with self.assertRaisesRegex(ValueError, "取消"):
            self.cli("--rollback", "--apply", answer="wrong")
        self.assertEqual(self.config.read_bytes(), self.good)
        self.assertEqual(self.cli("--rollback", "--apply"), 0)
        self.assertEqual(self.config.read_bytes(), self.bad)
        self.assertEqual(backup.read_bytes(), self.bad)
        self.assertEqual([e["action"] for e in self.events()],
                         ["repair-begin", "repair", "rollback-cancelled", "rollback-begin", "rollback"])

    def test_incomplete_audit_and_injection_cannot_authorize_restore(self):
        self.apply()
        with self.assertRaisesRegex(ValueError, "不支持注入"):
            repair.run(SimpleNamespace(verify=False, rollback=True, inject=True,
                                       case="demo", apply=True), self.case)
        path = self.case / "audit.jsonl"
        path.write_bytes(path.read_bytes().splitlines(keepends=True)[0])
        with self.assertRaisesRegex(ValueError, "审计"):
            self.cli("--rollback", "--apply")
        self.assertEqual(self.config.read_bytes(), self.good)

    def test_backup_uuid_tampering_stops_before_write(self):
        backup = self.apply()
        backup.write_bytes(self.bad.replace(b"C707-7421", b"C707-9999"))
        with self.assertRaisesRegex(ValueError, "审计"):
            self.cli("--rollback", "--apply")
        self.assertEqual(self.config.read_bytes(), self.good)
        self.assertEqual(len(self.events()), 2)

    def test_ext4_rollback_needs_completed_repair_and_original_uuid(self):
        self.efi.update(fs="ext4", uuid="22222222-2222-2222-2222-222222222222", label="BOOT")
        old = b"33333333-3333-3333-3333-333333333333"
        self.bad = self.bad.splitlines(keepends=True)[0] + b"UUID=" + old + b" /boot ext4 defaults 0 2\n"
        self.good = self.bad.replace(old, self.efi["uuid"].encode())
        self.config.write_bytes(self.bad)
        backup = self.apply()
        log = self.case / "audit.jsonl"
        complete = log.read_bytes()
        self.assertEqual(self.cli("--rollback"), 0)
        with self.assertRaisesRegex(ValueError, "取消"):
            self.cli("--rollback", "--apply", answer="")
        self.assertEqual(self.config.read_bytes(), self.good)
        for invalid in (complete.splitlines(keepends=True)[0], b"{invalid}", b""):
            log.write_bytes(invalid)
            with self.assertRaisesRegex(ValueError, "审计"):
                self.cli("--rollback", "--apply")
            self.assertEqual(self.config.read_bytes(), self.good)
        log.write_bytes(complete)
        backup.write_bytes(self.bad.replace(old, b"44444444-4444-4444-4444-444444444444"))
        with self.assertRaisesRegex(ValueError, "审计"):
            self.cli("--rollback", "--apply")
        self.assertEqual(self.config.read_bytes(), self.good)
        self.assertEqual(log.read_bytes(), complete)
        backup.write_bytes(self.bad)
        self.assertEqual(self.cli("--rollback", "--apply"), 0)
        self.assertEqual(self.config.read_bytes(), self.bad)
        self.assertEqual(self.events()[-1]["action"], "rollback")

    def test_separate_boot_preserved_and_ambiguous_efi_refused(self):
        self.rows.append(dict(self.efi, device="8:3", path="p3", uuid="aaaa", fs="ext4"))
        self.bad += b"UUID=aaaa /boot ext4 defaults 0 2\n"
        self.good += b"UUID=aaaa /boot ext4 defaults 0 2\n"
        self.config.write_bytes(self.bad)
        self.apply()
        self.rows.append(dict(self.efi, path="p4", device="8:4", uuid="ABCD-0001"))
        with self.assertRaises(ValueError):
            self.cli("--rollback", "--apply")
        self.assertEqual(self.config.read_bytes(), self.good)
        self.rows.pop()
        self.assertEqual(self.cli("--rollback", "--apply"), 0)
        self.assertEqual(self.config.read_bytes(), self.bad)


if __name__ == "__main__":
    unittest.main()
