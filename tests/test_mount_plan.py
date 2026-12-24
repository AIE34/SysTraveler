"""挂载引用扩展规划器（src/mount_plan.py）与 treatment 集成的模拟单元测试。"""
from contextlib import contextmanager
import hashlib
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import mount_plan
import remedies
import repair
import treatment


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class MountPlanTests(unittest.TestCase):
    def setUp(self):
        self.root_uuid = "11111111-1111-4111-8111-111111111111"
        self.root_part = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        self.boot_uuid = "22222222-2222-4222-8222-222222222222"
        self.boot_part = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        self.efi_uuid = "12AB-34CD"
        self.efi_part = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        self.data_uuid = "33333333-3333-4333-8333-333333333333"
        self.data_part = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        self.swap_uuid = "44444444-4444-4444-8444-444444444444"
        self.swap_part = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

        self.root = dict(
            path="sda2", fs="ext4", uuid=self.root_uuid, partuuid=self.root_part,
            label="root", partlabel="ROOT", protected=False,
        )
        self.boot = dict(
            path="sda3", fs="ext4", uuid=self.boot_uuid, partuuid=self.boot_part,
            label="boot", partlabel="BOOT", protected=False,
        )
        self.efi = dict(
            path="sda1", fs="vfat", uuid=self.efi_uuid, partuuid=self.efi_part,
            label="EFI", partlabel="ESP", protected=False,
        )
        self.data = dict(
            path="sda4", fs="ext4", uuid=self.data_uuid, partuuid=self.data_part,
            label="data", partlabel="DATA", protected=False,
        )
        self.swap = dict(
            path="sda5", fs="swap", uuid=self.swap_uuid, partuuid=self.swap_part,
            label="swap", partlabel="SWAP", protected=False,
        )
        self.rows = [self.efi, self.root, self.boot, self.data, self.swap]

    def _ev(self, snapshot: str, *, trusted=True, target_uuid=None, target_part=None,
            target_path="sda2", sha256=None, source="trusted_snapshot"):
        return mount_plan.BindingEvidence(
            source=source,
            target_uuid=self.root_uuid if target_uuid is None else target_uuid,
            target_partuuid=self.root_part if target_part is None else target_part,
            target_path=target_path,
            fstab=snapshot,
            trusted=trusted,
            sha256=_sha256(snapshot) if sha256 is None else sha256,
        )

    def test_no_evidence_refuses_sole_same_fs_candidate(self):
        """即使同盘只有一个空闲同文件系统分区，无独立绑定证据也必须拒绝猜测。"""
        fstab = (
            f"UUID={self.root_uuid} / ext4 defaults 0 1\n"
            "UUID=99999999-9999-4999-8999-999999999999 /data ext4 defaults 0 2\n"
        )
        mp = mount_plan.plan_mounts(fstab, [self.root, self.data], self.root)
        self.assertEqual(mp.status, "refused")
        self.assertIsNone(mp.after)
        self.assertEqual(len(mp.refused), 1)
        self.assertEqual(mp.refused[0]["reason_code"], "no_evidence")

    def test_repair_all_roles_and_reference_keys_with_trusted_evidence(self):
        """在可信绑定证据下支持 root/boot/efi/data/swap 及 UUID/PARTUUID/LABEL/PARTLABEL。"""
        cases = [
            ("root", f"PARTUUID=00000000-0000-4000-8000-000000000000 / ext4 defaults 0 1\n",
             f"UUID={self.root_uuid} / ext4 defaults 0 1\n",
             f"PARTUUID={self.root_part}"),
            ("swap", f"UUID={self.root_uuid} / ext4 defaults 0 1\nLABEL=OLD_SWAP none swap sw 0 0\n",
             f"PARTUUID={self.swap_part} none swap sw 0 0\n",
             f"LABEL={self.swap['label']}"),
            ("data", f"UUID={self.root_uuid} / ext4 defaults 0 1\nPARTLABEL=OLD_DATA /data ext4 defaults 0 2\n",
             f"UUID={self.data_uuid} /data ext4 defaults 0 2\n",
             f"PARTLABEL={self.data['partlabel']}"),
            ("boot", f"UUID={self.root_uuid} / ext4 defaults 0 1\nUUID=00000000-0000-4000-8000-000000000001 /boot ext4 defaults 0 2\n",
             f"PARTUUID={self.boot_part} /boot ext4 defaults 0 2\n",
             f"UUID={self.boot_uuid}"),
            ("efi", f"UUID={self.root_uuid} / ext4 defaults 0 1\nUUID=0000-0000 /boot/efi vfat umask=0077 0 1\n",
             f"PARTUUID={self.efi_part} /boot/efi vfat umask=0077 0 1\n",
             f"UUID={self.efi_uuid}"),
        ]
        for role, fstab, snapshot, expected_ref in cases:
            with self.subTest(role=role):
                mp = mount_plan.plan_mounts(
                    fstab, self.rows, self.root,
                    evidence=[self._ev(snapshot)],
                    media_check=lambda r: True,
                )
                self.assertEqual(mp.status, "plan")
                self.assertEqual(len(mp.changes), 1)
                self.assertEqual(mp.changes[0].role, role)
                self.assertEqual(mp.changes[0].new_reference, expected_ref)
                self.assertIn(expected_ref, mp.after.decode("utf-8"))

    def test_untrusted_target_mismatch_and_digest_mismatch(self):
        fstab = (
            f"UUID={self.root_uuid} / ext4 defaults 0 1\n"
            "UUID=99999999-9999-4999-8999-999999999999 /data ext4 defaults 0 2\n"
        )
        snap = f"PARTUUID={self.data_part} /data ext4 defaults 0 2\n"
        checks = [
            (self._ev(snap, trusted=False), "untrusted_evidence"),
            (self._ev(snap, target_uuid="deadbeef-dead-4ead-8ead-deadbeefdead"), "evidence_target_mismatch"),
            (self._ev(snap, target_part="deadbeef-dead-4ead-8ead-deadbeef0000"), "evidence_target_mismatch"),
            (self._ev(snap, target_path="sdb2"), "evidence_target_mismatch"),
            (self._ev(snap, sha256="0" * 64), "evidence_digest_mismatch"),
        ]
        for ev, expected_code in checks:
            with self.subTest(expected_code=expected_code):
                mp = mount_plan.plan_mounts(fstab, self.rows, self.root, evidence=[ev])
                self.assertEqual(mp.status, "refused")
                self.assertEqual(mp.refused[0]["reason_code"], expected_code)

    def test_conflict_cross_disk_protected_duplicate_and_optional(self):
        fstab = (
            f"UUID={self.root_uuid} / ext4 defaults 0 1\n"
            "UUID=99999999-9999-4999-8999-999999999999 /data ext4 defaults 0 2\n"
        )
        # 1. 多份可信证据冲突
        ev1 = self._ev(f"PARTUUID={self.data_part} /data ext4 defaults 0 2\n", source="snap1")
        ev2 = self._ev(f"PARTUUID={self.boot_part} /data ext4 defaults 0 2\n", source="snap2")
        mp = mount_plan.plan_mounts(fstab, self.rows, self.root, evidence=[ev1, ev2])
        self.assertEqual(mp.refused[0]["reason_code"], "evidence_conflict")

        # 2. 跨盘分区拒绝
        other_disk_data = dict(self.data, path="sdb4")
        mp = mount_plan.plan_mounts(
            fstab, [self.root, other_disk_data], self.root,
            evidence=[self._ev(f"PARTUUID={self.data_part} /data ext4 defaults 0 2\n")],
        )
        self.assertEqual(mp.refused[0]["reason_code"], "cross_disk")

        # 3. 受保护分区拒绝
        protected_data = dict(self.data, protected=True)
        mp = mount_plan.plan_mounts(
            fstab, [self.root, protected_data], self.root,
            evidence=[self._ev(f"PARTUUID={self.data_part} /data ext4 defaults 0 2\n")],
        )
        self.assertEqual(mp.refused[0]["reason_code"], "protected_target")

        # 4. 重复挂载点拒绝
        dup_fstab = fstab + "UUID=77777777-7777-4777-8777-777777777777 /data ext4 defaults 0 2\n"
        mp = mount_plan.plan_mounts(dup_fstab, self.rows, self.root, evidence=[ev1])
        self.assertEqual(mp.status, "refused")
        self.assertTrue(any(r["reason_code"] == "duplicate_mount" for r in mp.refused))

        # 5. 可选挂载（nofail）跳过
        opt_fstab = (
            f"UUID={self.root_uuid} / ext4 defaults 0 1\n"
            "UUID=99999999-9999-4999-8999-999999999999 /data ext4 defaults,nofail 0 2\n"
        )
        mp = mount_plan.plan_mounts(opt_fstab, self.rows, self.root)
        self.assertEqual(mp.status, "clear")
        self.assertEqual(mp.entries[1]["reason_code"], "optional_skipped")

    def test_identity_conflict_switches_to_unique_key_only_with_evidence(self):
        """重复 LABEL 时无证据必须拒绝；有可信证据则切换到唯一引用键。"""
        dup1 = dict(self.data, path="sda4", label="dup")
        dup2 = dict(self.data, path="sda6", uuid="55555555-5555-4555-8555-555555555555",
                    partuuid="ffffffff-ffff-4fff-8fff-ffffffffffff", label="dup")
        rows = [self.root, dup1, dup2]
        fstab = f"UUID={self.root_uuid} / ext4 defaults 0 1\nLABEL=dup /data ext4 defaults 0 2\n"

        mp_no_ev = mount_plan.plan_mounts(fstab, rows, self.root)
        self.assertEqual(mp_no_ev.status, "refused")
        self.assertEqual(mp_no_ev.refused[0]["reason_code"], "identity_conflict")

        ev = self._ev(f"PARTUUID={self.data_part} /data ext4 defaults 0 2\n")
        mp_ev = mount_plan.plan_mounts(fstab, rows, self.root, evidence=[ev])
        self.assertEqual(mp_ev.status, "plan")
        self.assertEqual(mp_ev.changes[0].new_reference, f"PARTUUID={self.data_part}")

    def test_boot_and_efi_missing_media_refused(self):
        fstab = (
            f"UUID={self.root_uuid} / ext4 defaults 0 1\n"
            "UUID=0000-0000 /boot/efi vfat umask=0077 0 1\n"
        )
        ev = self._ev(f"PARTUUID={self.efi_part} /boot/efi vfat umask=0077 0 1\n")
        mp = mount_plan.plan_mounts(fstab, self.rows, self.root, evidence=[ev], media_check=lambda r: False)
        self.assertEqual(mp.status, "refused")
        self.assertEqual(mp.refused[0]["reason_code"], "missing_boot_media")

    def test_treatment_execute_mount_approval_backup_rollback_and_audit(self):
        """验证接入 treatment 的审批、重算、备份、失败回退与审计流程。"""
        fstab = (
            f"UUID={self.root_uuid} / ext4 defaults 0 1\n"
            "UUID=99999999-9999-4999-8999-999999999999 /data ext4 defaults 0 2\n"
        )
        ev = [self._ev(f"PARTUUID={self.data_part} /data ext4 defaults 0 2\n")]

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc = base / "etc"
            etc.mkdir()
            fstab_file = etc / "fstab"
            fstab_file.write_bytes(fstab.encode("utf-8"))
            folder = base / "audit"
            folder.mkdir()

            @contextmanager
            def access(_write):
                yield base

            rule = remedies.INDEX["boot"]
            with (
                patch.object(repair, "private_file", side_effect=lambda p: p),
                patch.object(repair, "sync_directory"),
                patch.object(mount_plan, "private_file", side_effect=lambda p: p),
                patch.object(mount_plan, "sync_directory"),
                patch.object(treatment, "private_file", side_effect=lambda p: p),
                patch.object(treatment, "sync_directory"),
                patch.object(repair, "audit") as mock_audit,
                patch.object(mount_plan, "audit", mock_audit),
                patch.object(treatment, "audit", mock_audit),
                patch.object(repair.os, "fchown", create=True),
                patch("repair.shutil.copystat"),
            ):
                proposal = treatment.evaluate_mount(rule, base, self.rows, self.root, None, evidence=ev)
                self.assertIsInstance(proposal, treatment.Proposal)

                # 取消写入
                self.assertFalse(
                    treatment.execute_mount(
                        folder, proposal, self.rows, self.root, access, None,
                        approve=lambda _item: False, recheck=lambda: None, evidence=ev,
                    )
                )
                self.assertEqual(fstab_file.read_bytes(), fstab.encode("utf-8"))
                self.assertEqual(mock_audit.call_args.args[1], "repair-cancelled")

                # 正常批准写入并生成备份与审计
                self.assertTrue(
                    treatment.execute_mount(
                        folder, proposal, self.rows, self.root, access, None,
                        approve=lambda _item: True, recheck=lambda: None, evidence=ev,
                    )
                )
                self.assertIn(f"UUID={self.data_uuid}".encode("utf-8"), fstab_file.read_bytes())
                self.assertEqual(mock_audit.call_args.args[1], "repair-verified")
                backup = folder / (repair.digest(proposal.before) + ".before")
                self.assertEqual(backup.read_bytes(), proposal.before)

    def test_cli_offline_dry_run_json(self):
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            code = mount_plan.main([])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema"], mount_plan.SCHEMA)
        self.assertTrue(payload["read_only"])
        self.assertEqual(payload["status"], "plan")
        self.assertEqual(len(payload["proposals"]), 1)
        self.assertEqual(len(payload["refused"]), 1)
        self.assertEqual(payload["refused"][0]["reason_code"], "evidence_unresolved")


if __name__ == "__main__":
    unittest.main()
