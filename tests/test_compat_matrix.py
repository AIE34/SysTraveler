"""跨发行版兼容性自动回归矩阵单元测试（仅在独立临时目录中运行）。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
SRC_DIR = REPO_ROOT / "src"
for _p in (SCRIPTS_DIR, SRC_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import compat_matrix as cm  # noqa: E402
import uefi_lab  # noqa: E402


class TestCompatMatrix(unittest.TestCase):
    """验证 7 类发行版/文件系统样本矩阵及严格双表分指标（已移除 winrescue 与独立 sandbox_lab）。"""

    def _make_raw_image(self, path: Path, payload: bytes = b"synthetic-raw-image-" * 64) -> str:
        path.write_bytes(payload)
        if sys.platform != "win32":
            path.chmod(0o444)
        return hashlib.sha256(payload).hexdigest()

    def _efi_meta(self) -> dict:
        root_row = {
            "path": "vda2", "fs": "ext4",
            "uuid": "11111111-1111-4111-8111-111111111111",
            "partuuid": "synthetic-p-root", "protected": False,
        }
        esp_row = {
            "path": "vda1", "fs": "vfat",
            "uuid": "ABCD-1234",
            "partuuid": "synthetic-p-esp", "protected": False,
        }
        return {"rows": [root_row, esp_row], "root": root_row}

    def _healthy_guest_files(self) -> dict[str, bytes]:
        return {
            "etc/fstab": (
                "UUID=11111111-1111-4111-8111-111111111111 / ext4 defaults 0 1\n"
                "UUID=ABCD-1234 /boot/efi vfat umask=0077 0 1\n"
            ).encode("utf-8"),
            "etc/hostname": b"sandbox-ubuntu\n",
            "etc/hosts": b"127.0.0.1 localhost\n127.0.1.1 sandbox-ubuntu\n",
            "etc/default/keyboard": b'XKBMODEL="pc105"\nXKBLAYOUT="us"\n',
        }

    def test_core_samples_cover_required_distros(self):
        ids = {spec.id for spec in cm.CORE_SAMPLES}
        expected = {
            "ubuntu-24.04-ext4",
            "debian-13-ext4",
            "openeuler-24.03-xfs",
            "rocky-9-xfs-lvm",
            "fedora-btrfs",
            "arch-ext4",
            "windows-11-ntfs",
        }
        self.assertTrue(expected.issubset(ids), f"缺少样本: {expected - ids}")

    def test_synthetic_matrix_end_to_end(self):
        with tempfile.TemporaryDirectory(prefix="syst-compat-ut-") as tmp:
            workdir = Path(tmp)
            report = cm.run_matrix(workdir=workdir, timeout_sec=30.0, mode="synthetic")

            self.assertEqual(report["schema"], cm.SCHEMA_VERSION)
            self.assertIn("synthetic", report["tables"])
            self.assertIn("image_qemu", report["tables"])

            syn_rows = report["tables"]["synthetic"]
            self.assertEqual(len(syn_rows), len(cm.CORE_SAMPLES))
            for row in syn_rows:
                with self.subTest(sample=row["id"]):
                    self.assertEqual(row["table"], "synthetic")
                    self.assertEqual(row["status"], "passed", f"{row['id']} 失败: {row.get('error')}")
                    self.assertTrue(row["recognition"]["passed"])
                    self.assertTrue(row["diagnosis"]["passed"])
                    self.assertEqual(row["false_modifications"], 0)
                    self.assertFalse(row["boot_verification"]["executed"])
                    self.assertEqual(row["boot_verification"]["status"], "not_run")
                    if row["id"] == "windows-11-ntfs":
                        self.assertFalse(row["repair"]["applicable"])
                        self.assertIn("仅支持已识别的 Linux", row["diagnosis"]["assessment"])
                    else:
                        self.assertTrue(row["injection"]["performed"])
                        self.assertTrue(row["repair"]["verified"])
                        self.assertTrue(row["repair"]["readback_ok"])
                        self.assertTrue(row["repair"]["backup_verified"])
                        self.assertTrue(row["rollback"]["restored_ok"])
                        self.assertIn("repair-restored", row["rollback"]["audit_events"])

            # 表 B（image_qemu）未提供镜像时全部为 not_run，且真实指标分母为 0
            img_rows = report["tables"]["image_qemu"]
            self.assertEqual(len(img_rows), len(cm.CORE_SAMPLES))
            self.assertTrue(all(r["status"] == "not_run" for r in img_rows))

            sim_m = report["metrics"]["simulated"]
            real_m = report["metrics"]["real"]
            self.assertEqual(sim_m["recognition_rate"]["numerator"], 7)
            self.assertEqual(sim_m["recognition_rate"]["denominator"], 7)
            self.assertEqual(sim_m["auto_repair_success_rate"]["numerator"], 6)
            self.assertEqual(sim_m["auto_repair_success_rate"]["denominator"], 6)
            self.assertEqual(sim_m["post_repair_boot_success_rate"]["denominator"], 0)
            self.assertIsNone(sim_m["post_repair_boot_success_rate"]["rate"])
            self.assertEqual(sim_m["false_modifications"], 0)

            self.assertEqual(real_m["recognition_rate"]["denominator"], 0)
            self.assertEqual(real_m["auto_repair_success_rate"]["denominator"], 0)
            self.assertEqual(real_m["post_repair_boot_success_rate"]["denominator"], 0)
            self.assertIsNone(real_m["post_repair_boot_success_rate"]["rate"])
            # 真实镜像未测时，误修改次数同样不得虚报为 0，应为 None / N/A
            self.assertIsNone(real_m["false_modifications"])
            self.assertEqual(real_m["false_modifications_label"], "N/A (0/0, 未测)")

    def test_metrics_separate_simulated_and_real_and_exclude_untested(self):
        syn = [
            {
                "status": "passed",
                "recognition": {"applicable": True, "passed": True},
                "repair": {"applicable": True, "verified": True},
                "boot_verification": {"executed": False, "kind": "post_repair_boot", "status": "not_run"},
                "false_modifications": 0,
            },
            {
                "status": "skipped",
                "recognition": {"applicable": True, "passed": None},
                "repair": {"applicable": True, "verified": None},
                "boot_verification": {"executed": False, "kind": "post_repair_boot", "status": "skipped"},
                "false_modifications": 0,
            },
        ]
        img = [
            {
                "status": "passed",
                "recognition": {"applicable": False, "passed": None},
                "repair": {"applicable": False, "verified": None},
                "boot_verification": {"executed": True, "kind": "existing_boot", "status": "passed"},
                "false_modifications": 0,
            },
            {
                "status": "failed",
                "recognition": {"applicable": True, "passed": True},
                "repair": {"applicable": True, "verified": True},
                "boot_verification": {"executed": True, "kind": "post_repair_boot", "status": "failed"},
                "false_modifications": 1,
            },
        ]
        metrics = cm.compute_metrics(syn, img)
        self.assertEqual(metrics["simulated"]["recognition_rate"]["numerator"], 1)
        self.assertEqual(metrics["simulated"]["recognition_rate"]["denominator"], 1)
        self.assertEqual(metrics["simulated"]["post_repair_boot_success_rate"]["denominator"], 0)
        self.assertEqual(metrics["simulated"]["false_modifications"], 0)

        # existing_boot 不计入修复后启动成功率分母
        self.assertEqual(metrics["real"]["post_repair_boot_success_rate"]["numerator"], 0)
        self.assertEqual(metrics["real"]["post_repair_boot_success_rate"]["denominator"], 1)
        self.assertEqual(metrics["real"]["post_repair_boot_success_rate"]["rate"], 0.0)
        self.assertEqual(metrics["real"]["false_modifications"], 1)

    def test_manifest_validation_and_explicit_opt_in_confirmation(self):
        with tempfile.TemporaryDirectory(prefix="syst-compat-mf-") as tmp:
            base = Path(tmp)
            img = base / "sample.raw"
            digest = self._make_raw_image(img)
            bad_ext = base / "sample.qcow2"
            bad_ext_digest = self._make_raw_image(bad_ext)

            manifest_file = base / "manifest.json"
            manifest_data = {
                "images": [
                    {
                        "id": "bad-rw-flag",
                        "distro": "Ubuntu 24.04",
                        "filesystem": "ext4",
                        "layout": "gpt",
                        "image_path": str(img),
                        "sha256": digest,
                        "readonly": False,
                    },
                    {
                        "id": "bad-digest",
                        "distro": "Debian 13",
                        "filesystem": "ext4",
                        "layout": "gpt",
                        "image_path": str(img),
                        "sha256": "0" * 64,
                        "readonly": True,
                    },
                    {
                        "id": "bad-ext",
                        "distro": "Fedora",
                        "filesystem": "btrfs",
                        "layout": "gpt",
                        "image_path": str(bad_ext),
                        "sha256": bad_ext_digest,
                        "readonly": True,
                    },
                    {
                        "id": "valid-raw",
                        "distro": "Ubuntu 24.04",
                        "filesystem": "ext4",
                        "layout": "gpt",
                        "image_path": str(img),
                        "sha256": digest,
                        "readonly": True,
                    },
                ]
            }
            manifest_file.write_text(json.dumps(manifest_data), encoding="utf-8")
            entries = cm.load_manifest(manifest_file)

            if sys.platform != "win32":
                img.chmod(0o600)
                valid, reason = cm._validate_manifest_entry(entries[-1])
                self.assertFalse(valid)
                self.assertIn("写权限", reason)
                img.chmod(0o444)

            # 1) 未显式 opt-in 时必须保持 not_run，不创建副本
            rows_no_optin = cm.run_manifest_entries(entries, base / "w1", 10.0)
            by_id = {r["id"]: r for r in rows_no_optin}
            self.assertEqual(by_id["bad-rw-flag"]["status"], "blocked")
            self.assertEqual(by_id["bad-digest"]["status"], "blocked")
            self.assertEqual(by_id["bad-ext"]["status"], "blocked")
            self.assertEqual(by_id["valid-raw"]["status"], "not_run")
            self.assertFalse((base / "w1" / "image_qemu" / "valid-raw").exists())

            # 2) 有 opt-in 但缺少有效确认时必须 blocked，不创建副本（即使 stdin 伪装成 tty 也不回退交互）
            with mock.patch.object(cm.sys.stdin, "isatty", return_value=True), \
                    mock.patch("builtins.input", side_effect=AssertionError("不得回退交互提示")):
                rows_no_confirm = cm.run_manifest_entries(
                    entries, base / "w2", 10.0, allow_real_images=True, confirm_token="WRONG",
                )
            by_id2 = {r["id"]: r for r in rows_no_confirm}
            self.assertEqual(by_id2["valid-raw"]["status"], "blocked")
            self.assertFalse((base / "w2" / "image_qemu" / "valid-raw").exists())

    def test_image_entries_skip_without_sandbox_lab_runner(self):
        with tempfile.TemporaryDirectory(prefix="syst-compat-skip-") as tmp:
            base = Path(tmp)
            img = base / "sample.raw"
            before_sha = self._make_raw_image(img)
            entry = {
                "id": "skip-no-sandbox",
                "distro": "Ubuntu 24.04",
                "filesystem": "ext4",
                "layout": "gpt",
                "image_path": str(img),
                "sha256": before_sha,
                "readonly": True,
                "fault": "efi_c707",
            }
            rows = cm.run_manifest_entries(
                [entry],
                base / "work",
                10.0,
                allow_real_images=True,
                confirm_token=cm.CONFIRM_IMAGE_MATRIX_PHRASE,
                image_action="fault_cycle",
            )
            self.assertEqual(rows[0]["status"], "skipped")
            self.assertIn("sandbox_lab", rows[0]["boot_verification"]["evidence"])
            real_m = cm.compute_metrics([], rows)["real"]
            self.assertEqual(real_m["post_repair_boot_success_rate"]["denominator"], 0)
            self.assertEqual(hashlib.sha256(img.read_bytes()).hexdigest(), before_sha)

    def test_cli_outputs_json_evidence_file(self):
        with tempfile.TemporaryDirectory(prefix="syst-compat-cli-") as tmp:
            base = Path(tmp)
            out_file = base / "evidence.json"
            rc = cm.main(["--workdir", str(base / "work"), "--output", str(out_file), "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], cm.SCHEMA_VERSION)
            self.assertEqual(len(data["tables"]["synthetic"]), len(cm.CORE_SAMPLES))
            self.assertIsNone(data["metrics"]["simulated"]["recognition_rate"]["rate"])
            self.assertIsNone(data["metrics"]["real"]["post_repair_boot_success_rate"]["rate"])


if __name__ == "__main__":
    unittest.main()
