import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import labdisk


class LabVolumeTests(unittest.TestCase):
    def setUp(self):
        self.root = dict(path="p1", uuid="root", label="ROOT", fs="ext4", protected=False)
        self.boot = dict(path="p16", uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                         label="BOOT", fs="ext4", protected=False)
        self.rows = [self.root, self.boot]
        self.clean = b"LABEL=ROOT / ext4 defaults 0 1\nLABEL=BOOT /boot ext4 defaults 0 2\n"

    def change(self, data, inject):
        return labdisk.changes(data, self.clean, self.rows, self.root, self.boot, inject)

    def test_roundtrip_original_bytes(self):
        bad = self.change(self.clean, True)
        self.assertNotEqual(self.clean, bad)
        self.assertEqual(self.change(bad, False), self.clean)

    def test_external_edits_block_restore(self):
        bad = self.change(self.clean, True)
        with self.assertRaises(ValueError):
            self.change(bad + b"# changed\n", False)

    def test_unrelated_config_blocks_injection(self):
        with self.assertRaises(ValueError):
            self.change(self.clean + b"# changed\n", True)

    def test_conflicting_disk_refused(self):
        self.rows.append(dict(self.boot, path="p17"))
        with self.assertRaises(ValueError):
            self.change(self.clean, True)

    def test_no_write_before_backup_check(self):
        with (patch.object(labdisk, "inspect_target", return_value=(self.root, self.boot, self.rows)),
              patch.object(labdisk, "current", return_value=self.clean),
              patch.object(labdisk, "original_config", return_value=self.clean),
              patch.object(labdisk, "verified_backup", side_effect=ValueError("backup")),
              patch.object(labdisk, "atomic") as write, patch("sys.stdout", io.StringIO())):
            self.root["disk"] = "test"
            with self.assertRaisesRegex(ValueError, "backup"):
                labdisk.perform({}, "id", "inject")
            write.assert_not_called()

    def test_lab_cli_passes_selected_identity(self):
        with (patch.object(labdisk.sys, "platform", "linux"),
              patch.object(labdisk.os, "geteuid", return_value=1000, create=True),
              patch.object(labdisk.subprocess, "call", return_value=0) as call):
            self.assertEqual(labdisk.main(["repair", "selected"]), 0)
            self.assertEqual(call.call_args.args[0][-3:], ["lab", "repair", "selected"])

    def test_direct_target_accepts_dual_boot_and_rejects_unsafe(self):
        from simulation import identity
        root = dict(path="/dev/nvme0n1p5", disk="/dev/nvme0n1", device="259:5", type="part",
                    size=40 * 2**30, uuid="11111111-1111-1111-1111-111111111111",
                    partuuid="p-root", fs="ext4", os={"id": "ubuntu"}, selectable=True,
                    protected=False, mounts=[], ro=False)
        win = dict(path="/dev/nvme0n1p3", disk="/dev/nvme0n1", device="259:3", type="part",
                   size=200 * 2**30, uuid="win-uuid", partuuid="p-win", fs="ntfs",
                   os={"id": "windows"}, selectable=False, protected=False, mounts=[], ro=False)
        boot = dict(path="/dev/nvme0n1p4", disk="/dev/nvme0n1", device="259:4", type="part",
                    size=2**30, uuid="22222222-2222-2222-2222-222222222222",
                    partuuid="p-boot", fs="ext4", os=None, selectable=False,
                    protected=False, mounts=[], ro=False)
        token = identity(root)
        with patch.object(labdisk, "inventory"), patch.object(labdisk, "discover", return_value=[win, boot, root]):
            found, siblings = labdisk.direct_target(token)
            self.assertEqual(found["path"], "/dev/nvme0n1p5")
            self.assertEqual(len(siblings), 3)
        # 挂载中、只读、受保护或同盘存在重复 UUID 均拒绝
        for bad in (dict(root, mounts=["/mnt"]), dict(root, ro=True), dict(root, protected=True),
                    dict(root, fs="xfs")):
            with patch.object(labdisk, "inventory"), patch.object(labdisk, "discover", return_value=[bad]):
                with self.assertRaises(ValueError):
                    labdisk.direct_target(identity(bad))
        dup = dict(boot, uuid=root["uuid"])
        with patch.object(labdisk, "inventory"), patch.object(labdisk, "discover", return_value=[root, dup]):
            with self.assertRaises(ValueError):
                labdisk.direct_target(token)

    def test_direct_repair_requires_exact_path_confirmation(self):
        import tempfile
        from contextlib import nullcontext
        from simulation import identity
        root = dict(path="/dev/sda2", disk="/dev/sda", device="8:2", type="part",
                    size=20 * 2**30, uuid="11111111-1111-1111-1111-111111111111",
                    partuuid="p-root", fs="ext4", os={"id": "ubuntu"}, selectable=True,
                    protected=False, mounts=[], ro=False)
        boot = dict(path="/dev/sda1", disk="/dev/sda", device="8:1", type="part",
                    size=2**30, uuid="22222222-2222-2222-2222-222222222222",
                    partuuid="p-boot", fs="ext4", os=None, selectable=False,
                    protected=False, mounts=[], ro=False)
        token = identity(root)
        bad_fstab = (f"UUID={root['uuid']} / ext4 defaults 0 1\n"
                     f"UUID=99999999-9999-9999-9999-999999999999 /boot ext4 defaults 0 2\n").encode()
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            etc = work / "etc"
            etc.mkdir()
            fstab = etc / "fstab"
            fstab.write_bytes(bad_fstab)
            with (patch.object(labdisk, "direct_target", return_value=(root, [root, boot])),
                  patch.object(labdisk, "direct_folder", return_value=work),
                  patch.object(labdisk, "locked_case", return_value=nullcontext()),
                  patch.object(labdisk, "partition", return_value=nullcontext(work)),
                  patch("treatment.has_kernel", return_value=True),
                  patch("treatment.private_file", side_effect=lambda p: p),
                  patch("treatment.sync_directory"),
                  patch("repair.private_file", side_effect=lambda p: p),
                  patch("repair.sync_directory"),
                  patch("treatment.atomic", side_effect=lambda f, old, new: f.write_bytes(new)),
                  patch("sys.stdout")):
                # 输入错路径必须取消且不写盘
                with patch("builtins.input", return_value="1"):
                    labdisk.direct_repair(token)
                self.assertEqual(fstab.read_bytes(), bad_fstab)
                # 输入精确分区路径后执行备份、写入与复查
                with patch("builtins.input", return_value="/dev/sda2"):
                    labdisk.direct_repair(token)
                self.assertIn(boot["uuid"].encode(), fstab.read_bytes())
                self.assertTrue(list(work.glob("*.before")))
                self.assertIn("repair-verified", (work / "audit.jsonl").read_text())

    def test_select_fault_cycle_option_scoped(self):
        with patch("builtins.input", return_value="8"), patch("sys.stdout"):
            self.assertIsNone(labdisk.select_fault())
            self.assertEqual(labdisk.select_fault(include_cycle=True), "cycle")

    def test_registration_does_not_check_vmware_vendor(self):
        import json
        import tempfile
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            lab_dir = Path(tmp)
            binding = dict(uuid="u", partuuid="p", boot="b", partitions=["p"],
                           slot="s", size=1, config="c", sha256="h")
            (lab_dir / "target.json").write_text(json.dumps(binding))
            fake_stat = Mock(st_mode=0o040700, st_uid=0)
            with (patch.object(labdisk, "LAB", lab_dir),
                  patch.object(labdisk, "private_file", side_effect=lambda p: p),
                  patch.object(Path, "lstat", return_value=fake_stat),
                  patch.object(Path, "stat", return_value=fake_stat)):
                self.assertEqual(labdisk.registration()["uuid"], "u")

    def test_partition_refuses_vfat_write(self):
        vfat = dict(path="/dev/nvme0n1p1", fs="vfat", device="259:1")
        with self.assertRaisesRegex(ValueError, "仅允许只读"):
            with labdisk.partition(vfat, write=True):
                pass

    def test_unregistered_blocks_inject_and_restore(self):
        with (patch.object(labdisk.sys, "platform", "linux"),
              patch.object(labdisk.os, "geteuid", return_value=0, create=True),
              patch.object(labdisk.os, "umask"),
              patch.object(labdisk, "LAB", Path("/nonexistent-syst-lab"))):
            for act in ("inject", "restore", "verify"):
                with self.assertRaises(ValueError):
                    labdisk.main([act, "token"])
