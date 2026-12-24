"""2.4 Linux 存储（XFS / Btrfs / LVM）单元测试，全部使用内存模拟或独立临时目录。"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import bootfiles
import labdisk
import linuxfs
import offline
import simulation
import storage
from simulation import identity


def _ok(stdout="", stderr="", rc=0):
    return SimpleNamespace(returncode=rc, stdout=stdout, stderr=stderr)


class MountOptionsTests(unittest.TestCase):
    def test_readonly_options_disable_log_replay(self):
        self.assertEqual(linuxfs.mount_options("ext4", write=False), "nodev,nosuid,noexec,ro,noload")
        self.assertEqual(linuxfs.mount_options("xfs", write=False), "nodev,nosuid,noexec,ro,norecovery")
        self.assertEqual(linuxfs.mount_options("btrfs", write=False), "nodev,nosuid,noexec,ro,nologreplay")
        self.assertEqual(
            linuxfs.mount_options("btrfs", write=False, subvol="@"),
            "nodev,nosuid,noexec,ro,nologreplay,subvol=@",
        )
        self.assertEqual(linuxfs.mount_options("vfat", write=False), "nodev,nosuid,noexec,ro")

    def test_write_options_and_rejections(self):
        self.assertEqual(linuxfs.mount_options("xfs", write=True), "nodev,nosuid,noexec,rw")
        self.assertEqual(linuxfs.mount_options("btrfs", write=True, subvol="root"), "nodev,nosuid,noexec,rw,subvol=root")
        with self.assertRaisesRegex(ValueError, "仅允许只读"):
            linuxfs.mount_options("vfat", write=True)
        with self.assertRaises(ValueError):
            linuxfs.mount_options("ntfs", write=False)
        with self.assertRaises(ValueError):
            linuxfs.mount_options("xfs", write=False, subvol="@")

    def test_subvol_validation_blocks_injection(self):
        self.assertEqual(linuxfs.validate_subvol(""), "")
        self.assertEqual(linuxfs.validate_subvol("@"), "@")
        self.assertEqual(linuxfs.validate_subvol("@/sub_1"), "@/sub_1")
        for bad in (".", "@/.", "../etc", "/@", "@,rw", "@\nfoo", "@ bar"):
            with self.assertRaises(ValueError):
                linuxfs.validate_subvol(bad)

    def test_device_path_validation_and_btrfs_kwargs(self):
        self.assertEqual(linuxfs.validate_device_path("/dev/sdb2"), "/dev/sdb2")
        self.assertEqual(linuxfs.validate_device_path("/dev/mapper/vg0-root"), "/dev/mapper/vg0-root")
        for bad in ("--help", "/dev/../etc/passwd", "/dev/sdb,rw", "/dev/sdb foo", ""):
            with self.assertRaises(ValueError):
                linuxfs.validate_device_path(bad)
        self.assertEqual(linuxfs.btrfs_mount_kwargs(""), {"subvolid": 5})
        self.assertEqual(linuxfs.btrfs_mount_kwargs("@"), {"subvol": "@"})
        self.assertEqual(linuxfs.btrfs_mount_kwargs(None), {})
        self.assertEqual(
            linuxfs.mount_options("btrfs", write=False, subvolid=5),
            "nodev,nosuid,noexec,ro,nologreplay,subvolid=5",
        )
        with self.assertRaises(ValueError):
            linuxfs.mount_options("btrfs", write=False, subvol="@", subvolid=5)
        with self.assertRaises(ValueError):
            linuxfs.mount_options("btrfs", write=False, subvolid=4)
        with self.assertRaises(ValueError):
            linuxfs.mount_options("xfs", write=False, subvolid=5)

    def test_parse_mountinfo_line(self):
        text = (
            "100 1 0:42 /@ /tmp/syst-mnt-1 ro,nodev,nosuid,noexec,relatime "
            "shared:1 - btrfs /dev/sdb2 rw,subvol=/@\n"
        )
        hit = linuxfs.parse_mountinfo_line("/tmp/syst-mnt-1", text)
        self.assertEqual(hit, ("ro,nodev,nosuid,noexec,relatime", "/dev/sdb2", "rw,subvol=/@"))
        entry = linuxfs.parse_mountinfo_entry("/tmp/syst-mnt-1", text)
        self.assertEqual(entry["root"], "/@")
        self.assertEqual(entry["fstype"], "btrfs")
        self.assertEqual(entry["dev"], "0:42")
        self.assertIsNone(linuxfs.parse_mountinfo_line("/tmp/other", text))


class SafeMountTests(unittest.TestCase):
    def test_safe_mount_unmounts_reliably_or_raises_without_rmdir(self):
        row = {"path": "/dev/sdb2", "device": "8:18", "fs": "xfs"}
        calls = []

        def fake_run(cmd, timeout=10):
            calls.append(cmd)
            return _ok()

        with (patch.object(linuxfs, "verify_block_device", return_value=123),
              patch.object(linuxfs, "_verify_mounted"),
              patch.object(linuxfs, "_tool", side_effect=lambda *n: n[0])):
            with linuxfs.safe_mount(row, write=False, run_cmd=fake_run) as mnt:
                self.assertTrue(mnt.is_dir())
            self.assertFalse(mnt.exists())
        self.assertIn("ro,norecovery", calls[0][4])
        self.assertEqual(calls[0][5], "--")
        self.assertEqual(calls[1][0], "umount")
        self.assertEqual(calls[1][1], "--")

        def fail_umount(cmd, timeout=10):
            if cmd[0] == "umount":
                return _ok(stderr="target is busy", rc=32)
            return _ok()

        kept = []
        with (patch.object(linuxfs, "verify_block_device", return_value=123),
              patch.object(linuxfs, "_verify_mounted"),
              patch.object(linuxfs, "_tool", side_effect=lambda *n: n[0]),
              patch.object(linuxfs.time, "sleep")):
            with self.assertRaisesRegex(OSError, "可靠卸载失败"):
                with linuxfs.safe_mount(row, write=False, run_cmd=fail_umount) as mnt:
                    kept.append(mnt)
        self.assertTrue(kept[0].exists())
        kept[0].rmdir()

    def test_safe_mount_blocks_btrfs_ambiguous_write_and_device_swap(self):
        btrfs_row = {"path": "/dev/sdb2", "device": "8:18", "fs": "btrfs"}
        with self.assertRaisesRegex(ValueError, "子卷"):
            with linuxfs.safe_mount(btrfs_row, write=True):
                pass

        unmounted = []
        with (patch.object(linuxfs, "verify_block_device", side_effect=[123, OSError("设备身份或设备号已变化")]),
              patch.object(linuxfs, "_tool", side_effect=lambda *n: n[0])):
            def fake_run(cmd, timeout=10):
                if cmd[0] == "umount":
                    unmounted.append(cmd)
                return _ok()
            with self.assertRaisesRegex(OSError, "设备号已变化"):
                with linuxfs.safe_mount({"path": "/dev/sdb2", "device": "8:18", "fs": "xfs"}, run_cmd=fake_run):
                    pass
        self.assertEqual(len(unmounted), 1)

    def test_verify_btrfs_subvol_entry_checks_root_and_subvolid(self):
        at_entry = {"root": "/@", "super_options": "rw,subvol=/@,subvolid=256"}
        linuxfs._verify_btrfs_subvol_entry(at_entry, subvol="@", write=True)
        with self.assertRaisesRegex(OSError, "子卷不符"):
            linuxfs._verify_btrfs_subvol_entry(at_entry, subvol="root", write=True)
        with self.assertRaisesRegex(OSError, "subvolid=5"):
            linuxfs._verify_btrfs_subvol_entry(at_entry, subvolid=5, write=True)
        top_entry = {"root": "/", "super_options": "rw,subvol=/,subvolid=5"}
        linuxfs._verify_btrfs_subvol_entry(top_entry, subvolid=5, write=True)
        with self.assertRaisesRegex(OSError, "必须显式指定子卷"):
            linuxfs._verify_btrfs_subvol_entry(top_entry, write=True)


class ReadFileTests(unittest.TestCase):
    def test_read_regular_file_and_reject_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            etc = root / "etc"
            etc.mkdir()
            (etc / "os-release").write_text('ID=openeuler\nPRETTY_NAME="openEuler 24.03"\n')
            self.assertIn("openeuler", linuxfs.read_regular_file(root, "etc/os-release"))
            self.assertIsNone(linuxfs.read_regular_file(root, "etc/missing"))
            with self.assertRaises(OSError):
                linuxfs.read_regular_file(root, "../secret")
            with self.assertRaises(OSError):
                linuxfs.read_regular_file(root, "/etc/os-release")


class BtrfsTests(unittest.TestCase):
    def _write_os(self, base, name="openEuler 24.03"):
        etc = base / "etc"
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "os-release").write_text(f'ID=openeuler\nPRETTY_NAME="{name}"\n')

    def test_select_at_subvol_and_ignore_non_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_os(root / "@")
            (root / "@home").mkdir()
            (root / ".snapshots").mkdir()
            subvols = [
                {"id": 256, "top_level": 5, "path": "@"},
                {"id": 257, "top_level": 5, "path": "@home"},
                {"id": 258, "top_level": 5, "path": ".snapshots"},
            ]
            subvol, info = linuxfs.select_btrfs_root(root, subvols=subvols)
            self.assertEqual(subvol, "@")
            self.assertEqual(info["id"], "openeuler")

    def test_select_default_subvol_and_toplevel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_os(root / "root")
            subvol, info = linuxfs.select_btrfs_root(root, default_subvol="root")
            self.assertEqual(subvol, "root")
            self.assertEqual(info["id"], "openeuler")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_os(root)
            subvol, info = linuxfs.select_btrfs_root(root)
            self.assertEqual(subvol, "")
            self.assertEqual(info["id"], "openeuler")

    def test_multiple_roots_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_os(root / "@", "SysA")
            self._write_os(root / "root", "SysB")
            with self.assertRaisesRegex(ValueError, "多个 Btrfs 根子卷"):
                linuxfs.select_btrfs_root(root)

    def test_parse_subvol_list_and_default(self):
        listing = "ID 256 gen 10 top level 5 path @\nID 257 gen 12 top level 5 path <FS_TREE>/@home\n"
        parsed = linuxfs.parse_btrfs_subvol_list(listing)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[1]["path"], "@home")
        self.assertEqual(linuxfs.parse_btrfs_default("ID 5 (FS_TREE)\n"), "")
        self.assertEqual(linuxfs.parse_btrfs_default("ID 256 gen 10 top level 5 path @\n"), "@")
        self.assertEqual(linuxfs.parse_btrfs_default("ID 5 gen 1 top level 0 path <FS_TREE>\n"), "")
        self.assertIsNone(linuxfs.parse_btrfs_default("unexpected output"))

    def test_probe_unmounted_btrfs_uses_subvolid_5(self):
        row = {"path": "/dev/sdb2", "device": "8:18", "fs": "btrfs"}
        seen_kwargs = {}

        def fake_mount(r, **kwargs):
            seen_kwargs.update(kwargs)
            return nullcontext(Path(tempfile.gettempdir()))

        with (patch.object(linuxfs, "safe_mount", side_effect=fake_mount),
              patch.object(linuxfs, "_tool", return_value=None),
              patch.object(linuxfs, "select_btrfs_root", return_value=("@", {"id": "fedora"}))):
            info, subvol = linuxfs.probe_unmounted(row)
        self.assertEqual(seen_kwargs.get("subvolid"), 5)
        self.assertEqual(subvol, "@")
        self.assertEqual(info["id"], "fedora")

    def test_inspect_btrfs_clean_dirty_and_multidevice(self):
        uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        clean_dump = f"fsid\t\t\t{uid}\nnum_devices\t\t1\nlog_root\t\t0\n"
        dirty_dump = f"fsid\t\t\t{uid}\nnum_devices\t\t1\nlog_root\t\t30408704\n"
        multi_dump = f"fsid\t\t\t{uid}\nnum_devices\t\t2\nlog_root\t\t0\n"
        no_uid_dump = "num_devices\t\t1\nlog_root\t\t0\n"
        unknown_devs_dump = f"fsid\t\t\t{uid}\nlog_root\t\t0\n"
        with patch.object(linuxfs, "_tool", return_value="/usr/bin/btrfs"):
            ok = linuxfs.inspect_btrfs("/dev/sdb2", expected_uuid=uid, run_cmd=lambda *a, **k: _ok(clean_dump))
            self.assertTrue(ok["clean"])
            self.assertFalse(ok["multi_device"])
            dirty = linuxfs.inspect_btrfs("/dev/sdb2", expected_uuid=uid, run_cmd=lambda *a, **k: _ok(dirty_dump))
            self.assertFalse(dirty["clean"])
            self.assertTrue(dirty["dirty_log"])
            multi = linuxfs.inspect_btrfs("/dev/sdb2", expected_uuid=uid, run_cmd=lambda *a, **k: _ok(multi_dump))
            self.assertTrue(multi["multi_device"])
            unknown_devs = linuxfs.inspect_btrfs("/dev/sdb2", expected_uuid=uid, run_cmd=lambda *a, **k: _ok(unknown_devs_dump))
            self.assertIsNone(unknown_devs["num_devices"])
            with self.assertRaisesRegex(ValueError, "fsid 缺失"):
                linuxfs.inspect_btrfs("/dev/sdb2", expected_uuid=uid, run_cmd=lambda *a, **k: _ok(no_uid_dump))
            with self.assertRaisesRegex(ValueError, "fsid"):
                linuxfs.inspect_btrfs("/dev/sdb2", expected_uuid="00000000-0000-0000-0000-000000000000",
                                      run_cmd=lambda *a, **k: _ok(clean_dump))


class XfsTests(unittest.TestCase):
    def test_inspect_xfs_clean_dirty_and_unknown(self):
        uid = "11111111-2222-3333-4444-555555555555"

        def mk_run(log_out):
            def run_cmd(cmd, timeout=8):
                if "xfs_db" in cmd[0]:
                    return _ok(f"uuid = {uid}\n")
                return _ok(log_out)
            return run_cmd

        with patch.object(linuxfs, "_tool", side_effect=lambda *n: f"/usr/sbin/{n[0]}"):
            clean = linuxfs.inspect_xfs("/dev/sdb2", expected_uuid=uid, run_cmd=mk_run("<clean>"))
            self.assertTrue(clean["clean"])
            dirty = linuxfs.inspect_xfs("/dev/sdb2", expected_uuid=uid, run_cmd=mk_run("LOG IS DIRTY"))
            self.assertFalse(dirty["clean"])
            self.assertTrue(dirty["dirty_log"])
            unknown = linuxfs.inspect_xfs("/dev/sdb2", expected_uuid=uid, run_cmd=mk_run("header info"))
            self.assertIsNone(unknown["clean"])
            dirty_tag = linuxfs.inspect_xfs("/dev/sdb2", expected_uuid=uid, run_cmd=mk_run("<DIRTY>"))
            self.assertFalse(dirty_tag["clean"])
            with self.assertRaisesRegex(ValueError, "UUID"):
                linuxfs.inspect_xfs("/dev/sdb2", expected_uuid="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                                    run_cmd=mk_run("<clean>"))
            def missing_uuid_run(cmd, timeout=8):
                if "xfs_db" in cmd[0]:
                    return _ok("no uuid here\n")
                return _ok("<clean>")
            with self.assertRaisesRegex(ValueError, "UUID 缺失"):
                linuxfs.inspect_xfs("/dev/sdb2", expected_uuid=uid, run_cmd=missing_uuid_run)

    def test_verify_direct_target_rejects_missing_uuid_and_unknown_state(self):
        row = {"path": "/dev/sdb2", "disk": "/dev/sdb", "device": "8:18", "type": "part", "fs": "xfs", "uuid": ""}
        with self.assertRaisesRegex(ValueError, "合法 UUID"):
            linuxfs.verify_direct_target(row, [row])
        uid = "11111111-2222-3333-4444-555555555555"
        btrfs_row = dict(row, fs="btrfs", uuid=uid)
        with patch.object(linuxfs, "inspect_btrfs", return_value={"uuid": uid, "num_devices": None, "multi_device": False, "clean": True, "summary": "设备数未知"}):
            with self.assertRaisesRegex(ValueError, "设备数未知"):
                linuxfs.verify_direct_target(btrfs_row, [btrfs_row])


class LvmTests(unittest.TestCase):
    def setUp(self):
        self.lv_row = {
            "path": "/dev/mapper/vg0-root",
            "disk": "/dev/sdb",
            "device": "253:1",
            "type": "lvm",
            "uuid": "lv-uuid-1",
            "fs": "xfs",
            "lvm_parents": ["/dev/sdb"],
        }
        self.lvs = [{
            "vg_name": "vg0", "lv_name": "root", "lv_path": "/dev/mapper/vg0-root",
            "lv_uuid": "lv-uuid-1", "lv_active": "active", "lv_attr": "-wi-a-----",
            "segtype": "linear",
        }]
        self.vgs = [{"vg_name": "vg0", "vg_uuid": "vg-1", "pv_count": "1", "vg_attr": "wz--n-"}]

    def test_single_disk_linear_active_lv_accepted(self):
        res = linuxfs.evaluate_lvm_topology(self.lv_row, lvs_rows=self.lvs, vgs_rows=self.vgs)
        self.assertTrue(res["single_disk"])
        self.assertTrue(res["active"])

    def test_lvm_rejections(self):
        pv = dict(self.lv_row, type="part", fs="LVM2_member")
        self.assertFalse(linuxfs.evaluate_lvm_topology(pv)["active"])
        multi_parent = dict(self.lv_row, lvm_parents=["/dev/sdb", "/dev/sdc"])
        self.assertFalse(linuxfs.evaluate_lvm_topology(multi_parent, lvs_rows=self.lvs, vgs_rows=self.vgs)["single_disk"])
        multi_pv = [{"vg_name": "vg0", "pv_count": "2"}]
        self.assertFalse(linuxfs.evaluate_lvm_topology(self.lv_row, lvs_rows=self.lvs, vgs_rows=multi_pv)["single_disk"])
        striped = [dict(self.lvs[0], segtype="striped")]
        self.assertFalse(linuxfs.evaluate_lvm_topology(self.lv_row, lvs_rows=striped, vgs_rows=self.vgs)["single_disk"])
        snapshot = [dict(self.lvs[0], lv_attr="swi-a-----")]
        self.assertFalse(linuxfs.evaluate_lvm_topology(self.lv_row, lvs_rows=snapshot, vgs_rows=self.vgs)["single_disk"])
        inactive = [dict(self.lvs[0], lv_active="")]
        self.assertFalse(linuxfs.evaluate_lvm_topology(self.lv_row, lvs_rows=inactive, vgs_rows=self.vgs)["single_disk"])

    def test_lvm_aliases_dm_path_and_kernel_dev_check(self):
        lv_dm_row = dict(self.lv_row, path="/dev/dm-1", device="253:1", uuid="fs-uuid-different")
        lvs_with_kdev = [dict(
            self.lvs[0],
            lv_path="/dev/vg0/root",
            lv_dm_path="/dev/mapper/vg0-root",
            lv_kernel_major="253",
            lv_kernel_minor="1",
        )]
        res = linuxfs.evaluate_lvm_topology(
            lv_dm_row, lvs_rows=lvs_with_kdev, vgs_rows=self.vgs,
            resolve_path=lambda p: "/dev/dm-1" if p in ("/dev/dm-1", "/dev/vg0/root", "/dev/mapper/vg0-root") else p,
        )
        self.assertTrue(res["single_disk"])

        mismatch_kdev = [dict(lvs_with_kdev[0], lv_kernel_minor="9")]
        bad = linuxfs.evaluate_lvm_topology(
            lv_dm_row, lvs_rows=mismatch_kdev, vgs_rows=self.vgs,
            resolve_path=lambda p: "/dev/dm-1",
        )
        self.assertFalse(bad["single_disk"])

        suspended = [dict(lvs_with_kdev[0], lv_attr="-wi-s-----")]
        self.assertFalse(linuxfs.evaluate_lvm_topology(lv_dm_row, lvs_rows=suspended, vgs_rows=self.vgs)["single_disk"])

        missing_pv_vg = [dict(self.vgs[0], vg_attr="wz-pn-")]
        self.assertFalse(linuxfs.evaluate_lvm_topology(lv_dm_row, lvs_rows=lvs_with_kdev, vgs_rows=missing_pv_vg)["single_disk"])

    def test_inspect_lvm_uses_readonly_config_and_preserves_kernel_active_state(self):
        calls = []

        def fake_run(cmd, timeout=8):
            calls.append(cmd)
            if "lvs" in cmd[0]:
                return _ok(json.dumps({"report": [{"lv": self.lvs}]}))
            return _ok(json.dumps({"report": [{"vg": self.vgs}]}))

        with (patch.object(linuxfs, "_tool", side_effect=lambda *n: f"/usr/sbin/{n[0]}"),
              patch.object(linuxfs, "read_dm_sysfs_state", return_value=None)):
            res = linuxfs.inspect_lvm(self.lv_row, run_cmd=fake_run)
        self.assertTrue(res["single_disk"])
        self.assertEqual(res["active_source"], "lvs")
        lvs_cmd = next(c for c in calls if "lvs" in c[0])
        vgs_cmd = next(c for c in calls if "vgs" in c[0])
        # lvs 不应传入 --readonly，改用 --config 禁备份/归档/写入/监控以保留内核激活态。
        self.assertNotIn("--readonly", lvs_cmd)
        self.assertIn("--config", lvs_cmd)
        lvs_cfg = lvs_cmd[lvs_cmd.index("--config") + 1]
        self.assertIn("backup = 0", lvs_cfg)
        self.assertIn("archive = 0", lvs_cfg)
        self.assertIn("metadata_read_only = 1", lvs_cfg)
        self.assertIn("monitoring = 0", lvs_cfg)
        self.assertIn("vg_uuid", lvs_cmd[lvs_cmd.index("-o") + 1])
        self.assertIn("--readonly", vgs_cmd)
        self.assertIn("--config", vgs_cmd)

    def test_lvm_sysfs_dm_independent_verification(self):
        vg_uuid = "ab-cd-12-34"
        lv_uuid = "56-78-90-ef"
        lvs = [dict(self.lvs[0], vg_uuid=vg_uuid, lv_uuid=lv_uuid, lv_active="", lv_attr="-wi-------")]
        vgs = [dict(self.vgs[0], vg_uuid=vg_uuid)]
        row = dict(self.lv_row, uuid="fs-uuid-other")
        good_dm = {"uuid": "LVM-abcd1234567890ef", "name": "vg0-root", "suspended": "0"}
        res = linuxfs.evaluate_lvm_topology(row, lvs_rows=lvs, vgs_rows=vgs, dm_state=good_dm)
        self.assertTrue(res["single_disk"])
        self.assertEqual(res["active_source"], "sysfs-dm")

        # 无 sysfs DM 证据且 lv_active 为空时仍拒绝。
        no_dm = linuxfs.evaluate_lvm_topology(row, lvs_rows=lvs, vgs_rows=vgs, dm_state=None)
        self.assertFalse(no_dm["single_disk"])
        self.assertIn("未激活", no_dm["reason"])

        # 挂起、分层 suffix (-cow)、名称不符或与 lvs 冲突时均拒绝。
        for bad_dm in (
            dict(good_dm, suspended="1"),
            dict(good_dm, uuid="LVM-abcd1234567890ef-cow"),
            dict(good_dm, name="vg0-other"),
        ):
            bad = linuxfs.evaluate_lvm_topology(row, lvs_rows=lvs, vgs_rows=vgs, dm_state=bad_dm)
            self.assertFalse(bad["single_disk"])

        # 即使 lvs 声称 active，若 sysfs DM 身份矛盾仍拒绝。
        active_lvs = [dict(lvs[0], lv_active="active", lv_attr="-wi-a-----")]
        conflict = linuxfs.evaluate_lvm_topology(
            row, lvs_rows=active_lvs, vgs_rows=vgs, dm_state=dict(good_dm, uuid="LVM-deadbeef"),
        )
        self.assertFalse(conflict["single_disk"])

        # 在 Windows 不允许目录名含 ':'，通过 mock Path 方法验证 read_dm_sysfs_state 逻辑。
        dm_files = {
            "uuid": "LVM-abcd1234567890ef\n",
            "name": "vg0-root\n",
            "suspended": "0\n",
        }
        orig_is_dir = Path.is_dir
        orig_read_text = Path.read_text

        def fake_is_dir(p):
            if str(p).replace("\\", "/").endswith("/dev/block/253:1/dm"):
                return True
            if str(p).replace("\\", "/").endswith("/dev/block/253:9/dm"):
                return False
            return orig_is_dir(p)

        def fake_read_text(p, *args, **kwargs):
            norm = str(p).replace("\\", "/")
            if "/dev/block/253:1/dm/" in norm:
                return dm_files[norm.rsplit("/", 1)[1]]
            return orig_read_text(p, *args, **kwargs)

        with patch.object(Path, "is_dir", fake_is_dir), patch.object(Path, "read_text", fake_read_text):
            self.assertEqual(linuxfs.read_dm_sysfs_state("253:1", sysfs_root="/sys"), good_dm)
            self.assertIsNone(linuxfs.read_dm_sysfs_state("bad:id", sysfs_root="/sys"))
            self.assertIsNone(linuxfs.read_dm_sysfs_state("253:9", sysfs_root="/sys"))


class StorageDiscoverTests(unittest.TestCase):
    def test_discover_xfs_btrfs_active_lv_and_inactive_pv(self):
        tree = [
            {
                "name": "sda", "path": "/dev/sda", "type": "disk", "size": 20 * 2**30, "maj:min": "8:0",
                "children": [{
                    "name": "sda1", "path": "/dev/sda1", "type": "part", "size": 20 * 2**30,
                    "maj:min": "8:1", "fstype": "ext4", "uuid": "sys-root", "mountpoints": ["/"],
                }],
            },
            {
                "name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 40 * 2**30, "maj:min": "8:16",
                "children": [
                    {
                        "name": "sdb1", "path": "/dev/sdb1", "type": "part", "size": 10 * 2**30,
                        "maj:min": "8:17", "fstype": "xfs", "uuid": "xfs-1", "mountpoints": [],
                    },
                    {
                        "name": "sdb2", "path": "/dev/sdb2", "type": "part", "size": 10 * 2**30,
                        "maj:min": "8:18", "fstype": "btrfs", "uuid": "btrfs-1", "mountpoints": [],
                    },
                    {
                        "name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 10 * 2**30,
                        "maj:min": "8:19", "fstype": "LVM2_member", "uuid": "pv-inactive", "mountpoints": [],
                    },
                    {
                        "name": "sdb4", "path": "/dev/sdb4", "type": "part", "size": 10 * 2**30,
                        "maj:min": "8:20", "fstype": "LVM2_member", "uuid": "pv-active", "mountpoints": [],
                        "children": [{
                            "name": "vg0-root", "path": "/dev/mapper/vg0-root", "type": "lvm",
                            "size": 8 * 2**30, "maj:min": "253:1", "fstype": "xfs",
                            "uuid": "lv-root-1", "mountpoints": [],
                        }],
                    },
                ],
            },
        ]
        probed = []

        def fake_reader(row):
            probed.append(row["path"])
            return {"id": "openeuler", "name": "openEuler", "version": "24.03"}

        rows = {r["path"]: r for r in storage.discover(tree, reader=fake_reader)}
        self.assertTrue(rows["/dev/sdb1"]["selectable"])
        self.assertTrue(rows["/dev/sdb2"]["selectable"])
        self.assertTrue(rows["/dev/mapper/vg0-root"]["selectable"])
        self.assertFalse(rows["/dev/sdb3"]["selectable"])
        self.assertIn("未激活", rows["/dev/sdb3"]["status"])
        self.assertNotIn("/dev/sdb3", probed)

    def test_discover_flags_multidisk_lvm_conflict(self):
        lv_child = {
            "name": "vg0-span", "path": "/dev/mapper/vg0-span", "type": "lvm",
            "size": 20 * 2**30, "maj:min": "253:9", "fstype": "xfs",
            "uuid": "lv-span-1", "mountpoints": [],
        }
        tree = [
            {"name": "sda", "path": "/dev/sda", "type": "disk", "size": 20 * 2**30, "maj:min": "8:0",
             "children": [{"name": "sda1", "path": "/dev/sda1", "type": "part", "size": 20 * 2**30,
                           "maj:min": "8:1", "fstype": "ext4", "uuid": "sys", "mountpoints": ["/"]}]},
            {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 20 * 2**30, "maj:min": "8:16",
             "children": [{"name": "sdb1", "path": "/dev/sdb1", "type": "part", "size": 20 * 2**30,
                           "maj:min": "8:17", "fstype": "LVM2_member", "uuid": "pv1", "children": [lv_child]}]},
            {"name": "sdc", "path": "/dev/sdc", "type": "disk", "size": 20 * 2**30, "maj:min": "8:32",
             "children": [{"name": "sdc1", "path": "/dev/sdc1", "type": "part", "size": 20 * 2**30,
                           "maj:min": "8:33", "fstype": "LVM2_member", "uuid": "pv2", "children": [lv_child]}]},
        ]
        rows = [r for r in storage.discover(tree, reader=lambda r: None) if r["type"] == "lvm"]
        self.assertTrue(all(r.get("conflict") and not r["selectable"] for r in rows))
        self.assertTrue(all("多盘 LVM" in r["status"] for r in rows))


class OfflineAndLabdiskTests(unittest.TestCase):
    def test_offline_assess_xfs_and_btrfs(self):
        xfs_row = {
            "path": "/dev/sdb2", "disk": "/dev/sdb", "device": "8:18", "type": "part",
            "size": 20 * 2**30, "uuid": "11111111-1111-1111-1111-111111111111",
            "partuuid": "p-xfs", "fs": "xfs", "os": {"id": "openeuler", "name": "openEuler"},
            "selectable": True, "protected": False, "mounts": [], "ro": False,
        }
        with tempfile.TemporaryDirectory() as tmp:
            mnt = Path(tmp)
            (mnt / "etc").mkdir()
            (mnt / "etc/fstab").write_text(f"UUID={xfs_row['uuid']} / xfs defaults 0 0\n")
            with (patch.object(offline, "inspect_xfs", return_value={"fs": "xfs", "uuid": xfs_row["uuid"], "clean": True, "summary": "XFS 日志 clean"}),
                  patch.object(offline, "safe_mount", return_value=nullcontext(mnt))):
                rep = offline.assess(xfs_row, [xfs_row])
            self.assertEqual(rep["filesystem"]["Filesystem state"], "clean")
            self.assertIn("etc/fstab", rep["sources"])

        btrfs_row = dict(xfs_row, path="/dev/sdb3", fs="btrfs", uuid="22222222-2222-2222-2222-222222222222")
        with tempfile.TemporaryDirectory() as tmp:
            mnt = Path(tmp)
            (mnt / "etc").mkdir()
            (mnt / "etc/fstab").write_text(f"UUID={btrfs_row['uuid']} / btrfs subvol=@ 0 0\n")
            with (patch.object(offline, "inspect_btrfs", return_value={"fs": "btrfs", "uuid": btrfs_row["uuid"], "num_devices": 2, "clean": False, "summary": "多设备 Btrfs（2 台），拒绝写入"}),
                  patch.object(offline, "probe_unmounted", return_value=({"id": "fedora", "name": "Fedora"}, "@")),
                  patch.object(offline, "safe_mount", return_value=nullcontext(mnt))):
                rep = offline.assess(btrfs_row, [btrfs_row])
            self.assertEqual(rep["filesystem"]["subvol"], "@")
            self.assertTrue(any("多设备 Btrfs" in r for r in rep["risks"]))

    def test_direct_target_accepts_verified_xfs_btrfs_lv_and_rejects_dirty(self):
        xfs_root = {
            "path": "/dev/sdb2", "disk": "/dev/sdb", "device": "8:18", "type": "part",
            "size": 20 * 2**30, "uuid": "11111111-1111-1111-1111-111111111111",
            "partuuid": "p-xfs", "fs": "xfs", "os": {"id": "openeuler"},
            "selectable": True, "protected": False, "mounts": [], "ro": False,
        }
        with (patch.object(labdisk, "inventory"),
              patch.object(labdisk, "discover", return_value=[xfs_root]),
              patch.object(labdisk, "verify_direct_target", return_value={"fs_info": {"clean": True}, "subvol": None})):
            found, _ = labdisk.direct_target(identity(xfs_root))
            self.assertEqual(found["fs"], "xfs")

        with (patch.object(labdisk, "inventory"),
              patch.object(labdisk, "discover", return_value=[xfs_root]),
              patch.object(labdisk, "verify_direct_target", side_effect=ValueError("拒绝写入 XFS：XFS 日志脏（待回放）"))):
            with self.assertRaisesRegex(ValueError, "日志脏"):
                labdisk.direct_target(identity(xfs_root))

        btrfs_root = dict(xfs_root, fs="btrfs", uuid="22222222-2222-2222-2222-222222222222")
        with (patch.object(labdisk, "inventory"),
              patch.object(labdisk, "discover", return_value=[btrfs_root]),
              patch.object(labdisk, "verify_direct_target", return_value={"fs_info": {"clean": True}, "subvol": "@"})):
            found, _ = labdisk.direct_target(identity(btrfs_root))
            self.assertEqual(found["subvol"], "@")

        lv_root = dict(xfs_root, path="/dev/mapper/vg0-root", type="lvm", partuuid="", lvm_parents=["/dev/sdb"])
        with (patch.object(labdisk, "inventory"),
              patch.object(labdisk, "discover", return_value=[lv_root]),
              patch.object(labdisk, "verify_direct_target", return_value={"fs_info": {"clean": True}, "subvol": None})):
            found, _ = labdisk.direct_target(identity(lv_root))
            self.assertEqual(found["type"], "lvm")

    def test_direct_repair_xfs_full_safety_flow(self):
        root = {
            "path": "/dev/sdb2", "disk": "/dev/sdb", "device": "8:18", "type": "part",
            "size": 20 * 2**30, "uuid": "11111111-1111-1111-1111-111111111111",
            "partuuid": "p-xfs", "fs": "xfs", "os": {"id": "openeuler"},
            "selectable": True, "protected": False, "mounts": [], "ro": False,
        }
        boot = {
            "path": "/dev/sdb1", "disk": "/dev/sdb", "device": "8:17", "type": "part",
            "size": 2**30, "uuid": "22222222-2222-2222-2222-222222222222",
            "partuuid": "p-boot", "fs": "ext4", "os": None,
            "selectable": False, "protected": False, "mounts": [], "ro": False,
        }
        token = identity(root)
        bad_fstab = (f"UUID={root['uuid']} / xfs defaults 0 0\n"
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
                  patch("builtins.input", return_value="/dev/sdb2"),
                  patch("sys.stdout")):
                labdisk.direct_repair(token)
            self.assertIn(boot["uuid"].encode(), fstab.read_bytes())
            self.assertTrue(list(work.glob("*.before")))
            self.assertIn("repair-verified", (work / "audit.jsonl").read_text())


class BootfilesAndSimulationLinkageTests(unittest.TestCase):
    def test_bootfiles_mounted_xfs_and_single_disk_lvm_boot(self):
        lv_root = {
            "path": "/dev/mapper/vg0-root", "disk": "/dev/sdb", "device": "253:1",
            "type": "lvm", "lvm_parents": ["/dev/sdb"], "fs": "xfs",
            "uuid": "11111111-1111-1111-1111-111111111111",
            "label": "", "partuuid": "", "partlabel": "",
            "protected": False, "mounts": [], "leaf": True,
        }
        xfs_boot = {
            "path": "/dev/sdb1", "disk": "/dev/sdb", "device": "8:17",
            "type": "part", "fs": "xfs",
            "uuid": "22222222-2222-2222-2222-222222222222",
            "protected": False, "mounts": [], "leaf": True,
        }
        checks = [{"mount": "/boot", "status": "clear", "matches": ["/dev/sdb1"]}]
        with patch.object(bootfiles, "inspect_xfs", return_value={"uuid": xfs_boot["uuid"], "clean": True}):
            dev, prefix = bootfiles.boot_device(lv_root, [lv_root, xfs_boot], checks)
        self.assertEqual(dev["path"], "/dev/sdb1")
        self.assertEqual(prefix, "")

        with tempfile.TemporaryDirectory() as tmp:
            mnt = Path(tmp)
            (mnt / "boot" / "grub2").mkdir(parents=True)
            (mnt / "boot" / "vmlinuz-6.6").write_bytes(b"kernel")
            (mnt / "boot" / "grub2" / "grub.cfg").write_text("linux /vmlinuz-6.6\n")
            data = bootfiles.artifacts(
                lv_root, [lv_root], [],
                lambda rel: linuxfs.read_regular_file(mnt, rel),
                mount_root=mnt,
            )
        self.assertEqual(data["config"], "grub2/grub.cfg")
        self.assertIn("vmlinuz-6.6", data["files"])

    def test_simulation_supports_readonly_linuxfs_and_blocks_write_overwrite(self):
        disk_row = {
            "path": "/dev/sdb", "disk": "/dev/sdb", "device": "8:16", "type": "disk",
            "size": 40 * 2**30, "protected": False, "mounts": [], "selectable": False,
            "systems": [{"root": "/dev/mapper/vg0-root"}],
        }
        lv_row = {
            "path": "/dev/mapper/vg0-root", "disk": "/dev/sdb", "device": "253:1", "type": "lvm",
            "lvm_parents": ["/dev/sdb"], "size": 20 * 2**30, "uuid": "11111111-1111-1111-1111-111111111111",
            "partuuid": "", "fs": "xfs", "os": {"id": "openeuler", "name": "openEuler"},
            "selectable": True, "protected": False, "mounts": [], "ro": False,
        }
        with (patch.object(simulation.sys, "platform", "linux"),
              patch.object(simulation.platform, "machine", return_value="x86_64"),
              patch.object(simulation, "QEMU", "/usr/bin/qemu-system-x86_64"),
              patch.object(Path, "is_file", return_value=True)):
            self.assertEqual(simulation.reason(lv_row), "")
            found = simulation.target_disk(lv_row, [disk_row, lv_row])
            self.assertEqual(found["path"], "/dev/sdb")
            span_lv = dict(lv_row, lvm_parents=["/dev/sdb", "/dev/sdc"])
            self.assertIn("多盘", simulation.reason(span_lv))
        with self.assertRaisesRegex(ValueError, "仅支持只读试启动"):
            with simulation.open_target(lv_row, write=True):
                pass
        btrfs_row = dict(lv_row, type="part", path="/dev/sdb2", fs="btrfs", partuuid="p-btrfs")
        with self.assertRaisesRegex(ValueError, "仅支持只读试启动"):
            with simulation.open_target(btrfs_row, write=True):
                pass


if __name__ == "__main__":
    unittest.main()
