import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import host
import storage


def disk(name, uuid, mount=None):
    return {"path": "/dev/" + name, "type": "disk", "size": 1000000000,
            "maj:min": "8:" + str(ord(name[-1]) - 97), "uuid": uuid,
            "fstype": "ext4", "mountpoints": [mount]}


class TestDiscovery(unittest.TestCase):
    def setUp(self):
        self.rescue = disk("sda", "base", "/")
        self.data = disk("sdb", "target")
        self.tree = [self.rescue, self.data]
        self.system = host.release('ID=openEuler\nPRETTY_NAME="openEuler 24.03 (LTS-SP3)"')

    def rows(self):
        return storage.discover(self.tree, lambda row: self.system)

    def test_mixed_case(self):
        self.assertEqual(self.system["id"], "openEuler")

    def test_incomplete_marker(self):
        self.assertIsNone(host.release('NAME="unknown"'))
        self.assertIsNone(host.release('ID=$(echo 1)\nNAME=test'))

    def test_device_rename(self):
        self.rescue["path"], self.data["path"] = "/dev/sdb", "/dev/sda"
        rescue, target = self.rows()
        self.assertTrue(rescue["protected"])
        self.assertEqual(target["path"], "/dev/sda")
        self.assertTrue(target["selectable"])

    def test_root_below_mapper(self):
        self.rescue["mountpoints"] = [None]
        self.rescue["children"] = [dict(disk("sdc", "mapped", "/"), type="lvm"),
                                   dict(disk("sdd", "other"), type="part")]
        self.assertTrue(all(r["protected"] for r in self.rows()[:3]))

    def test_unknown_rescue(self):
        self.rescue["mountpoints"] = [None]
        self.assertFalse(any(r["selectable"] for r in self.rows()))

    def test_live_iso_root_protects_media_and_allows_offline_target(self):
        live_iso = {"path": "/dev/sr0", "type": "rom", "size": 4000000000,
                    "maj:min": "11:0", "uuid": "2026-01-01",
                    "fstype": "iso9660", "mountpoints": ["/cdrom"]}
        rofs = {"path": "/dev/loop0", "type": "loop", "size": 2000000000,
                "maj:min": "7:0", "uuid": "sqfs-1",
                "fstype": "squashfs", "mountpoints": ["/rofs"]}
        blank = {"path": "/dev/sdc", "type": "disk", "size": 10 * 2**30,
                 "maj:min": "8:32", "ro": False, "pttype": None,
                 "log-sec": 512, "disk-seq": 9, "mountpoints": [None]}
        mountinfo = "24 1 0:23 / / rw,relatime shared:1 - overlay overlay rw,lowerdir=/rofs,upperdir=/cow\n"
        with patch("storage._detect_live_root", wraps=storage._detect_live_root):
            with patch.object(storage.Path, "is_file", return_value=True), \
                    patch.object(storage.Path, "read_text", return_value=mountinfo):
                rows = storage.discover([live_iso, rofs, self.data, blank], lambda row: self.system)
        by_path = {r["path"]: r for r in rows}
        self.assertTrue(by_path["/dev/sr0"]["protected"])
        self.assertTrue(by_path["/dev/loop0"]["protected"])
        self.assertFalse(by_path["/dev/sdb"]["protected"])
        self.assertTrue(by_path["/dev/sdb"]["selectable"])
        # Live ISO 下保持禁用待验空盘安装候选
        self.assertFalse(by_path["/dev/sdc"].get("install_candidate"))

        # 块设备作为 / 却未被 lsblk 上报时，仍必须拒绝
        block_mi = "24 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
        with patch.object(storage.Path, "is_file", return_value=True), \
                patch.object(storage.Path, "read_text", return_value=block_mi):
            rows_block = storage.discover([live_iso, self.data], lambda row: self.system)
        self.assertFalse(any(r["selectable"] for r in rows_block))

        # 没有已挂载 Live 介质时，即便 / 为 overlay 也必须拒绝
        with patch.object(storage.Path, "is_file", return_value=True), \
                patch.object(storage.Path, "read_text", return_value=mountinfo):
            rows_nomedia = storage.discover([self.data], lambda row: self.system)
        self.assertFalse(any(r["selectable"] for r in rows_nomedia))

    def test_duplicate_uuid(self):
        self.data["uuid"] = "base"
        self.assertFalse(self.rows()[1]["selectable"])

    def test_empty_and_encrypted_skip_probes(self):
        for fs in ("", "crypto_LUKS", "BitLocker"):
            self.data["fstype"] = fs
            rows = storage.discover(self.tree, lambda _: self.fail("unexpected probe"))
            self.assertFalse(rows[1]["selectable"])

    def test_no_release(self):
        self.assertFalse(storage.discover(self.tree, lambda _: None)[1]["selectable"])

    def test_permission_error(self):
        def denied(row):
            raise PermissionError()
        self.assertIn("权限不足", storage.discover(self.tree, denied)[1]["status"])

    def test_confirm(self):
        rows = self.rows()
        self.assertEqual(storage.recheck(rows[1], rows), rows[1])
        for key in ("uuid", "path", "device", "os", "selectable"):
            changed = copy.deepcopy(rows)
            changed[1][key] = None
            with self.assertRaises(ValueError):
                storage.recheck(rows[1], changed)

    def test_missing_route(self):
        with patch.object(host, "read", return_value=""):
            self.assertEqual(host.network()["default_routes"], [])

    def test_default_scan_stays_offline(self):
        with patch("socket.create_connection") as connection:
            host.sense()
            connection.assert_not_called()

    def test_tls_rejects_url(self):
        with self.assertRaises(ValueError):
            host.check_tls("https://example.org/token")

    def test_tls_failure_is_local_to_endpoint(self):
        with patch("socket.create_connection", side_effect=TimeoutError("timeout")):
            self.assertIn("timeout", host.check_tls("example.org"))

    def test_probe_is_read_only(self):
        outputs = ["Type: directory", "Type: symlink", "Type: regular", 'ID=demo\nNAME="Demo OS"']
        with patch.object(storage.os, "access", return_value=True), \
                patch.object(storage, "debug_read", side_effect=outputs) as read:
            self.assertEqual(storage.ext_release("/dev/test")["name"], "Demo OS")
            self.assertEqual([c.args[1] for c in read.call_args_list],
                             ["stat /etc", "stat /etc/os-release", "stat /usr/lib/os-release", "cat /usr/lib/os-release"])
