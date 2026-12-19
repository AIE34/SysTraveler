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
