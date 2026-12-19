"""Exercise installation routing with ordinary files only."""
from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import maintenance as m


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Path(tmp.name)
        self.sim = self.lab / "simulation"
        self.sim.mkdir()
        self.old = self.lab / "target"
        self.old.write_bytes(b"OLD")
        self.stage = self.lab / "preinstall-example"
        self.stage.mkdir()
        self.disk = self.stage / "disk.raw"
        self.disk.write_bytes(b"NEW")
        self.backup = self.stage / "original.raw"
        self.backup.write_bytes(self.old.read_bytes())
        self.before = m.fingerprint(self.old)
        self.root = dict(uuid="new", partuuid="AB")
        self.binding = dict(size=3, uuid="old", partuuid="12", partitions=["12"])
        self.row = dict(disk="/dev/mock", device="mock")
        self.enterContext(patch.object(m.lab, "LAB", self.lab))
        self.enterContext(patch.object(m, "private_file", side_effect=lambda p: p))
        self.enterContext(patch.object(m, "sync_directory"))
        self.enterContext(patch.object(m, "audit"))
        self.enterContext(patch.object(m, "layout", return_value=(self.disk, [self.root], self.root)))
        self.enterContext(patch("sys.stdout"))

    def write(self, phrase, verify=None):
        with (self.old.open("r+b") as handle, patch.object(m, "inspect", side_effect=verify,
                  return_value=self.row), patch("builtins.input", return_value=phrase),
              patch.object(m.simulation, "open_target",
                           return_value=nullcontext((handle.fileno(), 3))) as opening):
            result = m.commit_disk(self.binding, "token", self.stage, self.before)
            if result == 0:
                opening.assert_not_called()
            return result

    def test_exact_confirmation_only(self):
        for answer in ("", "1", "重装 /dev/other", "覆盖 /dev/mock"):
            self.assertEqual(self.write(answer), 0)
        self.assertEqual(self.old.read_bytes(), b"OLD")

    def test_changed_source(self):
        self.old.write_bytes(b"ALT")
        with self.assertRaises(ValueError):
            self.write("重装 /dev/mock")
        self.assertEqual(self.old.read_bytes(), b"ALT")

    def test_invalid_backup(self):
        self.backup.write_bytes(b"BAD")
        with self.assertRaises(ValueError):
            self.write("重装 /dev/mock")
        self.assertEqual(self.old.read_bytes(), b"OLD")

    def test_identity_changed_during_confirmation(self):
        with self.assertRaises(ValueError):
            self.write("重装 /dev/mock", [self.row, dict(device="other")])
        self.assertEqual(self.old.read_bytes(), b"OLD")

    def test_file_replacement_and_registration(self):
        self.assertEqual(self.write("重装 /dev/mock"), 11)
        self.assertEqual(self.old.read_bytes(), b"NEW")
        self.assertEqual(self.backup.read_bytes(), b"OLD")
        with (patch.object(m.lab, "registration", return_value=self.binding),
              patch.object(m.lab, "inspect_target", return_value=(self.row, None, [])) as inspect):
            self.assertEqual(m.inspect(self.binding, "newtoken"), self.row)
            self.assertEqual(inspect.call_args.args[0]["uuid"], "new")
            self.assertTrue(inspect.call_args.kwargs["installed"])
            self.assertEqual(self.binding["uuid"], "old")

    def test_simulation_reentry_requires_matching_record(self):
        args = (self.sim, self.binding, self.disk, [self.root], self.root)
        with self.assertRaises(ValueError):
            m.simulated(*args)
        m.record(self.sim, self.binding, [self.root], self.root)
        self.assertTrue(m.simulated(*args))
        self.binding["uuid"] = "other"
        with self.assertRaises(ValueError):
            m.simulated(*args)

    def test_cancel_before_install(self):
        with (patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(m, "inspect", return_value=self.row),
              patch.object(m.subprocess, "check_output", return_value=b"512"),
              patch("builtins.input", return_value="0"),
              patch.object(m.installer, "install") as install,
              patch.object(m, "backup") as backup):
            self.assertEqual(m.reinstall(None, self.lab, self.binding, None, "token"), 0)
            install.assert_not_called()
            backup.assert_not_called()

    def test_simulation_never_opens_device(self):
        (self.sim / "disk.raw").write_bytes(b"OLD")
        with (patch.object(sys.stdin, "isatty", return_value=True),
              patch.object(m.migrate, "check_dir"), patch.object(m, "store", return_value=self.lab),
              patch.object(m, "locked_case", return_value=nullcontext()),
              patch.object(m, "bundles", return_value=[("bundle", "bundle")]),
              patch.object(m, "export", return_value=self.lab / "bundle") as export,
              patch.object(m.migrate, "verify", return_value=dict(home_files=1, skipped=0)),
              patch.object(m, "import_data") as restore,
              patch.object(m.getpass, "getpass", return_value="test-password"),
              patch.object(m.installer, "media"), patch.object(m.installer, "install"),
              patch.object(m.installer, "check_boot", return_value="new") as boot,
              patch.object(m.installer, "activate", return_value=self.stage) as activate,
              patch.object(m.simulation, "open_target") as device,
              patch("builtins.input", side_effect=["1", "1"])):
            result = m.reinstall(lambda title, opts: "bundle", self.sim, self.binding, None)
            self.assertEqual(result, 0)
            export.assert_called_once()
            restore.assert_called_once()
            self.assertEqual(boot.call_count, 2)
            self.assertEqual(activate.call_args.args[1], self.sim)
            device.assert_not_called()
