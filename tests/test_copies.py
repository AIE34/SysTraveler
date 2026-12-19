from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import copies


class MenuTests(unittest.TestCase):
    def test_cancel_does_not_install(self):
        with (patch.object(sys, "platform", "linux"),
              patch("copies.os.geteuid", create=True, return_value=0),
              patch("copies.os.umask"), patch("installer.main") as install):
            def cancel(title, options):
                self.assertNotIn("replace", [value for _, value in options])
            copies.main(cancel)
            install.assert_not_called()

    def test_restore_targets_only_case(self):
        with patch.object(copies, "choices", return_value=[]), patch("migrate.main") as call:
            answers = iter(["bundle", "case1"])
            copies.run(lambda *a: next(answers), "restore")
            call.assert_called_once_with(["restore", "bundle", "--case", "case1"])

    def test_name_not_option(self):
        with patch("builtins.input", return_value="--replace"), patch("installer.main") as install:
            with self.assertRaises(ValueError):
                copies.run(None, "install")
            install.assert_not_called()

    def test_install_requires_selection(self):
        with self.assertRaises(ValueError):
            copies.main(None, "install")
        with (patch.object(sys, "platform", "linux"),
              patch("copies.os.geteuid", create=True, return_value=0),
              patch("copies.os.umask"), patch("maintenance.selected") as run):
            copies.main(None, "install", "token")
            run.assert_called_once_with(None, "install", "token")

    def test_wrong_target_blocks_export_and_report(self):
        with (patch("labdisk.registration", return_value={}),
              patch("labdisk.inspect_target", side_effect=ValueError("changed")),
              patch("migrate.main") as export, patch("reports.main") as report):
            for action in ("export", "report"):
                with self.assertRaises(ValueError):
                    copies.run(None, action, "selected")
            export.assert_not_called()
            report.assert_not_called()
