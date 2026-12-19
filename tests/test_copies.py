from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import copies


class MenuTests(unittest.TestCase):
    def test_cancel_does_not_install(self):
        with patch.object(copies, "choices", return_value=[]), patch("installer.main") as install:
            copies.run(lambda *args: None, "replace")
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

    def test_install_menu_is_independent(self):
        with (patch.object(sys, "platform", "linux"),
              patch("copies.os.geteuid", create=True, return_value=0),
              patch("copies.os.umask")):
            def cancel(title, options):
                self.assertIn("原盘不变", title)
                self.assertEqual([key for _, key in options], ["check", "install", "replace", "boot"])
            self.assertEqual(copies.main(cancel, "install"), 0)

    def test_wrong_target_blocks_export_and_report(self):
        with (patch("labdisk.registration", return_value={}),
              patch("labdisk.inspect_target", side_effect=ValueError("changed")),
              patch("migrate.main") as export, patch("reports.main") as report):
            for action in ("export", "report"):
                with self.assertRaises(ValueError):
                    copies.run(None, action, "selected")
            export.assert_not_called()
            report.assert_not_called()
