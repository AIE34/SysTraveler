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
