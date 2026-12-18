import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import check
from offline import collect, new_report
from skills.health import space, stalls, units


class CheckTests(unittest.TestCase):
    @patch("check.command", return_value=["bad.service loaded failed failed Lab"])
    def test_failed_unit(self, _):
        result = units({"units": check.failed_units()})
        self.assertEqual(result.status, "risk")
        self.assertEqual(result.evidence, ["bad.service"])

    @patch("check.command", return_value=["header", "/boot vfat 8% -", "/home x ext4 4% 95%"])
    def test_inodes_and_spaces(self, _):
        rows = check.filesystems()
        self.assertEqual(rows[1]["mount"], "/home x")
        self.assertEqual(space({"mounts": rows}).status, "risk")
        self.assertEqual(space({"mounts": rows[:1]}).status, "clear")

    @patch("check.command", return_value=["1 S init", "20 D worker 1"])
    def test_blocked(self, _):
        self.assertEqual(check.blocked(), [{"pid": 20, "name": "worker 1"}])

    @patch("check.Path.read_text", return_value="some avg10=12.11 avg60=3.00 total=100")
    def test_psi(self, _):
        self.assertEqual(stalls({"cpu": check.psi("cpu")}).status, "clue")
        self.assertEqual(stalls({"io": 0}).status, "unknown")

    @patch("check.counters")
    @patch("check.readonly", return_value=[])
    @patch("check.connectivity", return_value={})
    @patch("check.journal", return_value={})
    @patch("check.sys.platform", "linux")
    @patch("check.psi", side_effect=FileNotFoundError)
    @patch("check.command", side_effect=[[], PermissionError(), ["1 S init"]])
    def test_partial_failure(self, *_):
        result = check.check()
        by_id = {item["id"]: item["status"] for item in result["skills"]}
        self.assertEqual([by_id["host." + k] for k in ("units", "mounts", "blocked", "psi")],
                         ["clear", "unknown", "clear", "unknown"])
        self.assertEqual(result["gaps"]["mounts"], "PermissionError")

    @patch("check.command", side_effect=AssertionError)
    def test_history_not_current_state(self, _):
        text = "systemd[1]: backup.service: Failed with result 'exit-code'."
        report = collect(new_report("offline", "/dev/example", "Lab"), [],
                         lambda name: text if name == "var/log/syslog" else None)
        self.assertEqual(report["history"][0]["device"], "backup.service")
        self.assertFalse(report["risks"])
