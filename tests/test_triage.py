import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import probes
from offline import collect, new_report
from skills import REGISTRY
from skills.health import units
from skills.triage import disks, processes, network, kernel, readonly
from symptoms import log_signals


class TriageTests(unittest.TestCase):
    @patch("probes.os.sysconf", side_effect=[100, 4096], create=True)
    def test_pid_reuse_and_independent_ranking(self, _):
        old = {1: ("first", 1, 0, 50), 2: ("second", 2, 0, 100), 3: ("old", 3, 0, 1)}
        new = {1: ("first", 1, 200, 50), 2: ("second", 2, 1, 512), 3: ("new", 4, 999, 999)}
        rates = probes.process_rates(old, new, 2)
        self.assertEqual([r["pid"] for r in rates["cpu_pct"]], [1, 2])
        self.assertEqual(rates["cpu_pct"][0]["cpu_pct"], 100)
        self.assertEqual(rates["rss_mib"][0]["rss_mib"], 2)
        self.assertEqual(processes({"processes": {"rates": rates}}).status, "clue")

    def test_disk_units_and_resets(self):
        zero = (0,)*7
        data = (5, 4096, 600, 5, 2048, 400, 1500)
        rows = probes.disk_rates({"a": zero, "b": data}, {"a": data, "b": zero}, 2)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["await_ms"], 100)
        self.assertEqual(rows[0]["busy_pct"], 75)
        self.assertEqual(rows[0]["read_mib_s"], 1)
        self.assertEqual(rows[0]["write_mib_s"], 0.5)
        self.assertEqual(disks({"disks": {"rates": rows}}).status, "clue")
        self.assertIsNone(probes.disk_rates({"a": zero}, {"a": zero}, 1)[0]["await_ms"])

    @patch("extra_checks.interface_errors", return_value={})
    def test_missing_disk_does_not_erase_processes(self, _interfaces):
        facts, gaps = {}, {}
        with patch("probes.disks", side_effect=PermissionError), patch("probes.time.sleep"), \
                patch("probes.processes", return_value={1: ("test", 1, 1, 1)}), \
                patch("probes.linux_snapshot", return_value={}), patch("probes.sample", return_value={}), \
                patch("probes.process_rates", return_value={}):
            probes.counters(facts, gaps)
        self.assertEqual(gaps, {"disks": "PermissionError"})
        self.assertIn("processes", facts)

    def test_correlation_and_no_raw_logs(self):
        command = Mock(side_effect=[["Result=exit-code", "ExecMainStatus=1"],
                                    ["Could not resolve host: secret.example"]])
        details = probes.unit_details(command, ["cache.service", "--unsafe", "*.service"])
        self.assertEqual(len(details), 1)
        self.assertNotIn("secret.example", str(details))
        status = {"units": ["cache.service"], "unit_details": details,
                  "network": dict(up=["eth0"], default_routes=[], nameservers=0)}
        self.assertEqual(network(status).status, "clue")
        self.assertIn("DNS", units(status).next_check)
        self.assertIn("网络解析异常", units(status).summary)

    def test_log_absence_and_kernel_signals(self):
        self.assertEqual(kernel({"kernel": {"lines": 0}}).status, "unknown")
        flags = log_signals(["nvme0: I/O timeout", "watchdog: soft lockup", "oom-kill: x"])
        self.assertEqual(len(flags), 3)
        self.assertEqual(kernel({"kernel": {"lines": 3, "signals": flags}}).status, "clue")

    @patch("probes.Path.read_text", return_value="1 2 3 / / ro,nosuid - ext4 dev rw\n2 3 4 / /sys ro - sysfs sys ro")
    def test_readonly_mount(self, _):
        self.assertEqual(probes.readonly(), ["/"])
        self.assertEqual(readonly({"readonly": ["/"]}).status, "clue")

    def test_duplicate_mount_and_ignored_swap(self):
        text = "UUID=A /data ext4 defaults\nUUID=B /data ext4 defaults\nUUID=C none swap sw\nUUID=D none swap sw"
        rows = [dict(uuid=x, path=x, protected=False) for x in "ABCD"]
        result = REGISTRY.run("local_static", fstab=text, target="/", rows=rows, local=True)[0]
        self.assertEqual([r["status"] for r in result["evidence"]], ["clear", "risk", "clear", "clear"])

    def test_offline_never_uses_host(self):
        with patch("probes.network", side_effect=AssertionError):
            report = collect(new_report("offline", "/dev/test", "Lab"), [],
                             lambda path: "Dependency failed for /data" if path == "var/log/boot.log" else None)
        self.assertEqual(report["history"][0]["signal"], "单元依赖失败")
        self.assertFalse(report["risks"])
        self.assertFalse(any(r["id"].startswith("host.") for r in report["skills"]))
