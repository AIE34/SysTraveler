"""验收手动入口、卡片双向索引与目标隔离；不启动服务或 QEMU。"""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from casebook import CARDS, SCENES
from kb.model import probe_links
from probe_cli import main
from skills import REGISTRY


class ProbeCLI(unittest.TestCase):
    def output(self, *args):
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(list(args)), 0)
        return json.loads(out.getvalue())

    def test_inverse_catalog_does_not_execute(self):
        with patch.object(REGISTRY, "invoke") as invoke:
            directory = {entry["id"]: entry for entry in self.output("--json")}
        invoke.assert_not_called()
        self.assertEqual(directory, probe_links())
        for pid, entry in directory.items():
            cards = [c for c in CARDS if pid in c.probes]
            self.assertTrue(cards and entry["purpose"] and entry["sources"])
            self.assertEqual(entry["cards"], [c.key for c in cards])
            for card in cards:
                self.assertTrue(any(pid in card.hints(mode)["probes"] for mode in SCENES[card.key]))
        quota = next(c for c in CARDS if c.key == "disk.quota")
        self.assertTrue(quota.hints("check")["manual_only"])

    def test_rejects_writes_implicit_execution_and_mismatched_modes(self):
        with patch.object(REGISTRY, "invoke") as invoke, redirect_stderr(StringIO()):
            for args in (["repair.boot", "--run"], ["probe.network", "--root", "foo"],
                         ["probe.network", "--local-static", "--run"],
                         ["probe.offline_unit", "--root", "foo", "--run"],
                         ["probe.offline_unit", "--unit", "a.service"], ["--run"]):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    main(args)
            invoke.assert_not_called()

    def test_directory_unit_returns_only_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "etc/systemd/system"
            target.mkdir(parents=True)
            (root / "etc/os-release").write_text("ID=ubuntu\nNAME=Ubuntu\n", encoding="utf-8")
            (target / "demo.service").write_text(
                "[Unit]\nRequires=other.service\n[Service]\nEnvironment=TOKEN=fixture-secret\n", encoding="utf-8")
            data = self.output("probe.offline_unit", "--root", folder, "--unit", "demo.service", "--run")
            self.assertEqual(data["result"]["links"], {"Requires": ["other.service"]})
            self.assertEqual(data["result"]["runtime"], "unknown")
            self.assertNotIn("fixture-secret", json.dumps(data))
            (root / "etc/fstab").write_text("UUID=missing / ext4 defaults 0 1\n", encoding="utf-8")
            data = self.output("probe.offline_fstab", "--root", folder, "--run")
            self.assertEqual(data["result"]["status"], "unknown")

    def test_local_static_uses_linux_root_only(self):
        with patch("probe_cli.sys.platform", "linux"), patch("offline.directory_text", return_value=None) as read:
            data = self.output("probe.offline_config", "--local-static", "--run")
        self.assertEqual(data["mode"], "local_static")
        self.assertEqual(data["result"]["runtime"], "unknown")
        self.assertTrue(read.call_args_list)
        self.assertTrue(all(call.args[0] == Path("/") for call in read.call_args_list))

    def test_simulation_input_cannot_be_treated_as_offline(self):
        report = dict(mode="simulation", silent_seconds=0, serial_signals=[],
                      skills=[dict(id="guest.boot", evidence=["内核崩溃"])])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            data = self.output("probe.simulation", "--simulation-report", str(path), "--run")
            self.assertEqual(data["result"]["stage"], "内核崩溃")
            report["mode"] = "offline"
            path.write_text(json.dumps(report), encoding="utf-8")
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised:
                main(["probe.simulation", "--simulation-report", str(path), "--run"])
            self.assertEqual(raised.exception.code, 1)
