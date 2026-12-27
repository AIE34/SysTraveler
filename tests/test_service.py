import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import service


class ServiceControl(unittest.TestCase):
    def invoke(self, action, answer="n", uid=1000):
        with patch.object(sys, "platform", "linux"), patch.object(Path, "is_dir", return_value=True), \
                patch.object(service.os, "geteuid", return_value=uid, create=True), \
                patch.object(sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", return_value=answer) as prompt, \
                patch("subprocess.call", return_value=0) as call, redirect_stdout(io.StringIO()):
            code = service.control(action)
            return code, prompt, call

    def test_cancel(self):
        code, prompt, call = self.invoke("start", "")
        self.assertNotEqual(code, 0)
        prompt.assert_called_once()
        call.assert_not_called()

    def test_approve_fixed_unit_only(self):
        for action in ("start", "stop", "restart"):
            code, prompt, call = self.invoke(action, "y")
            self.assertEqual(code, 0)
            prompt.assert_called_once()
            call.assert_called_once_with(["/usr/bin/sudo", "--", "/usr/bin/systemctl",
                                          action, "syst.service"])

    def test_root(self):
        _, prompt, call = self.invoke("restart", uid=0)
        prompt.assert_not_called()
        call.assert_called_once_with(["/usr/bin/systemctl", "restart", "syst.service"])

    def test_status_unprivileged(self):
        _, prompt, call = self.invoke("status")
        prompt.assert_not_called()
        call.assert_called_once_with(["/usr/bin/systemctl", "--no-pager", "status", "syst.service"])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux inventory")
class RestrictedSocket(unittest.TestCase):
    def test_live_never_scans_when_socket_creation_is_denied(self):
        with patch("service.socket.socket", side_effect=PermissionError), patch("service.inventory") as scan:
            self.assertIsNone(service.client_devices(live=b"live.start"))
            scan.assert_not_called()

    def test_inventory_failure_stops_selection(self):
        import subprocess
        for exc in (PermissionError(), FileNotFoundError(), subprocess.CalledProcessError(1, ["lsblk"]),
                    subprocess.TimeoutExpired(["lsblk"], 12), ValueError(), KeyError()):
            with self.subTest(error=type(exc)), patch("service.socket.socket", side_effect=PermissionError), \
                    patch("service.inventory", side_effect=exc), patch("service.discover") as discover, \
                    patch("offline.assess") as assess:
                with self.assertRaisesRegex(RuntimeError, "lsblk"):
                    service.client_devices({"path": "/dev/fixture"})
                discover.assert_not_called()
                assess.assert_not_called()

    def test_cli_directory_still_rechecks_inventory_and_routes_history(self):
        import json
        import runpy
        import tempfile
        main = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src/__main__.py"))["main"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/os-release").write_text("ID=arch\nNAME=Arch\n")
            (root / "var/log").mkdir(parents=True)
            (root / "var/log/messages").write_text("error: failed to init transaction (unable to lock database)\n")
            out = io.StringIO()
            with patch.object(sys, "argv", ["syst", "assess", "--target", tmp, "--json"]), \
                    patch("service.socket.socket", side_effect=PermissionError), \
                    patch("service.inventory", return_value=[]) as inventory, \
                    patch("service.discover", return_value=[]) as discover, \
                    patch("library.changes", return_value={}), \
                    patch("profiles.retrieval_mode", return_value="offline"), redirect_stdout(out):
                self.assertEqual(main(), 0)
            self.assertEqual(inventory.call_count, 2)
            self.assertEqual(discover.call_count, 2)
            result = json.loads(out.getvalue())
            self.assertEqual(result["target_os"]["id"], "arch")
            self.assertIn("pacman.lock", {item["id"] for item in result["knowledge"]["options"]})
