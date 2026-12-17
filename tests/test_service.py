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
