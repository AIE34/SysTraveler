"""使用临时配置、伪接口和设备清单验证自动检索和管理权限边界。"""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import embedding
from knowledge import enrich
import net_menu
from offline import new_report, apply_skills
import preferences as prefs
import service


class SettingsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "settings.json"
        self.enterContext(patch("preferences.location", return_value=self.path))
        self.enterContext(patch("library.changes", return_value={}))
        self.cfg = dict(prefs.DEFAULT, mode="online", key="example")
        self.report = new_report("offline", "private", "private")
        apply_skills("UUID=private /boot ext4 defaults", [dict(path="private", uuid="x")], self.report)

    def test_private_and_invalid(self):
        self.assertEqual(prefs.load()["mode"], "local")
        prefs.save(self.cfg)
        self.assertEqual(prefs.load(), self.cfg)
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            self.path.chmod(0o644)
            self.assertEqual(prefs.load()["mode"], "off")
        self.path.write_text("{", encoding="utf8")
        self.assertTrue(prefs.load()["invalid"])

    def test_off_still_collects_evidence(self):
        prefs.save(dict(self.cfg, mode="off"))
        with patch("retrieval.search") as search:
            k = enrich(self.report)["knowledge"]
            self.assertTrue(k["evidence"]["records"])
            self.assertEqual(k["options"], [])
            self.assertIn("overview", k)
            search.assert_not_called()

    def test_fallback_and_local_override(self):
        prefs.save(self.cfg)
        with patch("embedding.similarity", side_effect=TimeoutError) as api:
            self.assertEqual(enrich(self.report, False)["knowledge"]["backend"], "bm25")
            api.assert_not_called()
            k = enrich(self.report)["knowledge"]
            self.assertEqual(k["backend"], "bm25-fallback")
            self.assertTrue(k["options"])
            self.assertNotIn("private", str(api.call_args))

    def test_endpoint_change_clears_secret(self):
        prefs.save(self.cfg)
        with patch("builtins.input", side_effect=["https://example.org/v1/embeddings", "1"]), \
                patch.dict(os.environ, DASHSCOPE_API_KEY="provider"):
            prefs.configure(Mock(side_effect=["api", None]))
            self.assertEqual(prefs.key_for(prefs.load()), "")
            self.assertEqual(prefs.load()["mode"], "local")

    def test_endpoint_validation(self):
        for url in ("http://a/embeddings", "https://key@a/embeddings", "https://a/embeddings?token=x",
                    "https://a/", "https://a:99999/embeddings"):
            with self.assertRaises(ValueError):
                prefs.save(dict(self.cfg, url=url))

    def test_custom_probe(self):
        prefs.save(dict(self.cfg, model="custom", dim=2, url="https://example.org:8080/v1/embeddings"))
        with patch("http.client.HTTPSConnection") as factory:
            connection = factory.return_value
            response = connection.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"data":[{"index":0,"embedding":[3,4]}]}'
            self.assertEqual(embedding.probe(), [(0.6, 0.8)])
            factory.assert_called_once_with("example.org", port=8080, timeout=10)
            args = connection.request.call_args
            self.assertEqual(args.args, ("POST", "/v1/embeddings"))
            body = json.loads(args.kwargs["body"])
            self.assertEqual(body["model"], "custom")
            self.assertNotIn("dimensions", body)
            self.assertNotIn("example", str(body))


class NetworkTests(unittest.TestCase):
    def test_wifi_and_active_link(self):
        rows = ["eth0:ethernet:connected", "wlan0:wifi:disconnected"]
        with patch("net_menu.query", side_effect=[rows, ["enabled"], ["99:WPA2:lab:test"], rows]), \
                patch("net_menu.change") as run:
            net_menu.connect(lambda title, choices: choices[0][1], True)
            run.assert_called_once_with("device", "wifi", "connect", "lab:test", "ifname", "wlan0")

    def test_recheck_before_connection(self):
        with patch("net_menu.query", side_effect=[["eth0:ethernet:disconnected"], ["eth0:ethernet:connected"]]), \
                patch("net_menu.change") as run:
            net_menu.connect(lambda title, choices: choices[0][1], False)
            run.assert_not_called()

    def test_decline(self):
        with patch("builtins.input", return_value="0"), patch("subprocess.call") as run:
            net_menu.change("radio", "wifi", "on")
            run.assert_not_called()

    def test_autostart_only_when_inactive(self):
        with patch("sys.platform", "linux"), patch.object(Path, "is_dir", return_value=True), \
                patch("os.geteuid", create=True, return_value=1000), \
                patch("subprocess.run", side_effect=[Mock(returncode=x) for x in (0, 3, 0)]) as run:
            service.ensure_started()
            self.assertEqual(run.call_count, 1)
            service.ensure_started()
            self.assertEqual(run.call_args.args[0], ["/usr/bin/sudo", "-n", "--", service.CTL, "start", service.UNIT])
