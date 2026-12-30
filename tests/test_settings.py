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

    @patch.dict(os.environ, {"DASHSCOPE_API_KEY": "private-env"})
    def test_ai_status_endpoint_isolation(self):
        status = prefs.ai_status()
        self.assertEqual(status["router"], "rules")
        self.assertTrue(status["cloud_embedding"]["key_present"])
        self.assertTrue(status["cloud_llm"]["key_present"])
        self.assertFalse(status["connection_tested"])
        self.assertNotIn("private-env", json.dumps(status))
        for field, name in (("url", "cloud_embedding"), ("llm_url", "cloud_llm")):
            cfg = dict(prefs.DEFAULT, **{field: "https://private.example/path"})
            status = prefs.ai_status(cfg)
            self.assertFalse(status[name]["key_present"])
            self.assertNotIn("private", json.dumps(status))

    @patch.dict(os.environ, {"DASHSCOPE_API_KEY": ""})
    def test_ai_status_no_key_and_bad_config(self):
        self.assertFalse(prefs.ai_status()["cloud_llm"]["key_present"])
        self.path.write_text("{", encoding="utf8")
        status = prefs.ai_status()
        self.assertFalse(status["valid_config"])
        self.assertEqual(status["retrieval"], "off")
        self.assertFalse(status["connection_tested"])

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
            prefs.configure(Mock(side_effect=["service", "api", None, None]))
            self.assertEqual(prefs.key_for(prefs.load()), "")
            self.assertEqual(prefs.load()["mode"], "local")

    def test_endpoint_validation(self):
        for url in ("http://a/embeddings", "https://key@a/embeddings", "https://a/embeddings?token=x",
                    "https://a/", "https://a:99999/embeddings"):
            with self.assertRaises(ValueError):
                prefs.save(dict(self.cfg, url=url))

    def test_only_eligible_cards_use_vectors(self):
        prefs.save(self.cfg)
        with patch("embedding.similarity", return_value=[0.9, 0.8]) as api:
            result = enrich(self.report)["knowledge"]
        self.assertEqual(len(api.call_args.args[1]), 2)
        self.assertEqual({o["id"] for o in result["options"]}, {"disk.absent", "disk.changed"})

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

    def test_llm_provider_validation_and_secret_isolation(self):
        import agent
        for bad in ("http://api.deepseek.com/chat/completions", "https://api.deepseek.com/v1/embeddings",
                    "https://k@api.deepseek.com/chat/completions"):
            with self.assertRaises(ValueError):
                prefs.save(dict(self.cfg, llm_url=bad))
        for bad_local in ("https://127.0.0.1:8080/v1/chat/completions",
                          "http://192.168.1.10:8080/v1/chat/completions",
                          "http://127.0.0.1:8080/wrong"):
            with self.assertRaises(ValueError):
                prefs.save(dict(self.cfg, local_url=bad_local))
        with self.assertRaises(ValueError):
            prefs.save(dict(self.cfg, local_embed_url="http://example.org/v1/embeddings"))
        custom = dict(self.cfg, llm_url="https://api.deepseek.com/chat/completions",
                      llm_model="deepseek-chat", llm_key="ds-key", url="", key="embed-key")
        prefs.save(custom)
        with patch("http.client.HTTPSConnection") as factory:
            conn = factory.return_value
            resp = conn.getresponse.return_value
            resp.status = 200
            resp.read.return_value = b'{"choices":[{"finish_reason":"stop","message":{"content":"{\\"ok\\":true}"}}]}'
            self.assertEqual(agent.probe_llm(custom), {"ok": True})
            factory.assert_called_once_with("api.deepseek.com", port=None, timeout=35)
            body = json.loads(conn.request.call_args.kwargs["body"])
            self.assertEqual(body["model"], "deepseek-chat")
            self.assertNotIn("enable_thinking", body)
        with patch.dict(os.environ, DASHSCOPE_API_KEY="env-bailian", clear=True):
            self.assertEqual(prefs.llm_key_for(dict(custom, llm_key="")), "")

    def test_local_model_mismatch_rejects_query_or_document_batch(self):
        cfg = dict(self.cfg, local_embed_url="http://127.0.0.1:8081/v1/embeddings",
                   local_embed_model="fixture", local_embed_dim=2)

        def reply(name):
            return json.dumps(dict(model=name, data=[dict(index=0, embedding=[1, 0])])).encode()

        with (patch("http.client.HTTPConnection") as factory,
              patch("embedding.cache_root", return_value=self.path.parent / "cache"),
              patch("embedding.persist") as save):
            response = factory.return_value.getresponse.return_value
            response.status = 200
            for models in (["wrong"], ["fixture", "wrong"], [None]):
                response.read.side_effect = [reply(model) for model in models]
                with self.assertRaisesRegex(ValueError, "model mismatch"):
                    embedding.similarity_local("query", ["doc"], cfg)
                save.assert_not_called()
            response.read.side_effect = [reply("fixture"), reply("fixture")]
            self.assertEqual(embedding.similarity_local("query", ["doc"], cfg), [1.0])
            save.assert_called_once()
            response.read.side_effect = [reply("default-model")]
            self.assertEqual(embedding.probe_local(dict(cfg, local_embed_model="")), [(1.0, 0.0)])

    def test_default_model_pins_one_response_identity_per_search(self):
        cfg = dict(self.cfg, local_embed_url="http://127.0.0.1:8081/v1/embeddings",
                   local_embed_model="", local_embed_dim=2)

        def reply(name, row=(1, 0)):
            data = dict(data=[dict(index=0, embedding=row)])
            if name is not None:
                data["model"] = name
            return json.dumps(data).encode()

        with (patch("http.client.HTTPConnection") as factory,
              patch("embedding.cache_root", return_value=self.path.parent / "cache")):
            response = factory.return_value.getresponse.return_value
            response.status = 200
            for pair in (("a", "b"), ("a", None), (None, "a"), ("", ""), (42, 42)):
                response.read.side_effect = [reply(name) for name in pair]
                with self.assertRaises(ValueError):
                    embedding.similarity_local("query", ["doc"], cfg)
            for name, vector, expected in (("a", (1, 0), 1.), ("b", (0, 1), 0.),
                                           (None, (1, 0), 1.), (None, (0, 1), 0.)):
                response.read.side_effect = [reply(name), reply(name, vector)]
                self.assertEqual(embedding.similarity_local("query", ["doc"], cfg), [expected])
            response.read.side_effect = [reply("a")]
            self.assertEqual(embedding.similarity_local("query", ["doc"], cfg), [1.])
            self.assertNotIn("_response_model", cfg)

    def test_local_loopback_embedding(self):
        local_cfg = dict(self.cfg, local_embed_url="http://127.0.0.1:8081/v1/embeddings",
                         local_embed_model="bge-m3", local_embed_dim=2, key="")
        prefs.save(local_cfg)
        with patch("http.client.HTTPConnection") as factory:
            conn = factory.return_value
            resp = conn.getresponse.return_value
            resp.status = 200
            resp.read.return_value = b'{"data":[{"index":0,"embedding":[3,4]}]}'
            self.assertEqual(embedding.probe_local(local_cfg), [(0.6, 0.8)])
            factory.assert_called_once_with("127.0.0.1", port=8081, timeout=10)


class NetworkTests(unittest.TestCase):
    def test_wifi_and_active_link(self):
        rows = ["eth0:ethernet:connected", "wlan0:wifi:disconnected"]
        with patch("net_menu.query", side_effect=[rows, ["enabled"], ["99:WPA2:lab:test"], rows]), \
                patch("net_menu.change") as run:
            net_menu.connect(lambda title, choices: choices[0][1], True)
            self.assertEqual(run.call_args.args, ("device", "wifi", "connect", "lab:test", "ifname", "wlan0"))

    def test_recheck_before_connection(self):
        with patch("net_menu.query", side_effect=[["eth0:ethernet:disconnected"], ["eth0:ethernet:connected"]]), \
                patch("net_menu.change") as run:
            net_menu.connect(lambda title, choices: choices[0][1], False)
            run.assert_not_called()

    def test_preserve_existing_route(self):
        with patch("net_menu.network", return_value={"default_routes": ["lab"]}), \
                patch("net_menu.devices") as scan:
            net_menu.automatic(None, startup=True)
            scan.assert_not_called()

    def test_prefer_carrier_and_verify(self):
        with patch("net_menu.devices", return_value=[("eth1", "ethernet", "disconnected")]), \
                patch("net_menu.read", return_value="1"), patch("os.geteuid", create=True, return_value=0), \
                patch("net_menu.network", side_effect=[{"default_routes": v} for v in ([], [], ["eth1"])]), \
                patch("builtins.input", return_value="1"), patch("subprocess.call", return_value=0) as call:
            net_menu.automatic(None)
            self.assertEqual(call.call_args.args[0][-3:], ["device", "connect", "eth1"])

    def test_route_appears_during_confirmation(self):
        with patch("net_menu.candidates", return_value=[("eth1", ("device", "connect", "eth1"))]), \
                patch("net_menu.network", side_effect=[{"default_routes": []}, {"default_routes": ["lab"]}]), \
                patch("builtins.input", return_value="1"), patch("subprocess.call") as call:
            net_menu.automatic(None)
            call.assert_not_called()

    def test_saved_wireless_only(self):
        uuid = "12345678-0000-0000-0000-000000000000"
        with patch("net_menu.query", side_effect=[["wifi0:wifi:disconnected"],
                [uuid + ":802-11-wireless:yes"], [uuid + " | lab"]]):
            self.assertEqual(net_menu.candidates()[0][1], ("connection", "up", "uuid", uuid, "ifname", "wifi0"))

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


    def test_network_check_independent_of_api(self):
        with patch("net_menu.load", side_effect=AssertionError), patch("socket.getaddrinfo"), \
                patch("net_menu.check_tls", return_value="OK") as check:
            net_menu.check_internet()
            self.assertEqual(check.call_count, 2)

    def test_recheck_device_after_confirmation(self):
        path = Path("pci-device")
        with patch("net_menu.missing_drivers", return_value=[(path, "pci:123", ["e1000"])]), \
                patch("builtins.input", return_value="1"), patch("net_menu.read", return_value="pci:456"), \
                patch("subprocess.call") as run:
            net_menu.setup_driver(lambda title, choices: choices[0][1])
            run.assert_not_called()

    def test_usb_filters_non_network_modules(self):
        with patch("subprocess.run", side_effect=[Mock(stdout="ethernet_driver\nusb_storage"),
                   Mock(stdout="/kernel/drivers/net/usb/ethernet_driver.ko"),
                   Mock(stdout="/kernel/drivers/usb/storage/usb-storage.ko")]):
            self.assertEqual(net_menu.modules("usb:abc", True), ["ethernet_driver"])

    def test_configured_addresses(self):
        with patch("net_menu.query", return_value=["10.1.2.3/24", "", "fe80::5/64"]):
            self.assertEqual(net_menu.addresses("eth0"), "10.1.2.3/24, fe80::5/64")
