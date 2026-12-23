"""启动推荐、会话授权和诊断隔离。"""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import profiles
from preferences import DEFAULT
from knowledge import enrich
from offline import new_report


class ProfileTests(unittest.TestCase):
    def test_recommendations(self):
        info = dict(architecture="x86_64",memory={"MemAvailable":5*2**30})
        with (patch("profiles.local_ready",return_value=False) as local,
              patch("profiles.load",return_value=dict(DEFAULT,key="test")),
              patch("sys.stdout")):
            self.assertEqual(profiles.inspect(info)[2],"rules")
            info["network"] = dict(default_routes=["eth0"])
            self.assertEqual(profiles.inspect(info)[2],"cloud")
            self.assertTrue(profiles.render(info,lambda *_:None)["local"])
            local.return_value = True
            self.assertEqual(profiles.inspect(info)[2],"local")
            self.assertEqual(profiles.inspect(info,{"local":"failed"})[2],"cloud")
            self.assertEqual(profiles.inspect(info,{"local":"failed","cloud":"failed"})[2],"rules")

    def test_cloud_custom_port_and_missing_credentials(self):
        cfg = dict(DEFAULT,key="test",url="https://example.org:8443/embeddings")
        with (patch("profiles.load",return_value=cfg),patch.dict(os.environ,{},clear=True),
              patch("profiles.local_ready",return_value=False),
              patch("host.check_tls",return_value="握手成功") as tls):
            self.assertTrue(profiles.inspect({"network":{"default_routes":["eth0"]}})[1]["cloud"])
            tls.assert_not_called()
            self.assertTrue(profiles.verify("cloud"))
            tls.assert_called_with("example.org",8443)

    def test_model_protocol(self):
        with patch("dispatch.local") as ask, patch("sys.stdout"):
            for answer,expected in [({},False),({"probe":True},False),({"probe":3},False),({"probe":1},True)]:
                ask.return_value = answer
                self.assertEqual(profiles.verify("local"),expected)
            ask.side_effect = TimeoutError
            self.assertFalse(profiles.verify("local"))

    def test_session_precedence(self):
        report = new_report("offline","sample","Ubuntu")
        with (patch("preferences.load",return_value=dict(DEFAULT,mode="online",joint=True)),
              patch("retrieval.explain",return_value={"options":[]}) as explain):
            with profiles.session("rules"):
                self.assertEqual(enrich(report,True)["knowledge"]["status"],"disabled")
                explain.assert_not_called()
                with profiles.session("local"):
                    enrich(report,True)
                    explain.assert_called_once_with(report,False)
                self.assertEqual(profiles.active,"rules")
            self.assertIsNone(profiles.active)
            with profiles.session("cloud"):
                enrich(report)
                explain.assert_called_with(report,True)

    def test_recommend_local_models_tiers(self):
        vm = dict(architecture="x86_64", features=["avx2"], memory={"MemAvailable": 3.5 * 2**30},
                  gpu=[dict(vendor="VMware", name="VMware SVGA II（虚拟显卡）", driver="vmwgfx", virtual=True)])
        rec_vm = profiles.recommend_local_models(vm, free_bytes=10 * 2**30)
        self.assertEqual(rec_vm["recommended_id"], "qwen2.5-1.5b-q4_k_m")
        self.assertTrue(any("虚拟显卡" in n for n in rec_vm["notes"]))
        high = dict(architecture="x86_64", features=["avx2"], memory={"MemAvailable": 16 * 2**30},
                    gpu=[dict(vendor="NVIDIA", name="RTX", driver="nvidia", vram_mib=12288, virtual=False)])
        rec_high = profiles.recommend_local_models(high, free_bytes=20 * 2**30)
        self.assertEqual(rec_high["recommended_id"], "qwen3-4b-2507-q4_k_m")
        arm = dict(architecture="aarch64", features=[], memory={"MemAvailable": 8 * 2**30}, gpu=[])
        self.assertEqual(profiles.recommend_local_models(arm)["recommended_id"], "")

    def test_custom_cloud_llm_tls_and_local_endpoints(self):
        cfg = dict(DEFAULT, llm_url="https://api.deepseek.com/chat/completions", llm_model="deepseek-chat",
                   llm_key="k1", url="https://api.siliconflow.cn/v1/embeddings", key="k2",
                   local_url="http://127.0.0.1:9090/v1/chat/completions", local_model="my-qwen")
        self.assertEqual(profiles._local_endpoints(cfg), ("127.0.0.1", 9090, "/v1/models", "my-qwen"))
        bad_local = dict(cfg, local_url="http://10.0.0.2:8080/v1/chat/completions")
        self.assertFalse(profiles.local_ready(bad_local))
        with patch("host.check_tls", return_value="握手成功") as tls:
            self.assertTrue(profiles.verify("cloud", cfg=cfg))
            self.assertEqual([c.args for c in tls.call_args_list],
                             [("api.deepseek.com", 443), ("api.siliconflow.cn", 443)])
