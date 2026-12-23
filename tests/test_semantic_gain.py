"""验证口述只影响选路，模型改选和脚本回退可区分，不访问网络或真实设备。"""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from dispatch import Selector, investigate, messages, compact_messages
from routing import interview
from semantic_gain import dataset, transfer, fixture, score
from knowledge import enrich
from offline import collect, new_report
from unitfiles import static_unit


class SemanticGain(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes",return_value={}))
        files,_ = fixture(["sshd","cups","mysql"],1,388)
        self.report = enrich(collect(new_report("offline","sample","sample"),[],files.get),False)
        self.reader = lambda unit:static_unit(unit,files.get,[])
        self.view = dict(tools=[dict(id=5,role="网站服务"),dict(id=9,role="远程登录")],
                         remaining=3,facts=[dict(id=1,status="clue",codes=["ssh"])])

    def test_cloud_requires_specific_opt_in(self):
        for share in (False,True):
            route,final = [],[]
            def send(packet):
                if packet.get("route_only"):
                    route.append(messages(packet))
                    return {"probe":packet["tools"][0]["id"]}
                final.append(packet)
                raise TimeoutError
            result = investigate(self.report,self.reader,transport=send,narrative="TEST_PRIVATE",share=share)
            self.assertTrue(route and final)
            self.assertEqual("TEST_PRIVATE" in str(route),share)
            self.assertNotIn("TEST_PRIVATE",str(final))
            self.assertNotIn("TEST_PRIVATE",str(result))
            self.assertFalse(result["skills"])

    def test_local_only(self):
        packets = []
        def choose(view):
            packets.append(compact_messages(view))
            return {"probe":view["tools"][0]["id"]}
        with patch("agent._complete",side_effect=AssertionError),patch("dispatch.local",side_effect=choose):
            r = investigate(self.report,self.reader,backend="local",narrative="TEST_PRIVATE")
        self.assertIn("TEST_PRIVATE",str(packets))
        self.assertNotIn("TEST_PRIVATE",str(r))
        self.assertFalse(r["skills"])

    def test_rank_and_fallback(self):
        self.assertEqual(Selector(None)(self.view),{"probe":9})
        policy = Selector(lambda _:{"probe":100},narrative="test")
        self.assertEqual(policy(self.view),{"probe":9})
        self.assertTrue(policy.fallback)
        self.assertEqual(policy.steps[0]["source"],"rule")

    def test_different_choice_is_auditable(self):
        policy = Selector(lambda _:{"probe":5},narrative="abc")
        policy(self.view)
        step, = policy.steps
        self.assertEqual((step["role"],step["rule_role"]),("网站服务","远程登录"))
        self.assertTrue(step["used_description"])
        self.assertNotIn("abc",str(step))

    def test_no_card_followup(self):
        text = []
        with patch("routing.suggest",return_value=[]),redirect_stdout(StringIO()),patch(
                "builtins.input",side_effect=["无法使用","换一台就好了"]):
            r = interview(self.report,conversation=text)
        self.assertEqual(text,["无法使用，换一台就好了"])
        self.assertNotIn("换一台",json.dumps(r,ensure_ascii=False))

    def test_controls_and_budget(self):
        controls = [c for c in dataset() if c[0]=="clear"]
        for c in controls:
            self.assertEqual(score(c,"linked")["state"],"clear")
        for c in transfer():
            self.assertLessEqual(score(c,"linked")["probes"],5)

    def test_fallback_not_credited(self):
        with patch("semantic_gain.local",side_effect=TimeoutError):
            results = [score(c,"local") for c in transfer()]
        self.assertEqual({r["state"] for r in results},{"fallback"})

    def test_speculative_search_does_not_displace_observed_failure(self):
        view = dict(tools=[dict(id=1,cards=["boot.root"]),dict(id=2,history_count=1)],
                    facts=[dict(status="clue",codes=["unit"])],remaining=5,
                    routes=[dict(source="user_hint",id="boot.root")])
        self.assertEqual(Selector(None)(view),{"probe":2})
        self.assertEqual(Selector(None)(dict(view,explicit_card=True)),{"probe":1})
        view["facts"].append(dict(status="risk",codes=["fstab"]))
        self.assertEqual(Selector(None)(view),{"probe":1})
