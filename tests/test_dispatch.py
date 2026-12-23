"""测试混合选路、停止、预算和失败回退，不调用真实模型或磁盘。"""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from dispatch import Selector, investigate, messages
from knowledge import enrich
from offline import collect,new_report
from unitfiles import static_unit


class RoutingPolicy(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes",return_value={}))
        self.files = {"var/log/syslog":"systemd[1]: r.service: Failed with result exit-code.",
                      "etc/systemd/system/r.service":"[Unit]\nRequires=cups.service sshd.service\nAfter=cups.service sshd.service",
                      "etc/systemd/system/cups.service":"[Unit]\nAfter=network.target",
                      "etc/systemd/system/sshd.service":"[Unit]\nAfter=r.service"}
        self.report = enrich(collect(new_report("offline","sample","sample"),[],self.files.get),False)
        self.reader = Mock(side_effect=lambda n:static_unit(n,self.files.get,[]))
        self.view = dict(tools=[dict(id=3),dict(id=7)],remaining=3,facts=[])

    def test_single_option_skips_model(self):
        ask = Mock()
        selector = Selector(ask)
        self.assertEqual(selector(dict(self.view,tools=[dict(id=5)])),{"probe":5})
        self.assertEqual(selector(dict(self.view,tools=[],remaining=0)),{})
        ask.assert_not_called()

    def test_invalid_then_rule_only(self):
        for invalid in ({"probe":True},{"probe":2},{"probe":7,"order":["repair.logs"]},None,{}):
            ask = Mock(return_value=invalid)
            selector = Selector(ask)
            self.assertEqual(selector(self.view),{"probe":3})
            self.assertEqual(selector(self.view),{"probe":3})
            self.assertTrue(selector.fallback)
            ask.assert_called_once()

    def test_unavailable_preserves_reads(self):
        ask = Mock(side_effect=TimeoutError)
        r = investigate(self.report,self.reader,transport=ask,narrative='文字终端连不上',share=True)
        self.assertTrue(r["fallback"])
        self.assertEqual(r["rounds"],1)
        self.assertEqual([p["target"] for p in r["probes"]],["r.service","cups.service","sshd.service"])
        self.assertFalse(r["skills"])
        self.assertIn("顺序环",r["summary"])

    def test_local_uses_no_cloud_and_cannot_write(self):
        with patch("dispatch.local",return_value={"probe":3}) as choose,patch("agent.request",side_effect=AssertionError):
            r = investigate(self.report,self.reader,backend="local",narrative="文字终端连不上")
        self.assertEqual(len(r["probes"]),2)
        self.assertFalse(r["skills"])
        self.assertNotIn("r.service",str(messages(choose.call_args.args[0])))
        self.assertFalse(r["fallback"])

    def test_no_early_stop_and_no_write_on_bad_final(self):
        ask = Mock(side_effect=[{"probe":2},{"order":["repair.logs"]}])
        r = investigate(self.report,self.reader,transport=ask,narrative='文字终端连不上',share=True)
        self.assertTrue(r["fallback"])
        self.assertEqual(len(r["probes"]),3)
        self.assertEqual(ask.call_args.args[0]["tools"],[])
        self.assertFalse(r["skills"])

    def test_full_score_requires_reported_evidence(self):
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        from blind_branches import predict
        files = {"etc/hostname":"not valid!"}
        with patch("dispatch.investigate",return_value=dict(status="ok",rounds=1,probes=[],hypotheses=[])):
            self.assertEqual(predict(files,backend="cloud")["risks"],[])
        self.assertEqual(predict(files)["risks"],["hostname"])

    def test_direct_rule_baseline(self):
        with patch("agent.request",side_effect=AssertionError):
            r = investigate(self.report,self.reader,backend="rules")
        self.assertEqual(r["rounds"],0)
        self.assertEqual(len(r["probes"]),3)
        self.assertFalse(r["skills"])
