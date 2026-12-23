"""卡片到只读探针的全链路测试，禁止读真实目标和联网。"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stdout
from io import StringIO

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import agent
import investigation as inv
import routing
from casebook import CARDS, SCENES
from kb.model import PROBES
from kb.repair import PLANS
from knowledge import enrich
from offline import collect, new_report
from service import response


class Routing(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes",return_value={}))
        self.files = {"etc/hostname":"example","etc/resolv.conf":"# private"}
        self.report = enrich(collect(new_report("offline","sample","sample"),[],self.files.get),False)
        def reader(unit):
            raise OSError("没有单元")
        reader.probe = lambda key:routing.static_probe(key,self.files.get,[],"sample")
        self.reader = reader

    def test_all_routes(self):
        self.assertEqual({c.key for c in CARDS},set(PLANS))
        linked = set()
        for c in CARDS:
            self.assertTrue(c.questions and c.route and c.user_phrases)
            for key in c.probes:
                self.assertTrue(any(key in c.hints(m)["probes"] for m in SCENES[c.key]))
                self.assertTrue(PROBES[key]["read_only"])
                linked.add(key)
        self.assertEqual(linked,set(PROBES))

    def test_spoken_local_only(self):
        with patch("agent.request", side_effect=AssertionError),patch("embedding.similarity",side_effect=AssertionError):
            report = routing.describe(self.report,"微信消息能收到，但浏览器输入域名一直转圈 SECRET",self.reader,False,True)
        self.assertEqual(report["spoken_card"],"network.dns")
        plan = report["investigation"]
        self.assertFalse(plan["skills"])
        self.assertIn("resolv_broken",plan["probes"][0]["codes"])
        self.assertNotIn("SECRET",json.dumps(report))
        self.assertTrue(all(g["advisory_only"] for g in plan["guides"]))

    def test_interview_and_packet(self):
        with patch("builtins.input",side_effect=["网络显示已连接但网站打不开","能 SECRET","1"]),redirect_stdout(StringIO()):
            r = routing.interview(self.report)
        self.assertEqual(r["knowledge"],self.report["knowledge"])
        packets = []
        def ask(data):
            packets.append(json.loads(json.dumps(data)))
            if len(packets)==1:
                return dict(probe=data["tools"][0]["id"])
            return dict(summary="需要核实",confidence="低",check="核实网络",
                        hypotheses=[],order=[],evidence=[data["facts"][-1]["id"]])
        result = agent.diagnose(r,ask,reader=self.reader)
        self.assertEqual(result["status"],"ok")
        self.assertFalse(result["skills"])
        self.assertEqual(packets[0]["routes"][0]["source"],"user_hint")
        self.assertNotIn("SECRET",json.dumps(packets))
        self.assertNotIn("private",json.dumps(packets))

    def test_history_never_current(self):
        self.files["var/log/syslog"]="systemd[1]: sample.service: Failed with result exit-code."
        r = dict(self.report,spoken_card="service.failed")
        trace = routing.local_plan(r,self.reader)["probes"]
        logs = next(p for p in trace if p["source"]=="probe.offline_logs")
        self.assertEqual(logs["scope"],"history")
        self.assertNotIn("sample.service",json.dumps(logs))

    def test_sanitized_host_results(self):
        status,codes,values = routing.compact(dict(error_deltas=[dict(interface="private",code="rx_errors")],
            signals={"not-allowed":1},dpkg_pending_updates=1,tmpfs_alerts=["/secret"]))
        self.assertEqual(status,"clue")
        self.assertEqual(set(codes),{"rx_errors","dpkg","tmpfs_full"})
        self.assertNotIn("private",str(values))
        self.assertNotIn("secret",str(values))
        self.assertEqual(routing.compact({"gaps":{"x":"y"}})[0],"unknown")

    def test_disabled_and_untrusted(self):
        with patch("builtins.input",side_effect=AssertionError):
            self.assertEqual(routing.interview({"knowledge":{"status":"disabled"}})["knowledge"]["status"],"disabled")
        for key in ("disk.publish","repair.clock","probe.storage","../etc/shadow"):
            with self.assertRaises(ValueError):
                routing.static_probe(key,Mock(),[],"sample")
            with patch("offline.assess") as assess:
                self.assertIn("error",response(json.dumps(dict(device="d",probe_query=key)),[]))
                assess.assert_not_called()

    def test_select_one_direction(self):
        r = dict(self.report,chosen_card="network.dns")
        plan = routing.local_plan(r,self.reader)
        self.assertIn("probe.offline_config",[p["source"] for p in plan["probes"]])
        self.assertEqual(plan["routes"][0]["source"],"retrieval")
        self.assertFalse(plan["skills"])

    def test_manual_card_does_not_trigger_other_probes(self):
        r = dict(self.report,spoken_card="disk.quota")
        r["history"] = [{"device":"private.service","count":1}]
        plan = routing.local_plan(r,self.reader)
        self.assertEqual(plan["probes"],[])
        self.assertEqual(plan["guides"][0]["id"],"disk.quota")

    def test_new_host_tools_only_on_linux(self):
        report = enrich(dict(mode="check",skills=[],extra_checks=[dict(code="dns")]),False)
        extra = {k for k,v in PROBES.items() if "host" in v["modes"] and not v["parameters"]}
        data = dict(mode="check",routes=[dict(probes=list(extra))])
        with patch("investigation.sys.platform","linux"):
            tools = list(inv.linked(report,None,data))
            self.assertEqual(len(tools),6)
            for tool in tools:
                with patch.object(inv.REGISTRY,"invoke",return_value=dict(gaps={})) as call:
                    inv.run(tool,None)
                    call.assert_called_once_with(tool.skill,"host")
        with patch("investigation.sys.platform","win32"):
            self.assertEqual(list(inv.linked(report,None,data)),[])

    def test_cross_scope_denied(self):
        report = dict(self.report,spoken_card="network.dns")
        data,_ = agent.packet(report)
        data["routes"] = routing.routes(report,data)
        self.assertFalse(list(inv.linked(report,None,data)))
        self.assertTrue(all(t.skill in routing.STATIC for t in inv.linked(report,self.reader,data)))

    def test_simulation_summary(self):
        report = dict(mode="simulation",silent_seconds=80,serial_signals=[],skills=[])
        t = inv.Tool("probe.simulation","模拟",reason="card",mode="simulation")
        result = inv.run(t,report)
        self.assertEqual(result[2]["silent_seconds"],80)
        with self.assertRaises(ValueError):
            inv.run(t,self.report)
