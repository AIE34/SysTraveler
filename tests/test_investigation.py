"""隔离重放多轮诊断，禁止真实模型、服务和磁盘访问。"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import agent
import investigation as inv
from knowledge import enrich
from offline import collect, new_report
from unitfiles import static_unit


class Investigation(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes", return_value={}))
        self.files = {"etc/systemd/system/private.service": "[Unit]\nRequires=db.service\nAfter=db.service",
                      "etc/systemd/system/db.service": "[Unit]\nAfter=private.service",
                      "var/log/syslog": "systemd[1]: private.service: Failed with result exit-code."}
        report = collect(new_report("offline", "SECRET", "test"), [], self.files.get)
        self.report = enrich(report, False)
        self.reader = Mock(side_effect=lambda unit: static_unit(unit, self.files.get, report["history"]))
        self.packets = []

    def chain(self, data):
        self.packets.append(json.loads(json.dumps(data)))
        if data["tools"]:
            return {"probe": data["tools"][0]["id"]}
        return dict(summary="检查完毕", confidence="高", check="核对启动事务",
                    evidence=[data["facts"][-1]["id"]], order=[],
                    hypotheses=[dict(name="启动顺序环",support=[data["facts"][-1]["id"]],against=[],missing="启动事务")])

    def test_deep_cycle_and_control(self):
        self.files["etc/systemd/system/db.service"] = "[Unit]\nRequires=c.service\nAfter=c.service"
        for end in ("private.service","network.target"):
            self.files["etc/systemd/system/c.service"] = "[Unit]\nAfter=" + end
            def model(data):
                answer = self.chain(data)
                if "probe" in answer:
                    answer["compare"] = ["循环等待","独立失败"]
                else:
                    self.assertEqual(data["pending"], ["循环等待","独立失败"])
                return answer
            result = agent.diagnose(self.report,model,reader=self.reader)
            self.assertEqual(result["rounds"],2)
            self.assertIn("无法确定历史故障的原因",result["summary"])
            self.assertIn("3 个服务" if end=="private.service" else "没有闭环",result["summary"])
            h = result["hypotheses"][0]
            self.assertEqual(h["origin"],"local")
            self.assertEqual(h["status"],"有证据支持" if end=="private.service" else "存在反证")
            self.assertEqual(len(h["support"] or h["against"]),3)
            self.assertEqual(result["probes"][-1]["values"].get("cycle_length"),
                             3 if end=="private.service" else None)

    def test_actual_probe_limit(self):
        names = ["private","db","c","d","e","f","g"]
        for a,b in zip(names,names[1:]):
            self.files[f"etc/systemd/system/{a}.service"] = f"[Unit]\nRequires={b}.service\nAfter={b}.service"
        result = agent.diagnose(self.report,self.chain,reader=self.reader)
        self.assertEqual(result["rounds"],2)
        self.assertEqual(self.reader.call_count,5)
        self.assertEqual(self.packets[-1]["tools"],[])

    def test_new_choice_at_fork(self):
        self.files["etc/systemd/system/private.service"] = "[Unit]\nRequires=a.service db.service\nAfter=db.service a.service"
        answers = []
        def choose(data):
            answers.append(data["tools"])
            if len(answers)==1:
                return {"probe":1}
            if len(answers)==2:
                return {"probe":3}
            return self.chain(dict(data,tools=[]))
        result = agent.diagnose(self.report,choose,reader=self.reader)
        self.assertEqual(len(answers[1]),2)
        self.assertEqual(result["pending_units"],1)
        self.assertTrue(all(t["parent_evidence"]==result["probes"][0]["id"] for t in answers[1]))
        self.assertEqual(result["rounds"],3)
        self.assertFalse(any(p["automatic"] for p in result["probes"]))
        self.assertEqual(result["probes"][-1]["target"],"db.service")

    def test_rank_and_deduplicate(self):
        tools = {1:inv.Tool("probe.startup","启动"),2:inv.Tool("probe.network","网络")}
        self.assertEqual(inv.rank_tools(tools,[dict(status="clue", codes=["dns"])]),[2,1])
        self.report["history"].append(dict(self.report["history"][0],device="db.service"))
        result = agent.diagnose(self.report,self.chain,reader=self.reader)
        self.assertEqual([p["automatic"] for p in result["probes"]],[False,True])
        self.assertEqual(len(result["probes"]),2)
        self.assertTrue(result["probes"][-1]["values"]["reverse_after"])

    def test_time_limit_between_local_reads(self):
        with patch("investigation.time.monotonic",side_effect=[0,0,1,121]):
            result = agent.diagnose(self.report,self.chain,reader=self.reader)
        self.assertEqual(result["status"], "unavailable")
        self.reader.assert_called_once()
        self.assertFalse(result["skills"])

    def test_cannot_force_sixth_read(self):
        names = ["private","db","c","d","e","f","g"]
        for a,b in zip(names,names[1:]):
            self.files[f"etc/systemd/system/{a}.service"] = f"[Unit]\nRequires={b}.service\nAfter={b}.service"
        model = Mock(side_effect=[{"probe":1},{"probe":6}])
        result = agent.diagnose(self.report,model,reader=self.reader)
        self.assertEqual(result["status"],"unavailable")
        self.assertEqual(self.reader.call_count,5)
        self.assertEqual(model.call_count,2)

    def test_invalid_comparison(self):
        for bad in ("text", ["a"]*5, ["bad\n"], [123]):
            result = agent.diagnose(self.report, lambda _:dict(probe=1,compare=bad),reader=self.reader)
            self.assertEqual(result["status"],"unavailable")
        self.reader.assert_not_called()

    def test_second_probe_and_privacy(self):
        result = agent.diagnose(self.report, self.chain, reader=self.reader)
        self.assertEqual(result["rounds"],2)
        self.assertEqual(result["evidence"],["/agent/probes/1"])
        self.assertEqual([call.args[0] for call in self.reader.call_args_list], ["private.service","db.service"])
        self.assertTrue(result["probes"][1]["values"]["reverse_after"])
        self.assertEqual(result["probes"][1]["parent_evidence"], result["probes"][0]["id"])
        self.assertEqual(result["confidence"],"中")
        for name in ("private.service", "db.service", "SECRET", "exit-code"):
            self.assertNotIn(name,json.dumps(self.packets))
        self.assertFalse(result["skills"])

    def test_same_history_different_order(self):
        self.files["etc/systemd/system/db.service"] = "[Unit]\nAfter=network.target"
        result = agent.diagnose(self.report, self.chain, reader=self.reader)
        self.assertFalse(result["probes"][-1]["values"]["reverse_after"])
        self.assertEqual(result["confidence"], "低")

    def test_repeated_or_forged_tool(self):
        for bad in ({"probe":True},{"probe":"probe.service"},{"probe":900},
                    {"probe":1,"unit":"ssh.service"},{"probe":1,"order":["disk.publish"]}):
            result = agent.diagnose(self.report,lambda _:bad,reader=self.reader)
            self.assertEqual(result["status"],"unavailable")
        self.reader.assert_not_called()
        repeated = agent.diagnose(self.report,lambda _:{"probe":1}, reader=self.reader)
        self.assertFalse(repeated["skills"])
        self.assertEqual(self.reader.call_count,2)

    def test_reference_card_cannot_authorize_repair(self):
        def suggest(data):
            reply = self.chain(data)
            if "order" in reply:
                reply["order"] = ["service.chain"]
            return reply
        result = agent.diagnose(self.report, suggest, reader=self.reader)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(len(result["probes"]), 2)
        self.assertFalse(result["skills"])

    def test_budget_exhaustion(self):
        model = Mock(side_effect=[{"probe":1},{"probe":2},{"probe":3}])
        res = agent.diagnose(self.report,model,reader=self.reader)
        self.assertEqual(res["status"],"unavailable")
        self.assertEqual(model.call_count,2)
        self.assertEqual(self.reader.call_count,2)

    def test_unknown_after_read_error(self):
        result = agent.diagnose(self.report, self.chain, reader=Mock(side_effect=OSError("private")))
        self.assertEqual(result["probes"][0]["status"],"unknown")
        self.assertFalse(result["skills"])
        self.assertNotIn("private",json.dumps(self.packets))

    def test_no_host_fallback(self):
        with patch.object(inv.REGISTRY,"invoke") as call:
            result = agent.diagnose(self.report, lambda _: {"probe":1})
            self.assertFalse(result["skills"])
            call.assert_not_called()

    def test_clock_budget(self):
        with patch("investigation.time.monotonic",side_effect=[0,0,121]):
            res=agent.diagnose(self.report,self.chain,reader=self.reader)
        self.assertEqual(res["status"],"unavailable")
        self.reader.assert_not_called()

    def test_host_summary(self):
        raw = dict(units=[dict(unit="private.service", state={"ActiveState":"failed"},
                     journal={"signals":{"网络解析异常":1}}, failed_dependencies=["db.service"])],
                   failed=["private.service"], gaps={})
        with patch("diagnose.diagnose", return_value=raw):
            status, codes, values, follow = inv.run(inv.Tool("probe.startup","启动"),None)
        self.assertEqual(status,"clue")
        self.assertIn("dns",codes)
        self.assertEqual(follow[0].arg,"db.service")
        self.assertNotIn("private",str(values))

    def test_process_summary(self):
        with patch("diagnose.diagnose",return_value={"process":dict(name="SECRET",cpu_pct=95,pid=1)}):
            _,codes,values,_=inv.run(inv.Tool("probe.process","占用",1),None)
        self.assertEqual(values,{"cpu_pct":95})
        self.assertIn("cpu",codes)

    def test_wrong_boot_blocks_probe(self):
        report = enrich(dict(mode="check", boot_id="old", skills=[], extra_checks=[dict(code="dns")]),False)
        with patch("investigation.sys.platform","linux"), patch("investigation.read",return_value="new"), \
                patch.object(inv.REGISTRY,"invoke") as call:
            result=agent.diagnose(report,lambda _:{"probe":1})
        self.assertEqual(result["status"],"unavailable")
        call.assert_not_called()
