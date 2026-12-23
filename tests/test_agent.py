"""联合诊断在无网环境下验证证据隔离、审批、拒绝和中断。"""
from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import agent
from knowledge import enrich
from offline import collect, new_report


class Joint(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes", return_value={}))
        files = {"etc/logrotate.conf": "rotate broken", "etc/hostname": "private name!"}
        report = collect(new_report("offline", "/dev/SECRET", "SECRET"), [], files.get)
        report["history"] = [dict(signal="网络解析异常", raw="password")]
        self.report = enrich(report, False)
        self.reply = dict(summary="两项配置错误", confidence="高", evidence=[1, 2],
                          order=["config.logs", "config.hostname"], check="重新检查",
                          hypotheses=[dict(name="配置错误",support=[1,2],against=[],missing="")])

    def test_counter_blocks_the_whole_batch(self):
        for rows in ([], [dict(name="配置错误",support=[1],against=[],missing="")],
                     [dict(name="配置错误",support=[1,2],against=[3],missing="")]):
            result = agent.diagnose(self.report, lambda _: dict(self.reply,hypotheses=rows))
            self.assertEqual(result["confidence"],"低")
            self.assertFalse(result["skills"])

    def test_invalid_hypotheses(self):
        row = self.reply["hypotheses"][0]
        for rows in ([row,row], [dict(row,against=[1])], [dict(row,against=[True])],
                     [dict(row, support=[999])], [dict(row, name="x\ny")], [dict(row, shell="x")]):
            result = agent.diagnose(self.report, lambda _: dict(self.reply,hypotheses=rows))
            self.assertEqual(result["status"],"unavailable")

    def test_old_failure_cannot_disprove_current_disable(self):
        data = dict(facts=[dict(id=1,scope="history",status="clue"),
                           dict(id=2,scope="offline",status="clue")],conflicts=[],
                    order_checks=[dict(path=[2],cycle=True)])
        rows = [dict(name="服务已禁用",support=[2],against=[1],missing="当前状态")]
        local, model = agent.compare_hypotheses(data,{1:"old",2:"cycle"},rows)
        self.assertEqual(local["support"],["cycle"])
        self.assertEqual(model["status"],"待核实")
        self.assertFalse(model["against"] or model["support"])

    def test_unrelated_clear_is_not_counterevidence(self):
        data = dict(facts=[dict(id=1,scope="history",source="history",status="clue"),
                           dict(id=2,scope="offline",source="generic",status="clear")],conflicts=[])
        rows = [dict(name="启动异常",support=[1],against=[2],missing="日志")]
        h = agent.compare_hypotheses(data,{1:"old",2:"other"},rows)[0]
        self.assertFalse(h["against"])
        self.assertEqual(h["status"], "待核实")

    def test_unknown_is_not_counterevidence(self):
        facts = [dict(id=1,scope="history",status="clue"),dict(id=2,scope="offline",status="unknown"),
                 dict(id=3,scope="offline",status="clear")]
        packet = dict(facts=facts, conflicts=[])
        refs = {1:"old",2:"gap",3:"current"}
        rows = [dict(name="磁盘已满",support=[1],against=[2],missing="余量")]
        h = agent.compare_hypotheses(packet,refs,rows)[0]
        self.assertEqual(h["status"], "待核实")
        self.assertEqual(h["against"], [])
        packet["conflicts"] = [[1,3]]
        h = agent.compare_hypotheses(packet,refs,rows)[0]
        self.assertEqual(h["against"], ["current"])
        self.assertEqual(h["status"], "存在反证")

    def test_plan_and_privacy(self):
        model = Mock(return_value=self.reply)
        result = agent.diagnose(self.report, model)
        self.assertEqual(result["skills"], ["repair.logs", "repair.hostname"])
        self.assertEqual(result["confidence"], "中")
        payload = json.dumps(model.call_args.args[0])
        for value in ("private name", "SECRET", "password", "/dev/", "/skills/"):
            self.assertNotIn(value, payload)

    def test_forged_plan(self):
        for change in [dict(order=["disk.publish"]),dict(order=["config.logs"]*2),
                       dict(evidence=[99]), dict(evidence=[1]), dict(evidence=[True, 2]),
                       dict(command="anything"), dict(summary="a\nb"), dict(confidence="99%")]:
            result = agent.diagnose(self.report, lambda _: dict(self.reply, **change))
            self.assertEqual(result["status"], "unavailable")
            self.assertFalse(result["skills"])

    def test_refuse_history_only_and_low(self):
        self.assertFalse(agent.diagnose(self.report, lambda _: dict(self.reply,confidence="低"))["skills"])
        result = agent.diagnose(self.report, lambda _: dict(self.reply,evidence=[3],order=[]))
        self.assertEqual(result["confidence"], "低")
        self.assertFalse(result["skills"])

    def test_no_send_when_disabled(self):
        model = Mock()
        result = agent.diagnose({"knowledge":{"status":"disabled"}}, model)
        self.assertFalse(result["skills"])
        model.assert_not_called()

    def test_timeout(self):
        self.assertEqual(agent.diagnose(self.report, Mock(side_effect=TimeoutError))["status"], "unavailable")

    def test_custom_endpoint_key_never_reused(self):
        with patch("agent.load", return_value={"url":"https://example.org/embeddings","key":"private"}), \
                patch.dict("os.environ", {}, clear=True), patch("http.client.HTTPSConnection") as call:
            with self.assertRaises(ValueError):
                agent.request({})
            call.assert_not_called()


class Batch(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.path/"etc").mkdir()
        self.logs = self.path/"etc/logrotate.conf"
        self.host = self.path/"etc/hostname"
        self.logs.write_bytes(b"rotate invalid\n")
        self.host.write_bytes(b"rack 22!\n")
        self.enterContext(patch("sys.stdout"))
        self.enterContext(patch("repair.private_file", side_effect=lambda p:p))
        self.enterContext(patch("treatment.private_file", side_effect=lambda p:p))
        self.enterContext(patch("treatment.sync_directory"))
        self.write = self.enterContext(patch("treatment.atomic", side_effect=lambda f,old,new:f.write_bytes(new)))
        self.skills = ["repair.logs", "repair.hostname"]

    def execute(self, recheck=lambda:None):
        root = dict(uuid="test", partuuid="p", path="disk")
        return agent.batch(self.path, [], root, lambda write:nullcontext(self.path), None,
                           recheck, self.skills, "workspace")

    def test_one_approval(self):
        with patch("builtins.input", return_value="1") as confirm:
            self.assertEqual(self.execute(), self.skills)
        confirm.assert_called_once()
        self.assertEqual(self.write.call_count, 2)
        self.assertEqual(len(list(self.path.glob("*.before"))), 2)
        self.assertIn("joint-verified", (self.path/"audit.jsonl").read_text())

    def test_cancel(self):
        with patch("builtins.input", return_value="0"):
            self.assertEqual(self.execute(), [])
        self.write.assert_not_called()

    def test_interrupted(self):
        with patch("builtins.input", return_value="1"), self.assertRaises(ValueError):
            self.execute(Mock(side_effect=[None,ValueError("变更")]))
        self.assertEqual(self.host.read_bytes(), b"rack 22!\n")
        self.assertEqual(self.write.call_count, 1)
        self.assertIn("joint-stopped", (self.path/"audit.jsonl").read_text())

    def test_decline_changed_evidence(self):
        def change():
            self.logs.write_bytes(b"rotate 2\n")
        with patch("builtins.input", return_value="1"), self.assertRaises(ValueError):
            self.execute(change)
        self.write.assert_not_called()

    def test_no_unregistered_write(self):
        self.skills.append("disk.publish")
        with self.assertRaises(ValueError):
            self.execute()
        self.write.assert_not_called()

    def test_workspace_plan_collects_narrative_and_share_consent(self):
        import profiles
        from contextlib import nullcontext
        def fake_interview(report, *, conversation=None):
            conversation.append("登录不进去")
            return report
        with (patch("profiles.active", "cloud"),
              patch("workspace.static_report", return_value=dict(mode="offline", history=[], skills=[])),
              patch("knowledge.enrich", side_effect=lambda r, online=False: r),
              patch("routing.interview", side_effect=fake_interview) as ask_user,
              patch("dispatch.investigate", return_value=dict(status="ok", skills=[], probes=[],
                                                              backend="cloud", fallback=False,
                                                              decisions=[], stop="", rounds=0)) as inv,
              patch("agent.display"),
              patch("builtins.input", return_value="1")):
            agent.workspace_plan(self.path, Path("d"), [], {"path": "r"})
            ask_user.assert_called_once()
            self.assertEqual(inv.call_args.kwargs["narrative"], "登录不进去")
            self.assertTrue(inv.call_args.kwargs["share"])
            self.assertTrue(inv.call_args.kwargs["interactive"])
