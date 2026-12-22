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
                          order=["config.logs", "config.hostname"], check="重新检查")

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
