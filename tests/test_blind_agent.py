"""盲测只用模拟请求验收输入隔离和计分，不在单测中请求在线模型。"""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import blind_agent as blind


class BlindComparison(unittest.TestCase):
    def test_same_input_and_no_answer(self):
        files, answers = blind.cases(123)
        packets = []
        def ask(data):
            self.assertNotIn("answers",data)
            self.assertNotIn("seed",data)
            packets.append(data["facts"])
            return {}
        with patch("library.changes",return_value={}):
            outputs = [blind.predict(f,ask) for f in files]
        for i in range(0,len(packets),2):
            self.assertEqual(packets[i],packets[i+1])
        result = blind.score(outputs,answers)
        self.assertEqual(result["script"]["exact"],13)
        for name in ("single","agent"):
            self.assertEqual(result[name]["unavailable"],13)
            self.assertEqual(result[name]["exact"],0)

    def test_distinguish_abstention_and_false_positive(self):
        rows = {name:dict(chain=state,risks=[],calls=0,probes=0,status="ok",ms=1)
                for name,state in zip(("script","single","agent"),("unknown","cycle","open"))}
        result = blind.score([rows],[("open",[])])
        self.assertEqual(result["script"]["exact"],0)
        self.assertEqual(result["single"]["false_positive"],1)
        self.assertEqual(result["agent"]["exact"],1)
