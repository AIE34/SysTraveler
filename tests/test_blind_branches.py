"""等预算测试。校验缺证、未穷尽与有效结论的区别，不联网。"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "src"),str(Path(__file__).resolve().parent)]
import blind_branches as blind
import investigation as inv


class Branches(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes",return_value={}))

    def test_replay_same_policy(self):
        samples, answers = blind.fixtures(821)
        self.assertEqual((samples,answers),blind.fixtures(821))
        def first(data):
            packet = json.dumps(blind.route_messages(data))
            for key in ("answer","case","seed",".service","invalid name!"):
                self.assertNotIn(key,packet)
            return {"probe":data["tools"][0]["id"]}
        for sample in samples:
            result = blind.predict(sample)
            model = blind.predict(sample,first,router=True)
            for key in ("state","risks","ring","path","status"):
                self.assertEqual(result[key],model[key])
            self.assertLessEqual(result["probes"],5)

    def test_malformed_not_unknown(self):
        samples, answers = blind.fixtures(313)
        rows = [blind.predict(s,lambda d:{"probe":True},router=True) for s in samples]
        result = blind.score(rows,answers)
        self.assertEqual(result["invalid"],12)
        self.assertEqual(result["probes"],0)
        self.assertEqual(result["exact"],0)

    def test_one_branch_not_global(self):
        edges = {"r":{"a","b"},"a":set()}
        self.assertEqual(blind.observed([],edges)[0],"undecided")
        trace = [dict(target=n,status="clear",values={}) for n in "rab"]
        self.assertEqual(blind.observed(trace,edges)[0],"open")
        trace[-1]["status"] = "unknown"
        self.assertEqual(blind.observed(trace,edges)[0],"missing")

    def test_history_quality(self):
        counts = inv.history_counts({"history":[dict(device=n,count=c) for n,c in
            [("u.service",10000),("a.service",True),("../bad.service",1),("x.service",-1)]]})
        self.assertEqual(counts,{"u.service":9999})
        tools = {1:inv.Tool("probe.offline_unit","a","a.service"),
                 2:inv.Tool("probe.offline_unit","b","u.service")}
        self.assertEqual(inv.rank_tools(tools,[],counts),[2,1])
