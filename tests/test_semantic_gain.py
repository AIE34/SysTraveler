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
from semantic_gain import dataset, transfer, fixture, score, run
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
        # 有多个方向时仍需校验编号。无效选择沿用原排序。
        self.view["tools"].append(dict(id=11,role="远程登录"))
        policy = Selector(lambda _:{"probe":100},narrative="test")
        self.assertEqual(policy(self.view),{"probe":9})
        self.assertTrue(policy.fallback)
        self.assertEqual(policy.steps[0]["source"],"rule")

    def test_different_choice_is_auditable(self):
        self.view["tools"].append(dict(id=11,role="远程登录"))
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
        # 确定性路径未发出模型请求，不属于回退。
        attempted = [r for r in results if r["calls"]]
        self.assertTrue(attempted)
        self.assertEqual({r["state"] for r in attempted},{"fallback"})

    def test_speculative_search_does_not_displace_observed_failure(self):
        view = dict(tools=[dict(id=1,cards=["boot.root"]),dict(id=2,history_count=1)],
                    facts=[dict(status="clue",codes=["unit"])],remaining=5,
                    routes=[dict(source="user_hint",id="boot.root")])
        self.assertEqual(Selector(None)(view),{"probe":2})
        self.assertEqual(Selector(None)(dict(view,explicit_card=True)),{"probe":1})
        view["facts"].append(dict(status="risk",codes=["fstab"]))
        self.assertEqual(Selector(None)(view),{"probe":1})

    def test_identical_history_keeps_order_without_spending_call(self):
        tools = [dict(id=i,history_count=2,purpose="检查异常服务") for i in (8,3)]
        policy = Selector(lambda _:self.fail("仅编号不同，模型无法区分"))
        self.assertEqual(policy(dict(self.view,tools=tools)),{"probe":8})
        self.assertEqual(policy.steps[0]["reason"],"indistinguishable")
        self.assertEqual(policy.calls,0)

    def test_unique_signal_keeps_script_even_if_model_would_disagree(self):
        policy = Selector(lambda _:{"probe":5})
        self.assertEqual(policy(self.view),{"probe":9})
        self.assertEqual(policy.steps[0]["reason"],"signal")
        self.assertEqual(policy.calls,0)

    def test_conflicting_indicators_are_not_unique(self):
        v = dict(self.view,tools=[dict(id=7,role="文件共享"),dict(id=8,role="邮件",matches_symptom=True)],
                 facts=[dict(status="clue",codes=["nfs"])])
        # 模拟同一父证据新发现的两个上游。信号和口述分别指向不同候选。
        for t in v["tools"]:
            t["parent_evidence"] = 3
        policy = Selector(lambda _:{"probe":8},narrative="新消息收不到")
        self.assertEqual(policy(v),{"probe":8})
        self.assertEqual(policy.steps[0]["source"],"model")

    def test_unrelated_retrieval_is_not_sent_to_branch(self):
        sent = []
        def choose(view):
            sent.append(view)
            return {"probe":9}
        v = dict(self.view,facts=[],routes=[dict(id="deb.sources",source="user_hint")])
        Selector(choose,narrative="打不开")(v)
        self.assertEqual(sent[0]["routes"],[])
        self.assertEqual(len(v["routes"]),1)

    def test_mail_case_and_reordered_branches(self):
        _,files,text,_ = list(transfer())[5]
        def continue_if_clear(view):
            self.assertLessEqual(view["remaining"],1)
            return {"probe":view["tools"][0]["id"]}
        with patch("semantic_gain.local",side_effect=continue_if_clear):
            trace,policy = run(files,text,"local")
            self.assertEqual([s["reason"] for s in policy.steps],["indistinguishable","symptom"])
            self.assertEqual(trace[1]["target"],"dovecot.service")
            self.assertEqual(trace[-1]["values"].get("cycle_length"),3)
            # 改用其他入口名，让邮件按字典序分别排在三种位置，且保留无环对照。
            for i,others in enumerate([("sshd","nginx"),("cups","sshd"),("apache2","cups")]):
                for negative in (False,True):
                    files,_ = fixture(["dovecot",*others],0,600+i,True,negative=negative)
                    trace,policy = run(files,"打开邮箱能发信，拉取新消息一直失败","local")
                    self.assertEqual(trace[1]["target"],"dovecot.service")
                    self.assertEqual(any(p["values"].get("cycle_length") for p in trace),not negative)
                    self.assertLessEqual(len(trace),5)

    def test_no_new_information_preserves_script(self):
        tools = [dict(id=i,parent_evidence=5,role=role,history_count=0,cards=["service.failed"])
                 for i,role in enumerate(["网站服务","打印","文件共享"],1)]
        view = dict(self.view,tools=tools,facts=[],routes=[dict(id="service.failed",source="user_hint")])
        policy = Selector(lambda _:self.fail("没有额外依据"))
        self.assertEqual(policy(view),{"probe":1})
        self.assertEqual(policy.steps[0]["reason"],"no_context")
        sent = []
        def ask(request):
            sent.append(messages(request))
            return {"probe":3}
        self.assertEqual(Selector(ask,narrative="共享盘打不开")(view),{"probe":3})
        self.assertNotIn("service.failed",str(sent))
        self.assertEqual(view["tools"][0]["cards"],["service.failed"])
