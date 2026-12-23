"""检查模型追问、同轮回车跳过、隐私边界和只读预算。"""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import json
import sys
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from clarify import prompt, OBSERVATIONS
from dispatch import Selector,investigate,messages,compact_messages
from knowledge import enrich
from offline import collect,new_report
from semantic_cli import variants
from semantic_gain import transfer
from unitfiles import static_unit


class Clarification(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes",return_value={}))
        self.view = dict(tools=[dict(id=11,role="打印"),dict(id=42,role="数据库")],
                         remaining=4,facts=[],routes=[])

    def test_question_once_and_no_reply_in_request(self):
        ask = Mock(side_effect=[{"probe":11,"clarify":True},{"probe":42}])
        callback = Mock(return_value=2)
        selector = Selector(ask,clarify_user=callback)
        self.assertEqual(selector(self.view),{"probe":42})
        self.assertEqual(selector.steps[0]["source"],"user")
        self.assertEqual(selector.steps[0]["model_choice"],11)
        self.assertEqual(selector(self.view),{"probe":42})
        callback.assert_called_once()
        self.assertTrue(ask.call_args_list[0].args[0]["can_clarify"])
        self.assertNotIn("can_clarify",ask.call_args.args[0])
        self.assertNotIn("answered",str(ask.call_args))
        self.assertNotIn("can_clarify",self.view)

    def test_default_protocol_and_skip(self):
        for response in (0,42,True,"2",EOFError()):
            cb = Mock(side_effect=response) if isinstance(response,Exception) else Mock(return_value=response)
            policy = Selector(lambda _:dict(probe=42,clarify=True),clarify_user=cb)
            self.assertEqual(policy(self.view),{"probe":42})
            self.assertFalse(policy.steps[0]["answered"])
            self.assertFalse(policy.fallback)
        with patch("clarify.prompt",side_effect=AssertionError):
            policy = Selector(lambda _:dict(probe=42))
            self.assertEqual(policy(self.view),{"probe":42})

    def test_untrusted_reply_never_prompts(self):
        for response in (dict(probe=42,clarify="yes"),dict(probe=42,clarify=True,question="raw"),
                         dict(probe=2,clarify=True),dict(clarify=True)):
            policy = Selector(lambda _:response,clarify_user=Mock(side_effect=AssertionError))
            self.assertEqual(policy(self.view),{"probe":11})
            self.assertTrue(policy.fallback)

    def test_terminal_keeps_stdout_clean(self):
        for value,want in [("2",2),("0",0),("42",0),("",0),("1.0",0)]:
            out,err = StringIO(),StringIO()
            with patch("sys.stdin",StringIO(value)),redirect_stderr(err),redirect_stdout(out):
                self.assertEqual(prompt(("甲","乙")),want)
            self.assertFalse(out.getvalue())
            self.assertIn("[2] 乙",err.getvalue())

    def test_never_ask_on_single_or_same_role_or_last_read(self):
        callback = Mock(side_effect=AssertionError)
        for view in (dict(self.view,remaining=1),dict(self.view,tools=self.view["tools"][:1]),
                     dict(self.view,tools=[dict(id=11,role="打印"),dict(id=42,role="打印")])):
            policy = Selector(lambda _:dict(probe=11),clarify_user=callback)
            policy(view)
            self.assertIsNone(policy.steps[0]["clarification"])

    def test_independent_question_permission(self):
        for formatter in (messages,compact_messages):
            view = dict(self.view,can_clarify=True)
            data = json.loads(formatter(view)[1]["content"])
            self.assertTrue(data["can_clarify"])
            self.assertNotIn("description",data)
            self.assertNotIn("can_clarify",json.loads(formatter(self.view)[1]["content"]))

    def test_two_missed_cases_with_wrong_first_choice(self):
        for case,role in ((list(transfer())[7],"远程登录"),(list(variants())[9],"网络连接")):
            _,files,text,target = case
            report = enrich(collect(new_report("offline","sample","sample"),[],files.get),False)
            clock = [0.]
            def respond(options):
                clock[0]+=180
                return options.index(OBSERVATIONS[role])+1
            def choose(view):
                return dict(probe=view["tools"][1]["id"],clarify=False)
            with patch("clarify.prompt",side_effect=respond) as cb,patch(
                    "time.monotonic",side_effect=lambda:clock[0]):
                r = investigate(report,lambda n:static_unit(n,files.get,[]),
                                backend="local",narrative=text,interactive=True,transport=choose)
            cb.assert_called_once()
            self.assertEqual(r["probes"][1]["target"],target)
            self.assertEqual(len(r["probes"]),4)
            self.assertEqual(r["probes"][-1]["values"]["cycle_length"],3)
            self.assertFalse(r["skills"])
            self.assertEqual(r["decisions"][1]["clarification"],"overlap")
            self.assertEqual(r["rounds"],1)
            self.assertNotIn(text,str(r))

    def test_only_suppress_duplicate_prompt_when_cues_agree(self):
        tools = [dict(id=42,parent_evidence=2,role="远程登录"),dict(id=11,parent_evidence=2,role="图形登录")]
        for text,wants,expected in (("密钥被拒绝",False,False),("密钥被拒绝",True,True),
                                     ("卡在登录画面",False,True),("密钥和头像都没出现",False,True)):
            cb = Mock(return_value=0)
            policy = Selector(lambda _:dict(probe=42,clarify=wants),clarify_user=cb,narrative=text)
            self.assertEqual(policy(dict(self.view,tools=tools)),{"probe":42})
            self.assertEqual(cb.called,expected)
