"""跨服务选路、反例与外发字段测试。只使用内存中的离线文件。"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from dispatch import investigate
from knowledge import enrich
from offline import collect, new_report
from routing import interview, local_plan
from service_context import parse, role
from unitfiles import static_unit


class ServiceContext(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes",return_value={}))
        self.files = {"var/log/syslog":"\n".join(
            f"systemd[1]: {n}.service: Failed with result exit-code."
            for n in ("nginx","cups","sshd","postgresql@private")),
            "etc/systemd/system/nginx.service":"[Unit]\nRequires=other.service\nAfter=other.service",
            "etc/systemd/system/other.service":"[Unit]\nAfter=nginx.service",
            "etc/systemd/system/postgresql@private.service":"[Unit]\nAfter=network.target"}
        self.reader = lambda n:static_unit(n,self.files.get,[])

    def report(self,text):
        raw = collect(new_report("offline","sample","sample"),[],self.files.get)
        return interview(enrich(raw,False),text)

    def test_role_requires_known_base(self):
        self.assertIsNone(role("custom-ssh.service"))
        self.assertIsNone(role("nginx.socket"))
        self.assertEqual(role("postgresql@private.service"),"数据库")

    def test_negation_and_contradiction(self):
        self.assertEqual(parse("不是数据库的问题，但打印不正常")[1],["打印"])
        self.assertEqual(parse("打印正常，打印失败")[1:],([],["打印"]))
        self.assertEqual(parse("无法排除数据库故障")[1],["数据库"])
        result = investigate(self.report("打印正常，但打印失败"),self.reader,backend="rules")
        self.assertEqual(result["correlations"][0]["state"],"conflict")

    def test_no_service_fabricated(self):
        r = investigate(self.report("容器无法启动"),self.reader,backend="rules")
        self.assertEqual(r["correlations"][0]["state"],"unverified")
        self.assertNotIn("docker.service",[p["target"] for p in r["probes"]])

    def test_other_cycle_does_not_confirm_complaint(self):
        report = self.report("不是远程登录，数据库一直连不上")
        self.assertEqual(report["spoken_card"],"service.failed")
        r = investigate(report,self.reader,backend="rules")
        self.assertEqual(r["probes"][0]["target"],"postgresql@private.service")
        self.assertTrue(any(p["values"].get("cycle_length") for p in r["probes"]))
        note, = r["correlations"]
        self.assertEqual(note["state"],"no_cycle_seen")
        self.assertEqual(note["refs"],["/agent/probes/0"])
        self.assertFalse(r["skills"])

    def test_related_cycle_local_menu(self):
        r = local_plan(self.report("网页服务起不来"),self.reader)
        self.assertEqual(r["correlations"][0]["state"],"cycle")
        self.assertEqual(r["correlations"][0]["refs"],["/investigation/probes/0","/investigation/probes/1"])
        self.assertEqual(r["correlations"][0]["refs"],r["evidence"][:2])

    def test_private_names_stay_local(self):
        sent = []
        def ask(view):
            sent.append(json.dumps(view))
            raise TimeoutError
        r = investigate(self.report("数据库连不上 SECRET"),self.reader,transport=ask)
        self.assertTrue(sent and r["fallback"])
        for private in ("SECRET","private","postgresql","nginx.service"):
            self.assertNotIn(private,str(sent))
        self.assertFalse(r["skills"])

    def test_missing_file(self):
        result = investigate(self.report("打印失败"),self.reader,backend="rules")
        self.assertEqual(result["correlations"][0]["state"],"incomplete")
