"""时间与身份隔离、关联证据、个人知识库和联网边界回归。"""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import library
from retrieval import explain, search
from knowledge import enrich


def summary(**report):
    return explain(report)["overview"]


class OverviewTests(unittest.TestCase):
    def test_link_and_no_raw_data(self):
        rows = [dict(id="host.mounts", mode="check", status="risk",
                     evidence=[dict(mount="/SECRET", used_pct=99)]),
                dict(id="host.units", mode="check", status="risk", evidence=["SECRET"])]
        s = summary(mode="check", skills=rows, checked="2026-12-20T12:00:00+08:00")
        self.assertEqual(len(s["hypotheses"]), 1)
        self.assertEqual(s["hypotheses"][0]["refs"], ["/skills/0/evidence/0","/skills/1/evidence/0"])
        self.assertEqual(s["metrics"]["failed_units"]["count"], 1)
        self.assertNotIn("SECRET", json.dumps(s))

    def test_same_failed_unit(self):
        details = dict(unit="a.service", journal=dict(signals={"监听地址冲突":1}))
        report = dict(mode="check", skills=[dict(id="host.units", mode="check", status="risk",
                      evidence=["b.service"])], unit_details=[details])
        self.assertFalse(summary(**report)["hypotheses"])
        details["unit"] = "b.service"
        self.assertEqual(len(summary(**report)["hypotheses"]), 1)

    def test_distinct_targets(self):
        check = dict(target="second", extra_checks=[dict(code="unit")])
        s = summary(mode="live", target="first", check=check, extra_checks=[dict(code="space")])
        self.assertFalse(s["hypotheses"])
        self.assertIn("/check", s["gaps"])

    def test_history_time_and_boot(self):
        old = dict(signal="空间不足", last="2026-12-20T12:00:00+08:00", boot_id="a")
        failure = dict(signal="systemd 单元失败", last="2026-12-20T04:02:00Z", boot_id="a")
        def pair(b):
            return summary(mode="offline", history=[b, old])
        s = pair(failure)
        self.assertEqual(s["timeline"][0]["ref"], "/history/1")
        self.assertEqual(s["hypotheses"][0]["scope"], "history")
        self.assertFalse(pair(dict(failure, boot_id="b"))["hypotheses"])
        self.assertFalse(pair(dict(failure, last="2026-12-20T04:06:01Z"))["hypotheses"])
        for t in ("Dec 20 12:02:00", None, "2026-12-20T04:02:00"):
            s = pair(dict(failure, last=t))
            self.assertFalse(s["hypotheses"])
            self.assertEqual(len(s["undated"]), 1)

    def test_contradiction(self):
        s = summary(mode="offline", history=[dict(signal="空间不足")],
                    skills=[dict(id="ext.capacity", mode="offline", status="clear", evidence=[])])
        self.assertEqual(len(s["conflicts"]), 1)
        self.assertFalse(s["hypotheses"])

    def test_sampling_and_nested_check(self):
        s = summary(mode="live", samples=[dict(cpu_pct=5),dict(cpu_pct=95)],
                    check=dict(gaps={"units":"unknown"}))
        self.assertEqual(s["metrics"]["cpu_pct"]["peak"], 95)
        self.assertEqual(s["gaps"], ["/check/gaps/units"])


class LibraryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"cards.db"
        path = patch("library.location", return_value=self.path)
        path.start()
        self.addCleanup(path.stop)
        self.key = "user." + "a"*32
        self.row = dict(title="customabc", symptoms="SECRET", counter="核对条件", check="确认日志",
                        mode="offline", code="full")

    def test_add_filter_delete(self):
        library.change(self.key, self.row)
        self.assertEqual(search("customabc")["options"][0]["id"], self.key)
        self.assertFalse(search("customabc", mode="live")["options"])
        result = enrich(dict(mode="offline",history=[dict(signal="空间不足")]))
        self.assertIn(self.key, {x["id"] for x in result["knowledge"]["options"]})
        library.change(self.key)
        self.assertFalse(search("customabc")["options"])

    def test_edit_hide_restore(self):
        library.change("disk.inode", self.row)
        self.assertEqual(search("customabc")["options"][0]["id"], "disk.inode")
        library.change("disk.inode")
        self.assertNotIn("disk.inode", {o["id"] for o in search("inode")["options"]})
        library.change("disk.inode", restore=True)
        self.assertIn("disk.inode", {o["id"] for o in search("inode")["options"]})

    def test_no_personal_text_online(self):
        library.change(self.key, self.row)
        library.change("disk.inode", self.row)
        with patch("embedding.similarity", side_effect=TimeoutError) as api:
            explain(dict(mode="offline", history=[dict(signal="空间不足")]), True)
            api.assert_called_once()
            self.assertNotIn("SECRET", str(api.call_args))
            self.assertNotIn("customabc", str(api.call_args))

    def test_invalid_and_corrupt(self):
        with self.assertRaises(ValueError):
            library.change(self.key, dict(self.row, title="bad\ntext"))
        self.path.write_bytes(b"bad database")
        self.assertTrue(search("inode")["library_error"])
