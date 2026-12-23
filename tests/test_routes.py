"""本地排查卡回归：口述只参与召回，补问不生成证据或操作。"""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
from casebook import CARDS
from kb.repair import lookup
from library import manage
from retrieval import search
from skills import REGISTRY


class Routes(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("library.changes", return_value={}))

    def test_spoken_examples_are_searchable_not_evidence(self):
        for card in CARDS:
            for phrase in card.user_phrases:
                with self.subTest(id=card.key, phrase=phrase):
                    option = search(phrase)["options"][0]
                    self.assertEqual(option["id"], card.key)
                    self.assertEqual(option["questions"], list(card.questions))
                    self.assertEqual(option["route"], card.route)
                    self.assertEqual(option["confidence"], "待核实")
                    self.assertFalse(option["current"] or option["refs"])
                    self.assertNotIn("related_skill", option)
                    self.assertNotIn("guidance", option)

    def test_paraphrases(self):
        for query, key in (("有剩余空间，新建不了文件", "disk.inode"),
                           ("网已连上，用 IP 能打开，网址打不开", "network.dns"),
                           ("模拟机黑屏没有登录提示", "guest.serial"),
                           ("程序用久了内存一直增加", "memory.leak"),
                           ("日志删掉后磁盘依然满了", "disk.deleted"),
                           ("多个服务同时启动不了", "service.chain")):
            with self.subTest(query=query):
                self.assertEqual(search(query)["options"][0]["id"], key)

    def test_probe_hints_follow_mode_and_never_run(self):
        with patch.object(REGISTRY, "invoke") as invoke, patch("embedding.similarity") as online:
            for mode, expected in (("check", ["probe.network"]), ("live", ["probe.network"]),
                                   ("offline", ["probe.offline_unit", "probe.offline_config"]),
                                   ("local_static", ["probe.offline_unit", "probe.offline_config"]),
                                   ("simulation", [])):
                result = search("域名解析不可用", mode=mode)
                dns = next(o for o in result["options"] if o["id"] == "network.dns")
                self.assertEqual(dns["probes"], expected)
            invoke.assert_not_called()
            online.assert_not_called()
        self.assertFalse(search("域名解析不可用", evidence=[], mode="offline")["options"])
        self.assertIsNone(lookup("network.dns")["related_skill"])

    def test_ambiguous_boot_guide_remains_separate(self):
        result = search("克隆换盘后开机找不到分区", mode="offline")
        self.assertTrue({"disk.absent", "disk.changed"} <= {o["id"] for o in result["options"]})
        self.assertIsNone(lookup("disk.absent")["related_skill"])
        plan = lookup("disk.changed", mode="offline")
        self.assertEqual(plan["related_skill"], "repair.boot")
        self.assertTrue(plan["advisory_only"] and plan["prerequisite"] and plan["verification"])

    def test_search_cli_and_card_browser(self):
        cli = runpy.run_path(str(SRC / "__main__.py"))
        args = ["域名解析不可用", "--mode", "offline"]
        with redirect_stdout(StringIO()) as text:
            self.assertEqual(cli["search_page"](args), 0)
        self.assertIn("建议补问", text.getvalue())
        self.assertIn("离线单元依赖", text.getvalue())
        with redirect_stdout(StringIO()) as data:
            self.assertEqual(cli["search_page"](args + ["--json"]), 0)
        option = json.loads(data.getvalue())["options"][0]
        self.assertEqual(option["probes"], ["probe.offline_unit", "probe.offline_config"])
        self.assertEqual(option["probe_details"][0]["parameters"], ["unit"])
        self.assertFalse(option["manual_only"])
        self.assertIn("--unit", text.getvalue())
        card = next(c for c in CARDS if c.key == "disk.changed")
        with patch("builtins.input", return_value="0"), redirect_stdout(StringIO()) as screen:
            self.assertEqual(manage(Mock(side_effect=["view", card, None])), 0)
        for item in (*card.user_phrases, *card.questions, card.route):
            self.assertIn(item, screen.getvalue())
