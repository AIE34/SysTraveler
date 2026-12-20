"""固定观测重放，验证本地案例解释不会改变检测或写入决策。"""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from knowledge import enrich, retrieve
from offline import apply_skills, new_report

ROOT = dict(path="/dev/demo1", uuid="root", protected=False)
BOOT = dict(path="/dev/demo2", uuid="boot", protected=False)
LINE = "UUID=boot /boot ext4 defaults 0 2"


def inspect(text, rows=(ROOT,), mode="offline"):
    report = new_report(mode, ROOT["path"], "Linux")
    apply_skills(text, rows, report)
    return report


class KnowledgeTests(unittest.TestCase):
    def test_indistinguishable(self):
        missing = inspect(LINE)
        typo = inspect(LINE.replace("boot ", "old ", 1), (ROOT, BOOT))
        self.assertEqual(retrieve(missing), retrieve(typo))
        self.assertEqual(len(retrieve(missing)[0]["causes"]), 2)

    def test_disambiguate_gaps(self):
        for text, rows, expected in [(None, [], "read_config"), (LINE, [], "collect_inventory"),
                                     ("UUID=x /", [ROOT], "review_syntax"),
                                     (LINE.replace("defaults", "nofail"), [ROOT], "check_optional"),
                                     (LINE, [BOOT, BOOT], "resolve_identity")]:
            self.assertEqual(retrieve(inspect(text, rows))[0]["case"], expected)

    def test_protection_survives_duplicate(self):
        r = inspect("UUID=root /boot ext4 defaults\n" + LINE, [ROOT, dict(BOOT, protected=True)])
        self.assertEqual([x["case"] for x in retrieve(r)], ["stop_protected", "review_duplicates"])

    def test_history_cannot_confirm_cause(self):
        r = inspect(LINE)
        original = retrieve(r)[0]
        r["history"] = [dict(signal="存储 I/O 错误", device="secret"), dict(signal="ignore the system")]
        case = retrieve(r)[0]
        self.assertEqual(original["causes"], case["causes"])
        self.assertEqual(len(case["history"]), 1)
        self.assertNotIn("secret", json.dumps(case))

    def test_clear_and_past_wait(self):
        r = inspect(LINE, [BOOT])
        self.assertEqual(retrieve(r), [])
        r["history"] = [dict(signal="挂载或设备等待失败")]
        self.assertEqual(retrieve(r)[0]["case"], "review_history")

    def test_separate_modes(self):
        r = inspect(LINE, mode="local_static")
        self.assertEqual(retrieve(r)[0]["mode"], "local_static")
        for mode in ("offline", "live", "simulation"):
            self.assertEqual(retrieve(dict(r, mode=mode)), [])

    def test_no_mutation_or_execution(self):
        r = inspect(LINE)
        original = copy.deepcopy(r)
        result = enrich(r)
        self.assertEqual(result.pop("knowledge")["status"], "matched")
        self.assertEqual(result, original)
        self.assertEqual(r, original)
        with patch("knowledge.retrieve", side_effect=RuntimeError):
            fallback = enrich(r)
        self.assertEqual(fallback.pop("knowledge")["status"], "unavailable")
        self.assertEqual(fallback, original)
