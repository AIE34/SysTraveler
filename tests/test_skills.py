import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from offline import collect, new_report
from skills import Finding, Registry, REGISTRY, Skill


class SkillTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(uuid="abc", path="/dev/test1", protected=False)

    def inspect(self, text, rows=None):
        report = new_report("offline", "/dev/test1", "Test Linux")
        return collect(report, [self.row] if rows is None else rows,
                       lambda name: text if name == "etc/fstab" else None)

    def test_catalog_modes(self):
        catalog = REGISTRY.catalog(detect_only=True)
        self.assertTrue(all(s["read_only"] and s["actions"] == ["detect"] for s in catalog))
        self.assertEqual([r["id"] for r in REGISTRY.run("local_static")], ["fstab.references"])
        self.assertEqual([r["id"] for r in REGISTRY.run("live")], ["host.pressure"])
        json.dumps(catalog)
        with self.assertRaises(ValueError):
            REGISTRY.run("repair")

    def test_invalid_registration(self):
        skill = Skill("test", "test", ("live",), ("metric",), lambda facts: None)
        with self.assertRaises(ValueError):
            Registry(skill, skill)
        with self.assertRaises(ValueError):
            Registry(Skill("bad", "bad", ("shell",), ("x",), str))

    def test_failure_isolated_and_no_empty_clear(self):
        def broken(facts):
            raise RuntimeError("sensitive")
        def test_skill(name, detect):
            return Skill(name, name, ("live",), ("test",), detect)
        registry = Registry(test_skill("bad", broken),
                            test_skill("empty", lambda _: Finding("clear", "ok", [])),
                            test_skill("ok", lambda _: Finding("clear", "ok", [1])))
        results = registry.run("live")
        self.assertEqual([r["status"] for r in results], ["unknown", "unknown", "clear"])
        self.assertNotIn("sensitive", json.dumps(results))

    def test_required_reference(self):
        result = self.inspect("# test\nUUID=ABC / ext4 defaults\nUUID=absent /data ext4 defaults")
        self.assertEqual(result["skills"][0]["status"], "risk")
        item = result["mount_checks"][1]
        self.assertEqual((item["line"], item["mount"], item["reference"]), (3, "/data", "UUID=absent"))
        self.assertEqual(item["matches"], [])
        self.assertEqual(len(result["risks"]), 1)
        self.assertEqual(result["boot"], "unknown")

    def test_optional(self):
        for option in ("nofail", "defaults,noauto"):
            result = self.inspect(f"UUID=absent /data ext4 {option}")
            self.assertEqual(result["skills"][0]["status"], "clue")
            self.assertFalse(result["risks"])

    def test_missing_inventory(self):
        for text in ("UUID=abc / ext4 defaults", None, "", "# ignored"):
            report = self.inspect(text, [])
            self.assertEqual(report["skills"][0]["status"], "unknown")
            self.assertFalse(report["risks"])

    def test_duplicate_protected_and_wrong_root(self):
        other = dict(self.row, path="/dev/test2")
        issues = set()
        for rows in ([self.row, other], [dict(self.row, protected=True)], [other]):
            result = self.inspect("UUID=abc / ext4 defaults", rows)
            self.assertEqual(result["skills"][0]["status"], "risk")
            issues.add(result["mount_checks"][0]["issue"])
        self.assertEqual(len(issues), 3)

    def test_capacity(self):
        for free, status in ((2, "risk"), (5, "clear"), (90, "clear")):
            fs = dict(free_blocks_pct=80, free_inodes_pct=free)
            results = REGISTRY.run("offline", filesystem=fs)
            self.assertEqual(results[1]["status"], status)

    def test_only_simulation_evidence(self):
        for stage, status in ((None, "unknown"), ("进入紧急模式", "risk"), ("已出现串口登录提示", "clue")):
            finding, = REGISTRY.run("simulation", stage=stage)
            self.assertEqual(finding["status"], status)
