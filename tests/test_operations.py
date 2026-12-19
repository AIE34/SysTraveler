from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
import io
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import labdisk
import treatment
from remedies import INDEX
from skills import REGISTRY, Registry
from skills.operations import OPERATIONS, RepairTarget


class OperationTests(unittest.TestCase):
    def test_catalog(self):
        catalog = REGISTRY.catalog()
        json.dumps(catalog)
        self.assertEqual(len(catalog), len({s["id"] for s in catalog}))
        self.assertEqual({"repair." + k for k in INDEX},
                         {s["id"] for s in catalog if s["actions"] == ["repair"] and s["id"].startswith("repair.")})
        for skill in catalog:
            if not skill["read_only"]:
                self.assertNotIn("host", skill["modes"])
                self.assertTrue(skill["rollback"] and skill["verification"])
                self.assertNotEqual(skill["approval"], "none")
        self.assertEqual(next(s for s in catalog if s["id"] == "disk.publish")["approval"], "double")

    def test_reject_invalid_contract(self):
        op = next(s for s in OPERATIONS if s.id == "repair.logs")
        for bad in (replace(op, risk="read"), replace(op, modes=("host",)),
                    replace(op, verification=""), replace(op, rollback="")):
            with self.assertRaises(ValueError):
                Registry(operations=[bad])
        with self.assertRaises(ValueError):
            Registry(operations=[op, op])

    def test_reject_untrusted_args(self):
        for key, mode, params in [
            ("shell", "host", {}), ("probe.service", "host", {"unit": "../bad.service"}),
            ("probe.process", "host", {"pid": True}), ("probe.process", "host", {"pid": -1}),
            ("repair.logs", "host", {}), ("repair.logs", "copy", {"path": "/etc/passwd"}),
            ("snapshot.restore", "copy", {}), ("disk.publish", "workspace", {}),
            ("probe.startup", "host", {"cmd": "ls"})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                REGISTRY.invoke(key, mode, **params)

    def test_probe(self):
        with patch("diagnose.diagnose", return_value={"ok": True}) as check:
            self.assertEqual(REGISTRY.invoke("probe.service", "host", unit="sshd.service"), {"ok": True})
            check.assert_called_once_with(unit="sshd.service")

    def test_direct_repair_never_uses_experiment(self):
        with (patch.object(labdisk, "inspect_target", return_value=({}, {}, [])),
              patch.object(labdisk, "independent", return_value=0) as repair,
              patch.object(labdisk, "active_fault", side_effect=AssertionError),
              patch.object(labdisk, "original_config", side_effect=AssertionError)):
            for action in ("repair", "guided"):
                self.assertEqual(labdisk.perform({}, "token", action), 0)
            self.assertEqual(repair.call_count, 2)

    def test_plan_mismatch_rejected(self):
        p = treatment.Proposal("logs", b"x", b"y", ())
        ctx = RepairTarget("copy", Path("."), [], {}, None, None, None, False, p)
        with self.assertRaises(ValueError):
            REGISTRY.invoke("repair.keyboard", "copy", context=ctx)
        with self.assertRaises(ValueError):
            REGISTRY.invoke("repair.logs", "registered", context=ctx)

    def test_blind_preview_cancel_and_rollback(self):
        with (tempfile.TemporaryDirectory() as tmp,
              patch("repair.private_file", side_effect=lambda p: p),
              patch("treatment.private_file", side_effect=lambda p: p),
              patch("treatment.sync_directory"), patch("sys.stdout", new_callable=io.StringIO) as out,
              patch("treatment.atomic") as write):
            path = Path(tmp)
            (path / "etc").mkdir()
            file = path / "etc/logrotate.conf"
            file.write_bytes(b"rotate ??\n")
            root = dict(uuid="a", partuuid="b", path="dev")
            def run(**options):
                return treatment.run(path, [], root, lambda rw: nullcontext(path),
                                     None, lambda: None, mode="copy", **options)
            with patch("builtins.input", side_effect=AssertionError):
                run(preview=True, selected="repair.logs")
                run(preview=True, selected="repair.clock")
            self.assertIn("日志轮转异常", out.getvalue())
            out.seek(0)
            out.truncate()
            with patch("builtins.input", return_value="0"):
                self.assertEqual(run(guided=True), "cancelled")
            self.assertNotIn("etc/", out.getvalue())
            write.assert_not_called()
            item = treatment.evaluate(INDEX["logs"], path, [], root, None)
            write.side_effect = lambda f, old, new: f.write_bytes(new)
            with (patch("treatment.evaluate", side_effect=[item, None]),
                  self.assertRaisesRegex(ValueError, "已恢复")):
                treatment.execute(path, item, [], root, lambda rw: nullcontext(path),
                                  None, lambda _: True, lambda: None)
            self.assertEqual(file.read_bytes(), item.before)
            self.assertIn("repair-restored", (path / "audit.jsonl").read_text())

    def test_offline_candidates_are_registered(self):
        from offline import collect, new_report
        from simple import summary
        files = {"etc/logrotate.conf": "rotate not-a-number"}
        report = collect(new_report("offline", "test", "test"), [], files.get)
        self.assertEqual(report["repair_candidates"], ["repair.logs"])
        self.assertNotIn("系统运行可能存在异常", summary(report))
        self.assertIn("旧日志", summary(report))
