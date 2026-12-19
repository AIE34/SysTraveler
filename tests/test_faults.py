from contextlib import nullcontext
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import faults
import labdisk
from offline import collect, new_report
from simple import summary


CLEAN = {
    "hostname": "ubuntu-lab\n",
    "keyboard": 'XKBMODEL="pc105"\nXKBLAYOUT="us"\n',
    "updates": "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\n",
    "clock": "[Time]\n#NTP=\n",
    "logs": "weekly\nrotate 4\n",
    "console": 'CHARMAP="UTF-8"\n',
}


class FaultTests(unittest.TestCase):
    def test_offline_evidence_and_restore(self):
        for case in faults.CASES:
            with self.subTest(case=case.key):
                original = CLEAN[case.key].encode()
                bad = labdisk.config_change(case, original, original, True)
                files = {case.path: bad.decode()}
                report = collect(new_report("offline", "root", "Ubuntu"), [], files.get)
                self.assertEqual([f["key"] for f in report["config_faults"]], [case.key])
                self.assertIn(case.symptom, summary(report))
                self.assertEqual(labdisk.config_change(case, original, bad, False), original)
                with self.assertRaises(ValueError):
                    labdisk.config_change(case, original, bad + b"# edit", False)
                with self.assertRaises(ValueError):
                    labdisk.config_change(case, original, bad, True)

    def test_clean_inputs(self):
        files = {case.path: CLEAN[case.key] for case in faults.CASES}
        self.assertFalse(faults.inspect(files.get))
        for case in faults.CASES:
            with self.assertRaises(ValueError):
                case.inject(b"# unknown\n")

    def test_menu_cancel(self):
        with patch("sys.stdout"), patch("builtins.input", return_value="0"):
            self.assertIsNone(labdisk.select_fault())

    def test_all_menu_choices(self):
        with patch("sys.stdout"), patch("builtins.input", side_effect=list("1234567")):
            self.assertEqual([labdisk.select_fault() for _ in range(7)], ["boot", *CLEAN])

    def test_confirm_cancel_and_exact_experiment_restore(self):
        def replace(file, before, after):
            self.assertEqual(file.read_bytes(), before)
            file.write_bytes(after)

        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp)
            saved = lab / "saved"
            target = lab / "target"
            root = dict(device="test", path="/test")
            with (patch.object(labdisk, "LAB", lab),
                  patch.object(labdisk, "partition", return_value=nullcontext(target)),
                  patch.object(labdisk, "mounted", return_value=nullcontext(saved)),
                  patch.object(labdisk, "layout", return_value=(None, [], {})),
                  patch.object(labdisk, "verified_backup") as verify,
                  patch.object(labdisk, "inspect_target", return_value=(root, None, [])),
                  patch.object(labdisk, "original_config", return_value=b"clean"),
                  patch.object(labdisk, "current", return_value=b"clean"),
                  patch.object(labdisk, "sync_directory"),
                  patch.object(labdisk, "atomic", side_effect=replace),
                  patch.object(labdisk, "private_file", side_effect=lambda path: path),
                  patch("repair.private_file", side_effect=lambda path: path),
                  patch("builtins.input", side_effect=["1", "2", "1"] * len(CLEAN)),
                  patch("sys.stdout", new_callable=io.StringIO) as output):
                for case in faults.CASES:
                    original = CLEAN[case.key].encode()
                    for folder in (target, saved):
                        file = folder / case.path
                        file.parent.mkdir(parents=True, exist_ok=True)
                        file.write_bytes(original)
                    self.assertEqual(labdisk.perform({}, "", "inject", case.key), 0)
                    self.assertEqual(labdisk.active_fault(root), case)
                    with self.assertRaises(ValueError):
                        labdisk.perform({}, "", "inject", case.key)
                    output.seek(0)
                    output.truncate()
                    self.assertEqual(labdisk.perform({}, "", "restore"), 0)
                    self.assertIn(case.remedy, output.getvalue())
                    self.assertIn(case.path, output.getvalue())
                    self.assertEqual(labdisk.active_fault(root), case)
                    self.assertEqual(labdisk.perform({}, "", "restore"), 0)
                    self.assertIsNone(labdisk.active_fault(root))
                    self.assertEqual((target / case.path).read_bytes(), original)
                self.assertEqual(verify.call_count, 2 * len(CLEAN))

    def test_pending_edit_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Path(tmp)
            case = faults.CASES[0]
            file = lab / case.path
            file.parent.mkdir()
            file.write_bytes(b"someone-else\n")
            with (patch.object(labdisk, "LAB", lab),
                  patch.object(labdisk, "partition", return_value=nullcontext(lab)),
                  patch.object(labdisk, "sync_directory"),
                  patch.object(labdisk, "private_file", side_effect=lambda path: path),
                  patch("repair.private_file", side_effect=lambda path: path)):
                labdisk.record_fault(case, b"old", b"new")
                with self.assertRaises(ValueError):
                    labdisk.active_fault(None)
