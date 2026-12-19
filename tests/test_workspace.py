from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import workspace as w


class Publish(unittest.TestCase):
    def run_case(self, *, cancel=False, stale=False):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            disk = work / "disk.raw"
            disk.write_bytes(b"new" * 500000)
            target = work / "target"
            original = b"old" * 500000
            target.write_bytes(original)
            before = w.fingerprint(target)
            (work / "source.sha256").write_text(before)
            if stale:
                target.write_bytes(b"alt" * 500000)
            initial = target.read_bytes()
            row = dict(disk="/test", device="lab")
            size = len(initial)
            with (target.open("r+b") as f,
                  patch.object(w.lab, "inspect_target", return_value=(row, None, [])),
                  patch.object(w.simulation, "open_target", return_value=nullcontext((f.fileno(), size))),
                  patch.object(w, "private_file", side_effect=lambda p: p),
                  patch.object(w, "sync_directory"),
                  patch.object(w, "scan", return_value=dict(
                      risks=[], sources=["etc/fstab"], mount_checks=[
                          dict(mount=m, status="clear") for m in ("/", "/boot")])),
                  patch("sys.stdout"),
                  patch("builtins.input", side_effect=["1", "0" if cancel else "覆盖 /test"])):
                if stale:
                    with self.assertRaises(ValueError):
                        w.publish(work, dict(size=size), "", disk, [], {})
                else:
                    w.publish(work, dict(size=size), "", disk, [], {})
                    self.assertEqual((work / ("original-" + before + ".raw")).read_bytes(), original)
            self.assertEqual(target.read_bytes(), initial if stale or cancel else disk.read_bytes())

    def test_publish(self):
        self.run_case()

    def test_cancel_keeps_original(self):
        self.run_case(cancel=True)

    def test_source_changed(self):
        self.run_case(stale=True)
