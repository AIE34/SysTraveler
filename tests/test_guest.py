import sys
import tempfile
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from guest import parse, setup


class GuestTests(unittest.TestCase):
    def test_packet(self):
        self.assertEqual(parse(b"log SYST_x:4:19:230:2:END", "x"), (4,19,230,2))
        for data in [b"SYST_y:4:2:11:0:END", b"SYST_x:500:0:1:2:END", b"SYST_x:1:2:0:0:END"]:
            self.assertIsNone(parse(data,"x"))

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            system = root / "etc/systemd/system"
            (system / "multi-user.target.wants").mkdir(parents=True)
            (system / "syst-sample.sh").write_text("user")
            with self.assertRaises(FileExistsError):
                setup(root, "x")
            self.assertEqual((system / "syst-sample.sh").read_text(), "user")

    def test_unified_and_cleanup(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        import guest
        closed = []
        @contextmanager
        def stage(disk, root):
            try:
                yield "temporary", "token"
            finally:
                closed.append(True)
        with patch("guest.temporary", stage), patch("simulation.sample", return_value=10) as run:
            self.assertEqual(guest.sample("copy", {}), 10)
            run.assert_called_once_with(disk="temporary", token="token")
            self.assertEqual(closed, [True])

    def test_fallback_only_during_preparation(self):
        from unittest.mock import patch
        import guest
        with (patch("guest.temporary", side_effect=ValueError("space")),
              patch("sys.stdout"), patch("simulation.sample") as run):
            guest.sample("copy", {})
            run.assert_called_once_with(disk="copy")

    def test_workspace_first_option_uses_guest(self):
        from contextlib import nullcontext
        from unittest.mock import patch, Mock
        import io
        import workspace as w
        folder = w.lab.LAB / "simulation"
        disk = Mock()
        disk.stat.return_value.st_size = 42
        root = dict(uuid="x", partuuid="p")
        binding = dict(root, partitions=["p"], size=42)
        with (patch("os.umask"), patch("labdisk.registration", return_value=binding),
              patch("labdisk.inspect_target"), patch.object(w, "locked_case", return_value=nullcontext()),
              patch.object(w.saved, "library"), patch.object(w.saved, "discard"),
              patch.object(w, "prepare", return_value=folder),
              patch.object(w, "layout", return_value=(disk, [root], root)),
              patch("repair.layout", return_value=(disk, [root], root)),
              patch.object(w, "static_report", return_value={"risks": ["test"]}),
              patch("guest.sample", return_value=0) as sample,
              patch("builtins.input", side_effect=["1", "0"]),
              patch("sys.stdout", new_callable=io.StringIO) as out):
            self.assertEqual(w.enter(dict(disk="test"), "token", Mock(side_effect=["new", None])), 0)
            self.assertEqual(sample.call_args.args, (disk, root))
            self.assertTrue(sample.call_args.kwargs["feed"].stop.is_set())
            self.assertEqual(sample.call_args.kwargs["feed"].issues, ("test",))
            self.assertIn("[9] 数据迁移", out.getvalue())
            self.assertIn("[10] 系统重装", out.getvalue())
