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
