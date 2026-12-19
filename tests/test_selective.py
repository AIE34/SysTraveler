from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from repair import audit
from selective import eligible


class SelectiveTests(unittest.TestCase):
    def test_only_identical_verified_change(self):
        with tempfile.TemporaryDirectory() as name, patch("repair.private_file", side_effect=lambda p:p):
            folder = Path(name)
            case, source = folder / "copy", folder / "original"
            for root in case, source:
                (root / "etc").mkdir(parents=True)
            old, new = b"rotate -7\n", b"rotate 4\n"
            file = source / "etc/logrotate.conf"
            file.write_bytes(old)
            copied = case / "etc/logrotate.conf"
            copied.write_bytes(new)
            def find():
                return eligible(folder, case, source, [], dict(uuid="a", partuuid="p", path="disk"), None)
            self.assertFalse(find())
            audit(folder, "repair-verified", old, new, skill="repair.logs")
            self.assertEqual([p.key for p in find()], ["logs"])
            file.write_bytes(b"rotate -8\n")
            self.assertFalse(find())
            file.write_bytes(old)
            copied.write_bytes(b"rotate 8\n")
            self.assertFalse(find())
            self.assertEqual(file.read_bytes(), old)
