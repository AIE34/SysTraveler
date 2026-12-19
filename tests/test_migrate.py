import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import migrate


class MigrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        self.root, self.bundle, self.target = folder / "original", folder / "bundle", folder / "target"
        self.target.mkdir()
        self.file = self.root / "home/user/文档/demo"
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(b"sample\0" * 100)
        for name in ("check_dir", "sync_directory"):
            if os.name == "nt":
                mock = patch.object(migrate, name)
                mock.start()
                self.addCleanup(mock.stop)

    def test_roundtrip(self):
        index = migrate.export(self.root, self.bundle)
        self.assertEqual(index["home_files"], 1)
        where = migrate.restore(self.bundle, self.target)
        self.assertEqual((self.target / where / self.file.relative_to(self.root)).read_bytes(), self.file.read_bytes())
        with self.assertRaises(ValueError):
            migrate.restore(self.bundle, self.target)
        with self.assertRaises(ValueError):
            migrate.export(self.root, self.bundle)

    def test_export_scope(self):
        (self.root / "etc").mkdir()
        (self.root / "etc/hostname").write_text("test")
        packages = self.root / "var/lib/dpkg/status"
        packages.parent.mkdir(parents=True)
        packages.write_text("Package: bash\nStatus: install ok installed\n")
        for scope, name in [("home", "home/user/文档/demo"), ("config", "etc/hostname"),
                            ("software", "packages.txt")]:
            index = migrate.export(self.root, self.bundle.parent / scope, scope)
            self.assertEqual(list(index["files"]), [name])
        with self.assertRaises(ValueError):
            migrate.export(self.root, self.bundle, "invalid")

    def test_tamper(self):
        migrate.export(self.root, self.bundle)
        (self.bundle / "data" / self.file.relative_to(self.root)).write_bytes(b"different")
        with self.assertRaises(ValueError):
            migrate.restore(self.bundle, self.target)
        self.assertFalse(list(self.target.iterdir()))

    def test_paths(self):
        for name in ("../test", ".", "/tmp", "foo/bar", "a\nb", ""):
            with self.assertRaises(ValueError):
                migrate.safe_name(name)

    def test_extra_file(self):
        migrate.export(self.root, self.bundle)
        (self.bundle / "data/other").touch()
        with self.assertRaises(ValueError):
            migrate.verify(self.bundle)
