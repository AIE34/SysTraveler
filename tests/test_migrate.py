import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import migrate


class DirectoryTrustTests(unittest.TestCase):
    def test_owner_and_mode(self):
        path = Mock()
        for uid, mode in ((1000, 0o700), (0, 0o720), (0, 0o702)):
            with self.subTest(uid=uid, mode=mode):
                path.lstat.return_value = Mock(st_uid=uid, st_mode=stat.S_IFDIR | mode)
                with self.assertRaises(ValueError):
                    migrate.check_dir(path)
        path.lstat.return_value = Mock(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        migrate.check_dir(path)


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
        # 普通用户创建的临时样本不属于 root。目录信任策略由独立用例覆盖。
        if os.name == "nt" or os.geteuid() != 0:
            self.enterContext(patch.object(migrate, "check_dir"))
        if os.name == "nt":
            self.enterContext(patch.object(migrate, "sync_directory"))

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
