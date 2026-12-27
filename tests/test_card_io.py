"""个人卡交换只使用临时数据库与独立样本。"""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import card_io
import library


class CardExchange(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = root / "cards.sqlite3"
        self.enterContext(patch.object(library, "location", return_value=self.db))
        self.path = root / "个人卡.json"
        self.assertEqual(card_io.main(["template", str(self.path)]), 0)
        self.cards = card_io.parse(self.path.read_bytes())
        self.key, self.row = next(iter(self.cards.items()))

    def test_preview_import_export(self):
        card_io.import_file(self.path, False)
        self.assertFalse(self.db.exists())
        card_io.import_file(self.path, True)
        self.assertEqual(library.changes(), self.cards)
        library.change(next(iter(library.BASE)), None)
        backup = self.path.with_name("backup.json")
        self.assertEqual(card_io.main(["export", str(backup)]), 0)
        self.assertEqual(card_io.parse(backup.read_bytes()), self.cards)
        with self.assertRaises(FileExistsError):
            card_io.write_file(backup, {})

    def test_preview_visible_scope_matches_imported_card(self):
        path = self.path.with_name("mixed.json")
        row = dict(self.row, arch=" ARM64 ", system="Ubuntu", version="24.04")
        card_io.write_file(path, {self.key: row})
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            card_io.import_file(path, False)
        self.assertFalse(self.db.exists())
        for part in ("aarch64", "ubuntu", "24.04", "offline", row["check"], row["counter"]):
            self.assertIn(part, out.getvalue())
        card_io.import_file(path, True)
        context = dict(arch="arm64", system="ubuntu", mode="offline", version="24.04")
        self.assertEqual(len(library.overlay((), context, False, library.changes())), 1)
        context["arch"] = "amd64"
        self.assertEqual(library.overlay((), context, False, library.changes()), ())

    def test_preview_digest_binds_exact_bytes_before_writing(self):
        import hashlib
        data = self.path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        args = ["import", str(self.path)]
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(card_io.main(args), 0)
            self.assertIn("--apply --expect-sha256 " + digest, output.getvalue())
        with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
            card_io.main(args + ["--expect-sha256", digest])
        self.path.write_bytes(data + b" ")
        with patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(card_io.main(args + ["--apply", "--expect-sha256", digest]), 1)
        self.assertFalse(self.db.exists())
        self.path.write_bytes(data)
        self.assertEqual(card_io.main(args + ["--apply", "--expect-sha256", digest.upper()]), 0)
        self.assertEqual(library.changes(), self.cards)

    def test_import_refuses_symlink(self):
        link = self.path.with_name("link.json")
        try:
            link.symlink_to(self.path)
        except OSError:
            self.skipTest("symlinks unavailable")
        for apply in (False, True):
            with self.assertRaises(ValueError):
                card_io.import_file(link, apply)
        self.assertFalse(self.db.exists())

    def test_conflict_is_atomic(self):
        other = "user." + "0" * 32
        library.change(self.key, self.row)
        batch = self.path.with_name("batch.json")
        card_io.write_file(batch, {other: self.row, **self.cards})
        for apply in (False, True):
            with self.assertRaisesRegex(ValueError, "冲突"):
                card_io.import_file(batch, apply)
            self.assertEqual(library.changes(), self.cards)

    def test_invalid_input(self):
        for cards in ({self.key: None}, {"disk.space": self.row},
                      {self.key: dict(self.row, script="example")},
                      {self.key: dict(self.row, mode=[])}, {self.key: {}}):
            with self.assertRaises(ValueError):
                card_io.parse(json.dumps(dict(schema=card_io.SCHEMA, cards=cards)).encode())
        with self.assertRaisesRegex(ValueError, "重复"):
            card_io.parse(b'{"schema":"syst.cards/1","cards":{},"cards":{}}')
        with self.assertRaisesRegex(ValueError, "4 MiB"):
            card_io.parse(b" " * (card_io.LIMIT + 1))
        self.assertFalse(self.db.exists())

    def test_arch_alias(self):
        path = self.path.with_name("arm.json")
        card_io.write_file(path, {self.key: dict(self.row, arch="arm64")})
        card_io.import_file(path, True)
        self.assertEqual(library.changes()[self.key]["arch"], "aarch64")

    def test_aliases_on_both_sides_preserve_distribution_boundaries(self):
        from retrieval import search
        for saved, query, excluded in (("darwin", "macOS", "win32"), ("windows", "Win64", "osx"),
                                       ("archlinux", "arch", "ubuntu"),
                                       ("opensuse-leap", "opensuse-leap", "opensuse-tumbleweed")):
            with self.subTest(saved=saved):
                row = dict(self.row, title="sampleunique", system=saved, arch="arm64")
                library.change(self.key, row)
                def matches(system, arch="aarch64"):
                    return search("sampleunique", system=system, arch=arch, mode="offline")["options"]
                self.assertEqual(matches(" " + query + " ")[0]["id"], self.key)
                self.assertFalse(matches(excluded))
                self.assertFalse(matches(query, "amd64"))
                self.assertEqual(library.changes()[self.key], row)

    def test_mixed_history_does_not_expand_evidence_scope(self):
        from retrieval import explain, search
        library.change(self.key, dict(self.row, title="sampleunique", code="pacman_lock"))
        for system in ("ubuntu", "arch", ""):
            report = dict(mode="offline", target_os={"id": system},
                          history=[dict(signal="空间不足"), dict(signal="pacman 事务锁冲突")])
            options = explain(report)["options"]
            self.assertEqual(self.key in {r["id"] for r in options}, system == "arch")
        result = search("sampleunique", mode="offline", system="ubuntu")["options"][0]
        self.assertEqual(result["id"], self.key)
        self.assertFalse(result["auto"])
