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


class CardTrial(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.draft = self.root / "draft.json"
        self.good = self.root / "positive.json"
        self.other = self.root / "negative.json"
        self.enterContext(patch.object(library, "location", side_effect=AssertionError))
        self.docs = {}
        for n, fields in enumerate((dict(code="env_missing", system="debian"), dict(code="unit_stdio"),
                                    dict(code="unit_namespace"), dict(code="unit_identity"), {},
                                    dict(code="host.psi"), dict(code="env_missing", system="ubuntu"),
                                    dict(code="env_missing", arch="arm64"), dict(code="env_missing", mode="live"))):
            self.docs["user.%032x" % n] = dict(title="PRIVATE", symptoms="s", counter="c", check="x", **fields)
        card_io.write_file(self.draft, self.docs)
        self.probe(self.good, ("200/CHDIR", "209/STDOUT"))
        self.probe(self.other, ("226/NAMESPACE", "209/STDOUT"))

    def probe(self, path, errors):
        import subprocess
        sample = self.root / "sample"
        (sample / "etc").mkdir(parents=True, exist_ok=True)
        (sample / "etc/os-release").write_text("ID=debian\nNAME=Debian\n")
        logs = sample / "var/log"
        logs.mkdir(parents=True, exist_ok=True)
        (logs / "syslog").write_text("".join(
            f"systemd[1]: PRIVATE.service: Main process exited, code=exited, status={err}\n" for err in errors))
        src = Path(__file__).resolve().parents[1] / "src"
        path.write_bytes(subprocess.check_output([sys.executable, "-I", "-B", "-X", "utf8", str(src),
            "probes", "probe.offline_logs", "--root", str(sample), "--run", "--json"], timeout=30))

    def test_history_draft_round_trip_and_control(self):
        path = self.root / "new draft.json"
        args = ["draft", "--report", str(self.good), "--system", "debian", "--against", str(self.other)]
        with (patch("socket.socket", side_effect=AssertionError),
              patch("sys.stdout", new_callable=io.StringIO) as out,
              patch("sys.stderr", new_callable=io.StringIO)):
            self.assertEqual(card_io.main(args), 0)
            preview = card_io.parse(out.getvalue().encode())
            self.assertEqual({row["code"] for row in preview.values()}, {"env_missing"})
            self.assertNotIn("PRIVATE", str(preview))
            self.assertNotIn(str(self.root), str(preview))
            self.assertFalse(path.exists())
            self.assertEqual(card_io.main(args + ["--output", str(path)]), 0)
            before = path.read_bytes()
            self.assertEqual(list(card_io.parse(before).values()), list(preview.values()))
            self.assertEqual(card_io.main(args + ["--output", str(path)]), 1)
            self.assertEqual(path.read_bytes(), before)
        result = card_io.trial(path, self.good, "debian", self.other)
        self.assertEqual({row["status"] for row in result["cards"]}, {"matched"})
        self.assertEqual(card_io.trial(path, self.good, "ubuntu")["cards"][0]["status"], "out_of_scope")

    def test_reject_unobserved_shared_or_corrupt_evidence(self):
        for code in ("unit_stdio", "unit_namespace", "unknown"):
            with self.assertRaises(ValueError):
                card_io.draft(self.good, "debian", self.other, code)
        with self.assertRaises(ValueError):
            card_io.draft(self.good, "windows")
        with self.assertRaises(ValueError):
            card_io.draft(self.good, "debian", self.good)
        self.other.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            card_io.draft(self.good, "debian", self.other)

    def test_trials_are_local_and_match_overlay_rules(self):
        import hashlib
        before = self.draft.read_bytes()
        result = card_io.trial(self.draft, self.good, "debian", self.other)
        self.assertEqual(result["cards_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual([r["status"] for r in result["cards"]], [
            "matched", "both", "control_only", "not_observed", "manual", "unsupported_code",
            "out_of_scope", "out_of_scope", "out_of_scope"])
        self.assertNotIn("PRIVATE", str(result))
        self.assertFalse(result["authorized"] or result["imported"])
        self.assertEqual(card_io.trial(self.draft, self.good)["cards"][0]["status"], "out_of_scope")
        self.assertEqual(before, self.draft.read_bytes())

    def test_no_duplicate_or_forged_control(self):
        with self.assertRaises(ValueError):
            card_io.trial(self.draft, self.good, "debian", self.good)
        doc = json.loads(self.other.read_bytes())
        doc["result"]["codes"] = ["env_missing"]
        self.other.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            card_io.trial(self.draft, self.good, "debian", self.other)
        with self.assertRaises(ValueError):
            card_io.trial(self.draft, self.good, "windows")
        with self.assertRaises(SystemExit), patch("sys.stderr", new_callable=io.StringIO):
            card_io.main(["test", str(self.draft), "--report", str(self.good), "--apply"])
