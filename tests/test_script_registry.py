"""仅用临时目录测试脚本注册边界，不执行样本。"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import script_manifest as manifest
import script_registry as registry


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX ownership")
class RegistrationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = root / "脚本"
        self.source.mkdir(mode=0o700)
        self.path = self.source / "manifest.json"
        self.target = root / "cfg" / "syst" / "registered-scripts.json"
        self.enterContext(patch.object(registry, "location", return_value=self.target))
        self.path.write_text(json.dumps(manifest.EXAMPLE))
        self.script = self.source / "check_boot.py"
        self.script.write_bytes(b"raise SystemExit(91)")
        self.script.chmod(0o600)
        self.path.chmod(0o600)

    def test_confirmed_disabled_snapshot_and_no_overwrite(self):
        report = registry.register(self.path, None)
        self.assertTrue(report["read_only"])
        self.assertFalse(self.target.parent.exists())
        self.assertFalse(report["registered"])
        result = registry.register(self.path, report["digest"])
        self.assertFalse(result["authorized"])
        self.assertTrue(result["registered"])
        raw = self.target.read_bytes()
        self.assertNotIn(b"SystemExit", raw)
        row = json.loads(raw)["scripts"][0]
        self.assertIs(row["enabled"], False)
        self.assertEqual(row["sha256"], hashlib.sha256(self.script.read_bytes()).hexdigest())
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            registry.register(self.path, report["digest"])
        self.assertEqual(self.target.read_bytes(), raw)

    def test_status_reads_only_requested_sources(self):
        self.assertFalse(registry.inspect_registry()["registered"])
        self.assertFalse(self.target.parent.exists())
        registry.register(self.path, registry.register(self.path, None)["digest"])
        self.assertTrue(registry.inspect_registry(self.path)["matches"])
        self.script.write_bytes(b"changed")
        self.assertFalse(registry.inspect_registry(self.path)["matches"])
        with patch.object(registry, "snapshot", side_effect=AssertionError("不能隐式访问原目录")):
            report = registry.inspect_registry()
            self.assertNotIn("matches", report)
            self.assertFalse(report["authorized"])
            self.assertTrue(report["read_only"])

    def test_remove_requires_its_own_confirmation_and_preserves_sources(self):
        first = self.path.read_bytes(), self.script.read_bytes()
        token = registry.register(self.path, None)["digest"]
        registry.register(self.path, token)
        request = registry.inspect_registry(remove=True)
        self.assertTrue(request["read_only"])
        with self.assertRaises(ValueError):
            registry.inspect_registry(remove=True, confirm=token)
        self.assertTrue(self.target.exists())
        result = registry.inspect_registry(remove=True, confirm=request["confirmation"])
        self.assertFalse(result["registered"])
        self.assertFalse(self.target.exists())
        self.assertEqual(first, (self.path.read_bytes(), self.script.read_bytes()))

    def test_changed_metadata_cannot_use_old_confirmation(self):
        registry.register(self.path, registry.register(self.path, None)["digest"])
        token = registry.inspect_registry(remove=True)["confirmation"]
        data = json.loads(self.target.read_bytes())
        data["scripts"][0]["purpose"] = "changed"
        self.target.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            registry.inspect_registry(remove=True, confirm=token)
        data["scripts"][0]["enabled"] = True
        self.target.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            registry.inspect_registry(remove=True, confirm=token)
        self.assertTrue(self.target.exists())

    def test_change_invalidates_consent(self):
        digest = registry.register(self.path, None)["digest"]
        self.script.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "摘要"):
            registry.register(self.path, digest)
        digest = registry.register(self.path, None)["digest"]
        doc = json.loads(self.path.read_text())
        doc["scripts"][0]["purpose"] = "changed"
        self.path.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, "摘要"):
            registry.register(self.path, digest)
        self.assertFalse(self.target.exists())

    def test_later_read_invalidates_prior_manifest_or_file(self):
        doc = json.loads(self.path.read_text())
        doc["scripts"].append(dict(doc["scripts"][0], id="user.last", file="last.sh"))
        self.path.write_text(json.dumps(doc))
        last = self.source / "last.sh"
        last.write_bytes(b"exit 92")
        read = registry.read_file
        for source in (self.path, self.script):
            with self.subTest(source=source.name):
                token = registry.register(self.path, None)["digest"]

                def change_on_last(path, *args, **kwargs):
                    data = read(path, *args, **kwargs)
                    if path == last:
                        tmp = source.with_suffix(".new")
                        tmp.write_bytes(source.read_bytes())
                        tmp.replace(source)
                    return data

                with patch.object(registry, "read_file", side_effect=change_on_last):
                    with self.assertRaisesRegex(ValueError, "变化"):
                        registry.register(self.path, token)
                self.assertFalse(self.target.exists())

    def test_read_rejects_changes_before_return(self):
        for change in ("replace", "edit", "permission", "link"):
            with self.subTest(change=change):
                source = self.source / change
                source.write_bytes(b"original")
                source.chmod(0o600)
                other = source.with_suffix(".other")
                original_fstat = os.fstat
                calls = 0

                def changed(fd):
                    nonlocal calls
                    calls += 1
                    if calls == 2:
                        if change == "replace":
                            other.write_bytes(b"original")
                            other.replace(source)
                        elif change == "edit":
                            source.write_bytes(b"modified")
                            os.utime(source, (1, 1))
                        elif change == "permission":
                            source.chmod(0o622)
                        else:
                            other.hardlink_to(source)
                    return original_fstat(fd)

                with patch.object(registry.os, "fstat", side_effect=changed):
                    with self.assertRaisesRegex(ValueError, "变化"):
                        registry.read_file(source, 8)
                self.assertTrue(source.exists())

    def test_changed_record_between_validation_and_unlink_is_preserved(self):
        registry.register(self.path, registry.register(self.path, None)["digest"])
        token = registry.inspect_registry(remove=True)["confirmation"]
        original = registry.digest

        def changed(data):
            self.target.write_bytes(b"new record")
            return original(data)

        with patch.object(registry, "digest", side_effect=changed), self.assertRaises(ValueError):
            registry.inspect_registry(remove=True, confirm=token)
        self.assertEqual(self.target.read_bytes(), b"new record")

    def test_reject_write_and_empty_or_oversize(self):
        for data in (b"", b"x" * (registry.SCRIPT_LIMIT + 1)):
            self.script.write_bytes(data)
            with self.assertRaises(ValueError):
                registry.register(self.path, None)
        self.script.write_bytes(b"pass")
        doc = json.loads(self.path.read_text())
        doc["scripts"][0]["permission"] = "write"
        self.path.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, "只读"):
            registry.register(self.path, None)

    def test_reject_permissions_and_aliases(self):
        for path in (self.source, self.path, self.script):
            mode = path.stat().st_mode
            path.chmod(mode | 0o020)
            with self.assertRaises(ValueError):
                registry.register(self.path, None)
            path.chmod(mode)
        alias = self.source.parent / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(ValueError):
            registry.register(alias / self.path.name, None)
        os.link(self.script, self.source / "other.py")
        with self.assertRaises(ValueError):
            registry.register(self.path, None)
        self.script.unlink()
        self.script.symlink_to(self.path)
        with self.assertRaises(ValueError):
            registry.register(self.path, None)

    def test_reject_registry_parent_link(self):
        self.target.parent.parent.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(ValueError):
            registry.register(self.path, registry.register(self.path, None)["digest"])
        self.assertFalse((self.source / "syst").exists())
