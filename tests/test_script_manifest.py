"""临时清单与不可执行样本。"""
import io
import os
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import script_manifest as scripts


class ScriptManifestTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "脚本.json"
        self.row = scripts.EXAMPLE["scripts"][0]
        self.script = self.folder / self.row["file"]

    def write(self, *rows):
        self.path.write_text(json.dumps(dict(schema=scripts.SCHEMA, scripts=rows)), encoding="utf-8")

    def test_preview_never_loads_script(self):
        self.write(dict(self.row, permission="write"))
        for data, state in [(None, "missing"), (b"", "empty"), (b"raise Exception()", "present")]:
            if data is not None:
                self.script.write_bytes(data)
            with patch.object(os, "open", wraps=os.open) as opened, patch.object(Path, "open", side_effect=AssertionError):
                report = scripts.preview(self.path)
                opened.assert_called_once()
                self.assertEqual(opened.call_args.args[0], self.path)
            self.assertEqual(report["scripts"][0]["state"], state)
            self.assertFalse(report["authorized"])
            self.assertTrue(report["read_only"])
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(scripts.main(["preview", str(self.path)]), 0)
        self.assertIn("请求写入", output.getvalue())
        self.assertIn("已禁用", output.getvalue())

    def test_handle_clock_is_compared_only_with_handle_clock(self):
        from types import SimpleNamespace
        self.write(self.row, self.row)
        info = self.path.lstat()
        fields = {key: getattr(info, key) for key in
                  ("st_ino", "st_dev", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
        fields["st_ctime_ns"] += 100
        handle = SimpleNamespace(**fields)
        with patch.object(os, "fstat", return_value=handle), self.assertRaisesRegex(ValueError, "重复"):
            scripts.preview(self.path)
        changed = SimpleNamespace(**dict(fields, st_mtime_ns=fields["st_mtime_ns"] + 1))
        with patch.object(os, "fstat", side_effect=[handle, changed]), self.assertRaisesRegex(ValueError, "变化"):
            scripts.preview(self.path)

    def test_replaced_manifest_is_not_previewed(self):
        self.write(self.row)
        replacement = self.folder / "replacement.json"
        replacement.write_bytes(self.path.read_bytes())
        original = os.open

        def changed(path, flags):
            replacement.replace(path)
            return original(path, flags)

        with patch.object(os, "open", side_effect=changed), self.assertRaisesRegex(ValueError, "变化"):
            scripts.preview(self.path)

    def test_reject_unsafe_entries_and_duplicates(self):
        for name in ("../test.sh", "/test.sh", r"..\test.ps1", "con.py", "a:b.py", "a.py.exe"):
            self.write(dict(self.row, file=name))
            with self.assertRaises(ValueError):
                scripts.preview(self.path)
        for change in [dict(enabled=0), dict(enabled=True), dict(purpose="a\nb"),
                       dict(command="run"), dict(id="builtin"), dict(permission="admin")]:
            self.write(dict(self.row, **change))
            with self.assertRaises(ValueError):
                scripts.preview(self.path)
        for change in [dict(file="other.sh"), dict(id="user.other", file="CHECK_BOOT.PY")]:
            self.write(self.row, dict(self.row, **change))
            with self.assertRaisesRegex(ValueError, "重复"):
                scripts.preview(self.path)

    def test_template_exclusive_and_bounds(self):
        args = ["template", str(self.path)]
        with patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(scripts.main(args), 0)
            self.assertEqual(scripts.main(args), 1)
        self.assertEqual(scripts.preview(self.path)["scripts"][0]["state"], "missing")
        self.path.write_bytes(b" " * (scripts.LIMIT + 1))
        with self.assertRaises(ValueError):
            scripts.preview(self.path)

    def test_rule_template_is_portable_disabled_and_exclusive(self):
        from script_checks import conditions
        for system in ("linux", "windows", "macos", "linux-logs"):
            folder = self.folder / ("目录 " + system)
            args = ["template", str(folder), "--rule", system, "--json"]
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(scripts.main(args), 0)
                report = json.loads(out.getvalue())
            self.assertFalse(report["authorized"] or report["enabled"] or report["registered"])
            self.assertEqual(sorted(p.name for p in folder.iterdir()), ["boot.syst", "scripts.json"])
            row, = scripts.preview(folder / report["manifest"])["scripts"]
            self.assertEqual(row["state"], "present")
            self.assertIs(row["enabled"], False)
            self.assertEqual(row["permission"], "read")
            self.assertEqual(row["file"], report["rule"])
            rule = folder / row["file"]
            self.assertEqual(conditions(rule.read_bytes())[0], system)
            rule.write_bytes(b"personal changes")
            with patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(scripts.main(args), 1)
            self.assertEqual(rule.read_bytes(), b"personal changes")

    def test_derive_selected_fields_only(self):
        import boot_inventory
        from script_checks import conditions
        base = self.folder.resolve()
        for system, files, field in (
                ("windows", ("Windows/System32/ntoskrnl.exe", "Windows/System32/winload.efi"), "kernel"),
                ("macos", ("System/Library/CoreServices/SystemVersion.plist", "sbin/launchd"), "launchd")):
            target = base / ("private-" + system)
            for name in files:
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"sample")
            report = boot_inventory.inspect_root(target)
            report["note"] = "PRIVATE"
            source = base / "report.json"
            source.write_bytes(json.dumps(report).encode())
            folder = base / ("new " + system)
            args = ["derive", "--report", str(source), "--json"]
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(scripts.main(args), 0)
                preview = json.loads(out.getvalue())
                self.assertEqual(preview["fields"][field], "present")
                self.assertTrue(preview["read_only"])
                self.assertNotIn("PRIVATE", out.getvalue())
            self.assertFalse(folder.exists())
            with patch("sys.stderr", new_callable=io.StringIO):
                for keys in (["--field", "note"], ["--field", field, "--field", field]):
                    self.assertEqual(scripts.main(["derive", str(folder), *args[1:], *keys]), 1)
                    self.assertFalse(folder.exists())
            create = ["derive", str(folder), *args[1:], "--field", field]
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(scripts.main(create), 0)
                result = json.loads(out.getvalue())
            self.assertFalse(result["registered"] or result["enabled"] or result["authorized"])
            self.assertFalse(result["read_only"])
            rule = folder / "boot.syst"
            self.assertEqual(conditions(rule.read_bytes()), (system, {field: "present"}))
            row, = scripts.preview(folder / "scripts.json")["scripts"]
            self.assertFalse(row["enabled"])
            self.assertEqual(row["permission"], "read")
            self.assertNotIn("PRIVATE", str(row))
            rule.write_bytes(b"personal")
            with patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(scripts.main(create), 1)
            self.assertEqual(rule.read_bytes(), b"personal")

    def test_link_rejected(self):
        self.write(self.row)
        try:
            self.script.symlink_to(self.path)
        except OSError as error:
            self.skipTest(str(error))
        with self.assertRaises(ValueError):
            scripts.preview(self.path)
