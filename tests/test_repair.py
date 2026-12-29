import io
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import repair


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.old = b"00000000-1111-2222-3333-444444444444"
        self.data = (b"# keep\nLABEL=root / ext4 defaults 0 1\n  UUID=" + self.old +
                     b"\t/boot ext4 defaults 0 2 # keep\n")
        self.root = dict(path="p1", fs="ext4", label="root", uuid="root", protected=False)
        self.boot = dict(path="p2", fs="ext4", label="BOOT", uuid=self.uid, protected=False)
        self.rows = [self.root, self.boot]

    def test_only_reference_changes(self):
        changed, selected = repair.plan(self.data, self.rows, self.root, self.uid)
        self.assertEqual(selected, self.boot)
        self.assertEqual(changed, self.data.replace(self.old, self.uid.encode()))
        self.assertEqual(repair.diagnose(changed, self.rows, self.root).status, "clear")
        with self.assertRaises(ValueError):
            repair.plan(changed, self.rows, self.root, self.uid)

    def test_guard_optional_duplicate_and_missing_root(self):
        for data in (self.data.replace(b"defaults", b"nofail"),
                     self.data.replace(b"defaults", b"noauto"),
                     self.data + self.data, self.data.replace(b"LABEL=root", b"LABEL=bad"),
                     self.data.replace(b"/boot ", b"/data "), self.data.replace(b"ext4", b"xfs"),
                     self.data + b"LABEL=BOOT /other ext4 defaults 0 2\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                repair.plan(data, self.rows, self.root, self.uid)

    def test_simple_declines_by_default(self):
        with (patch.object(repair, "layout", return_value=(None, self.rows, self.root)),
              patch.object(repair, "read_config", return_value=self.data),
              patch.object(repair, "check_kernel"), patch.object(repair, "audit"),
              patch.object(repair, "run") as run, patch("builtins.input", return_value=""),
              patch("sys.stdout", new_callable=io.StringIO) as out):
            repair.simple_case(Path("demo"))
            run.assert_not_called()
            self.assertIn("[2] 不修复", out.getvalue())
            self.assertNotIn("UUID", out.getvalue())

    def test_simple_ambiguous_never_offers_write(self):
        rows = self.rows + [dict(self.boot, uuid="11111111-2222-3333-4444-555555555555", path="p3")]
        with (patch.object(repair, "layout", return_value=(None, rows, self.root)),
              patch.object(repair, "read_config", return_value=self.data),
              patch("builtins.input") as ask, patch("sys.stdout")):
            repair.simple_case(Path("demo"))
            ask.assert_not_called()

    def test_simple_rechecks_and_boots(self):
        fixed = self.data.replace(self.old, self.uid.encode())
        with (patch.object(repair, "layout", return_value=(None, self.rows, self.root)),
              patch.object(repair, "read_config", side_effect=[self.data, fixed]),
              patch.object(repair, "check_kernel"), patch.object(repair, "audit"),
              patch.object(repair, "run") as run, patch.object(repair, "boot", return_value=True) as boot,
              patch("builtins.input", return_value="1"), patch("sys.stdout", new_callable=io.StringIO) as out):
            repair.simple_case(Path("demo"))
            self.assertFalse(run.call_args.args[0].rollback)
            self.assertEqual(run.call_args.kwargs["expected"][-1], self.data)
            boot.assert_called_once_with(None, self.uid, quiet=True)
            self.assertIn("已能正常启动", out.getvalue())

    def test_choose_matching_copy_only(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ("demo", "other"):
                directory = base / name
                directory.mkdir()
                (directory / "root.uuid").write_text(name + "-root")
                (directory / "disk.raw").touch()
            with (patch.object(repair, "CASES", base),
                  patch.object(repair, "case_path", side_effect=lambda name: base/name),
                  patch.object(repair, "private_file", side_effect=lambda path: path),
                  patch("builtins.input", return_value="1"),
                  patch("sys.stdout", new_callable=io.StringIO) as output):
                self.assertEqual(repair.choose_case("demo-root"), ("demo", "demo-root"))
                self.assertNotIn("other", output.getvalue())
                self.assertIsNone(repair.choose_case("missing"))

    def test_case_list_cannot_inject(self):
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            repair.main(["--choose", "--demo"])

    def test_case_must_match_source(self):
        args = repair.argparse.Namespace(demo=False, source_uuid="wrong")
        with patch.object(repair, "layout", return_value=(None, self.rows, self.root)), \
                patch.object(repair, "read_config") as read, self.assertRaises(ValueError):
            repair.case_menu(args, Path("demo"))
        read.assert_not_called()

    def test_injection_reserved_for_demo(self):
        args = repair.argparse.Namespace(demo=True)
        with self.assertRaises(ValueError):
            repair.case_menu(args, Path("normal"))

    def test_menu_rechecks_after_repair(self):
        args = repair.argparse.Namespace(demo=False, source_uuid="root", case="lab")
        repaired = self.data.replace(self.old, self.uid.encode())
        with (
            patch.object(repair, "layout", return_value=(None, self.rows, self.root)),
            patch.object(repair, "read_config", side_effect=[self.data, repaired, repaired]),
            patch.object(repair, "check_kernel"), patch.object(repair, "audit"),
            patch.object(repair, "boot", return_value=True) as verify,
            patch.object(repair, "run") as run,
            patch("builtins.input", side_effect=["3", "1", "0"]),
            patch("sys.stdout", new_callable=io.StringIO) as output
        ):
            repair.case_menu(args, Path("lab"))
            self.assertEqual(run.call_args.args[0].uuid, self.uid)
            self.assertIn("挂载引用均匹配", output.getvalue())
            self.assertIn("（推荐）", output.getvalue())
            verify.assert_called_once_with(None, self.uid, quiet=False)

    def test_menu_no_injection_from_source(self):
        args = repair.argparse.Namespace(demo=False, source_uuid="root", case="demo")
        with (
            patch.object(repair, "layout", return_value=(None, self.rows, self.root)),
            patch.object(repair, "read_config", return_value=self.data),
            patch.object(repair, "check_kernel"),
            patch.object(repair, "run") as run,
            patch("builtins.input", side_effect=["5", "0"]),
            patch("sys.stdout")
        ):
            repair.case_menu(args, Path("demo"))
            run.assert_not_called()

    def test_ext4_candidate_must_be_on_same_disk_and_unique(self):
        root = dict(self.root, disk="/dev/sda", device="8:1")
        boot = dict(self.boot, disk="/dev/sda", device="8:2")
        self.assertEqual(repair.candidate_rows(self.data, [root, boot], root), [boot])
        for bad in (dict(boot, disk="/dev/sdb"), dict(boot, protected=True), dict(boot, mounts=["/boot"])):
            with self.assertRaises(ValueError):
                repair.plan(self.data, [root, bad], root, self.uid)
        alias = dict(boot, path="p3", device="8:3", uuid=self.uid.upper())
        self.assertFalse(repair.candidate_rows(self.data, [root, boot, alias], root))

    def test_wrong_candidate(self):
        for uid, rows in (("root", self.rows), ("missing", self.rows),
                          (self.uid, self.rows + [dict(self.boot, path="p3")]),
                          (self.uid, [self.root, dict(self.boot, fs="xfs")])):
            with self.assertRaises(ValueError):
                repair.plan(self.data, rows, self.root, uid)

    def test_paths(self):
        for case in ("..", "/dev/sda", "../x", "x/y", "x\\y", ""):
            with self.assertRaises(ValueError):
                repair.case_path(case)

    def test_atomic_rechecks_immediately_before_replace(self):
        for change in ("edit", "replace", "hardlink", "staging"):
            with self.subTest(change=change), TemporaryDirectory() as tmp:
                file = Path(tmp) / "fstab"
                file.write_bytes(self.data)
                other = file.with_name("other")

                def concurrent_change(source, staged):
                    if change == "edit":
                        source.write_bytes(b"X" + self.data[1:])
                    elif change == "replace":
                        other.write_bytes(self.data)
                        other.replace(source)
                    elif change == "hardlink":
                        other.hardlink_to(source)
                    else:
                        Path(staged).write_bytes(b"garbage")

                with (patch.object(repair.os, "fchown", create=True),
                      patch.object(repair.shutil, "copystat", side_effect=concurrent_change),
                      patch.object(repair, "sync_directory") as sync,
                      self.assertRaises(ValueError)):
                    repair.atomic(file, self.data, b"changed")
                sync.assert_not_called()
                self.assertEqual(file.read_bytes(), b"X" + self.data[1:] if change == "edit" else self.data)
                self.assertEqual(set(Path(tmp).iterdir()), {file, other} if change == "hardlink" else {file})

    def test_stale_file(self):
        with TemporaryDirectory() as tmp:
            file = Path(tmp) / "fstab"
            file.write_bytes(b"new")
            with self.assertRaises(ValueError):
                repair.atomic(file, self.data, b"overwrite")
            self.assertEqual(file.read_bytes(), b"new")

    @patch("repair.sync_directory")
    def test_backup_conflict(self, sync):
        with TemporaryDirectory() as tmp, patch.object(repair, "private_file", lambda p: p):
            directory = Path(tmp)
            path = repair.backup(directory, self.data, b"new")
            with self.assertRaises(ValueError):
                repair.backup(directory, b"unrelated", b"new")
            self.assertEqual(path.read_bytes(), self.data)
            sync.assert_called_once_with(directory)

    def test_apply_needs_action(self):
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            repair.main(["--case", "demo", "--apply"])
