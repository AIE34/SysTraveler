import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import diagnose
from bootfiles import boot_device
from history import journal_history, read_journal
from observe import sample
from skills import REGISTRY
from skills.boot import inspect
from unitfiles import static_unit, validate


class DiagnosisTests(unittest.TestCase):
    def boot(self, text, files):
        return inspect(dict(artifacts=dict(source="lab", config="grub.cfg", text=text,
                                           files=files, root=dict(uuid="abc"))))

    def test_boot_pair(self):
        conf = "linux /boot/vmlinuz root=UUID=ABC\ninitrd /boot/initrd.img"
        files = {"vmlinuz": 100, "initrd.img": 200}
        self.assertEqual(self.boot(conf, files).status, "clear")
        self.assertEqual(self.boot(conf.replace("ABC", "def"), files).status, "risk")
        self.assertEqual(self.boot(conf, {"vmlinuz": 100}).status, "risk")
        self.assertEqual(self.boot(conf.replace("vmlinuz", "$kernel"), files).status, "unknown")

    def test_protected_boot(self):
        root = dict(path="/dev/a1", disk="/dev/a")
        for disk in (dict(protected=True), dict(disk="/dev/b"), dict(mounts=["/mnt"])):
            other = dict(root, path="/dev/a2", protected=False, mounts=[])
            other.update(disk)
            with self.assertRaises(ValueError):
                boot_device(root, [other], [dict(mount="/boot", status="clear", matches=["/dev/a2"])])

    def test_unsafe_unit(self):
        for name in ("../../x.service", "-a.service", "a*.service", "x.service\ncat", "", 123):
            with self.assertRaises(ValueError):
                validate(name)

    def test_static_unit(self):
        source = "[Unit]\nRequires=old.service\nRequires=\nRequires=new.service\n[Service]\nEnvironment=secret"
        item = static_unit("demo.service", lambda _: source, [])
        self.assertEqual(item["links"]["Requires"], ["new.service"])
        self.assertNotIn("secret", json.dumps(item))
        self.assertEqual(item["runtime"], "unknown")

    @patch("diagnose.journal", return_value={"signals": {}})
    @patch("diagnose.properties", return_value={"Requires": "db.service other.service"})
    def test_failed_dependency(self, *_):
        item = diagnose.unit_report("app.service", ["db.service"])
        self.assertEqual(item["failed_dependencies"], ["db.service"])

    @patch("diagnose.time.sleep")
    @patch("diagnose.run_probe")
    @patch("diagnose.pid_snapshot", side_effect=[{"start": 1}, {"start": 2}])
    def test_pid_reused(self, *_):
        with self.assertRaises(ValueError):
            diagnose.process_report(2)

    def test_invalid_machine_id(self):
        with self.assertRaises(ValueError):
            journal_history({"device": True}, lambda _: "../log")

    def test_invalid_journal(self):
        with self.assertRaises(ValueError):
            read_journal(b"not a journal")

    @patch("history.tempfile.TemporaryDirectory")
    @patch("history.Path.write_bytes")
    @patch("history.subprocess.run")
    def test_journal_summary(self, run, write, tmp):
        tmp.return_value.__enter__.return_value = "."
        run.return_value = Mock(returncode=0, stdout=b'{"MESSAGE":"Permission denied: secret","_SYSTEMD_UNIT":"demo.service"}\n')
        result = read_journal(b"LPKSHHRH")
        self.assertEqual(result[0]["device"], "demo.service")
        self.assertNotIn("secret", str(result))
        run.return_value = Mock(returncode=1, stderr=b"Protocol not supported")
        with self.assertRaises(ValueError):
            read_journal(b"LPKSHHRH")

    def test_vm_delta_and_reset(self):
        prev = dict(total=100, idle=50, vm={"oom_kill": 1, "pswpin": 30})
        curr = dict(total=200, idle=75, available=50, ram=100, vm={"oom_kill": 2, "pswpin": 0})
        row = sample(prev, curr)
        self.assertNotIn("pswpin", row)
        self.assertEqual(REGISTRY.run("live", samples=[row], signals=[])[0]["status"], "risk")
