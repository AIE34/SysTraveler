from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from remedies import propose, inspect, INDEX
from treatment import boot_change, evaluate, execute


class BlindTests(unittest.TestCase):
    def setUp(self):
        self.files = {"etc/hosts": "127.0.1.1 rack-5\n",
                      "usr/lib/os-release": 'ID=ubuntu\nVERSION_CODENAME=noble\n'}
        self.root = dict(uuid="root", partuuid="p1", path="root", fs="ext4", protected=False)
        self.boot = dict(uuid="81cced31-177a-474b-8fc6-599c3ab32239", path="boot", fs="ext4", protected=False)
        self.fstab = b"UUID=root / ext4 defaults 0 1\nUUID=aeae1111-2222-4444-bbbb-eeeeaaaabbbb /boot ext4 defaults 0 2\n"
        self.apt = "URIs: broken-name\nSuites: noble-security\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"

    def test_disjoint_examples(self):
        for key, text, expect in [
            ("hostname", "node !!\n", "rack-5\n"),
            ("logs", "# comment\nrotate -5\n", "# comment\nrotate 4\n"),
            ("console", 'CHARMAP="no-such-encoding"\n', 'CHARMAP="UTF-8"\n'),
            ("keyboard", "XKBLAYOUT='bad layout'\n", "XKBLAYOUT='us'\n"),
            ("clock", "[Time]\nNTP=one.test invalid@host\n", "[Time]\nNTP=one.test\n"),
            ("updates", self.apt, self.apt.replace("broken-name", "https://security.ubuntu.com/ubuntu/"))]:
            with self.subTest(key=key):
                result = propose(key, text, self.files.get)
                self.assertEqual(result, expect)
                self.assertIs(propose(key, result, self.files.get), False)

    def test_no_false_positive(self):
        for key, text in [("hostname", "prod-01\n"), ("logs", "rotate -1\n"),
                          ("keyboard", 'XKBLAYOUT="us,de"\n'), ("console", 'CHARMAP="ISO-8859-1"'),
                          ("clock", "[Time]\nNTP=pool.ntp.org\n"),
                          ("updates", "URIs: file:/srv/packages\n")]:
            self.assertIs(propose(key, text, self.files.get), False)

    def test_ambiguous_fail_closed(self):
        for key, text in [("hostname", "a a\nb b"), ("clock", "NTP=bad@host\n"),
                          ("logs", "rotate bad\nrotate 10\n"), ("logs", "/tmp/log {\nrotate x\n}"),
                          ("updates", self.apt.replace("noble", "jammy")),
                          ("updates", self.apt.split("Signed-By")[0])]:
            self.assertIsNone(propose(key, text, self.files.get))
        self.assertIsNone(propose("updates", self.apt, {}.get))

    def test_multiple_faults(self):
        self.files.update({"etc/hostname": "wrong host", "etc/logrotate.conf": "rotate -99"})
        self.assertEqual({i["key"] for i in inspect(self.files.get)}, {"hostname", "logs"})

    def test_boot_requires_unique_kernel(self):
        rows = [self.root, self.boot]
        fix = lambda: boot_change(self.fstab, rows, self.root, lambda r: True)
        self.assertIn(self.boot["uuid"].encode(), fix())
        self.assertIsNone(boot_change(self.fstab, rows, self.root, lambda r: False))
        rows.append(dict(self.boot, path="other", uuid="other"))
        self.assertIsNone(fix())

    def test_transaction(self):
        with (tempfile.TemporaryDirectory() as tmp, patch("repair.private_file", side_effect=lambda p: p),
              patch("treatment.private_file", side_effect=lambda p: p),
              patch("treatment.sync_directory"), patch("treatment.atomic") as write):
            path = Path(tmp)
            (path / "etc").mkdir()
            file = path / "etc/logrotate.conf"
            file.write_bytes(b"rotate -42\n")
            item = evaluate(INDEX["logs"], path, [], self.root, None)
            def apply(approved):
                return execute(path, item, [], self.root, lambda rw: nullcontext(path), None,
                               lambda p: approved, lambda: None)
            self.assertFalse(apply(False))
            file.write_bytes(b"rotate 6\n")
            with self.assertRaises(ValueError):
                apply(True)
            write.assert_not_called()
            file.write_bytes(item.before)
            write.side_effect = lambda p, a, b: p.write_bytes(b)
            self.assertTrue(apply(True))
            self.assertEqual(file.read_bytes(), b"rotate 4\n")
            self.assertEqual(next(path.glob("*.before")).read_bytes(), item.before)
            self.assertIn("repair-verified", (path / "audit.jsonl").read_text())
