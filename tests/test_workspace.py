from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import workspace as w


class Publish(unittest.TestCase):
    def run_case(self, *, cancel=False, stale=False):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            disk = work / "disk.raw"
            disk.write_bytes(b"new" * 500000)
            target = work / "target"
            original = b"old" * 500000
            target.write_bytes(original)
            before = w.fingerprint(target)
            (work / "source.sha256").write_text(before)
            if stale:
                target.write_bytes(b"alt" * 500000)
            initial = target.read_bytes()
            row = dict(disk="/test", device="lab")
            size = len(initial)
            with (target.open("r+b") as f,
                  patch.object(w.lab, "inspect_target", return_value=(row, None, [])),
                  patch.object(w.simulation, "open_target", return_value=nullcontext((f.fileno(), size))),
                  patch.object(w, "private_file", side_effect=lambda p: p),
                  patch.object(w, "sync_directory"),
                  patch.object(w, "scan", return_value=dict(
                      risks=[], sources=["etc/fstab"], mount_checks=[
                          dict(mount=m, status="clear") for m in ("/", "/boot")])),
                  patch("sys.stdout"),
                  patch("builtins.input", side_effect=["1", "0" if cancel else "覆盖 /test"])):
                if stale:
                    with self.assertRaises(ValueError):
                        w.publish(work, dict(size=size), "", disk, [], {})
                else:
                    w.publish(work, dict(size=size), "", disk, [], {})
                    self.assertEqual((work / ("original-" + before + ".raw")).read_bytes(), original)
            self.assertEqual(target.read_bytes(), initial if stale or cancel else disk.read_bytes())

    def test_publish(self):
        self.run_case()

    def test_cancel_keeps_original(self):
        self.run_case(cancel=True)

    def test_source_changed(self):
        self.run_case(stale=True)


class SourceAndSession(unittest.TestCase):
    def test_source_difference_warns_without_replacing(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            marker = work / "source.config"
            marker.write_text("previous")
            with (patch.object(w.lab, "partition", return_value=nullcontext(work)),
                  patch.object(w, "config_signature", return_value="changed"),
                  patch.object(w, "private_file", side_effect=lambda p: p),
                  patch("builtins.input") as ask, patch("sys.stdout")):
                w.warn_difference(work, {})
                ask.assert_not_called()
                self.assertEqual(marker.read_text(), "previous")

    def test_starts_before_input_and_restarts_after_injection(self):
        events = []
        from unittest.mock import Mock
        def start(context):
            events.append("start")
            live = Mock(latest="sample", issues=())
            live.close.side_effect = lambda: events.append("close")
            return live
        keys = iter(["1", "1", "3", "0"])
        def answer(prompt):
            key = next(keys)
            events.append(key)
            return key
        with (patch.object(w, "layout", return_value=(None, [], {})),
              patch("maintenance.simulated", return_value=False),
              patch("simulation.Background", side_effect=start),
              patch.object(w.REGISTRY, "invoke", side_effect=lambda *a, **kw: events.append(a[0])),
              patch("builtins.input", side_effect=answer), patch("sys.stdout")):
            w.workspace_menu(None, {"disk":"test"}, {}, "token", None)
        self.assertEqual(events, ["start", "1", "1", "3", "close", "experiment.inject",
                                  "start", "0", "close"])

    def test_cache_only_reuses_unchanged_backup(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as folder:
            raw = Path(folder)/"disk.raw"
            raw.write_bytes(b"content")
            with (patch.object(w.lab, "LAB", Path(folder)),
                  patch.object(w.lab, "private_file", side_effect=lambda p: p),
                  patch.object(w.lab, "stamp", side_effect=[(1,), (1,), (1,), (2,)]),
                  patch.object(w.lab, "fingerprint", side_effect=["ok", "bad"]) as digest,
                  patch.object(Path, "stat", return_value=Mock(st_mode=0o400)),
                  patch.object(Path, "read_text", side_effect=["boot", FileNotFoundError(),
                      "boot", '["boot","ok",1]', "boot", '["boot","ok",1]'])):
                w.lab.verify_image(raw, "ok", True)
                w.lab.verify_image(raw, "ok", True)
                self.assertEqual(digest.call_count, 1)
                with self.assertRaises(ValueError):
                    w.lab.verify_image(raw, "ok", True)

    def test_cycle_demo_inject_and_remove_roundtrip(self):
        from service_context import role
        from unitfiles import static_unit
        self.assertEqual(role("containerd.service"), "容器")
        self.assertEqual(role("dropbear.service"), "远程登录")
        self.assertEqual(role("sddm.service"), "图形登录")
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder) / "work"
            guest = Path(folder) / "guest"
            work.mkdir()
            (guest / "etc/systemd/system").mkdir(parents=True)
            (guest / "var/log").mkdir(parents=True)
            original_log = b"Jan 01 00:00:01 host kernel: boot ok\n"
            (guest / "var/log/syslog").write_bytes(original_log)
            with (patch.object(w, "mounted", return_value=nullcontext(guest)),
                  patch.object(w, "private_file", side_effect=lambda p: p),
                  patch.object(w, "atomic", side_effect=lambda f, old, new: f.write_bytes(new)),
                  patch.object(w, "scan"),
                  patch("builtins.input", return_value="1"),
                  patch("sys.stdout")):
                w.inject_cycle(work, Path("d"), [], {"path": "r"})
                for name in w.CYCLE_UNITS:
                    self.assertTrue((guest / "etc/systemd/system" / name).is_file())
                # 确认静态依赖解析能从 portal 展开三条分支并识别远程登录环
                reader = lambda u: static_unit(u, lambda rel: (guest / rel).read_text(encoding="utf8") if (guest / rel).is_file() else None, [])
                self.assertEqual(reader("portal.service")["links"]["Requires"],
                                 ["containerd.service", "dropbear.service", "sddm.service"])
                self.assertEqual(reader("syst-dep-s2.service")["links"]["After"], ["dropbear.service"])
                self.assertIn(w.CYCLE_LOG_LINE.encode(), (guest / "var/log/syslog").read_bytes())
                # 再次调用自动走移除，日志逐字节恢复，单元文件全部清理
                w.inject_cycle(work, Path("d"), [], {"path": "r"})
                self.assertEqual((guest / "var/log/syslog").read_bytes(), original_log)
                for name in w.CYCLE_UNITS:
                    self.assertFalse((guest / "etc/systemd/system" / name).exists())
                self.assertFalse((work / w.CYCLE_MARKER).exists())

    def test_workspace_menu_console_restarts_sampler(self):
        from unittest.mock import Mock
        events = []
        def start(context):
            events.append("start")
            live = Mock(latest="sample", issues=())
            live.close.side_effect = lambda: events.append("close")
            return live
        with (patch.object(w, "layout", return_value=(Path("d"), [], {})),
              patch("maintenance.simulated", return_value=False),
              patch("simulation.Background", side_effect=start),
              patch("simulation.console", side_effect=lambda **kw: events.append("console")),
              patch("builtins.input", side_effect=["13", "0"]),
              patch("sys.stdout")):
            w.workspace_menu(None, {"disk": "test"}, {}, "token", None)
        self.assertEqual(events, ["start", "close", "console", "start", "close"])
