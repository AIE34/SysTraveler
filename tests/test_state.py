import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from observe import RollingSampler, observe, pressure, sample, summarize
from offline import apply_skills, assess, filesystem
from service import response


class StateTests(unittest.TestCase):
    def test_cpu_split(self):
        old = dict(total=100, idle=25, wait=0, steal=0)
        new = dict(total=200, idle=65, wait=10, steal=5, available=25, ram=100,
                   load1=1, swap_used_mib=0)
        row = sample(old, new)
        self.assertEqual((row["cpu_pct"], row["memory_pct"], row["iowait_pct"]), (45, 75, 10))

    def test_invalid_interval(self):
        for pair in [(0, 0), (5, 8), (11, 5), (4000, 10)]:
            with self.assertRaises(ValueError):
                observe(*pair)

    def test_counter_reset(self):
        with self.assertRaises(ValueError):
            sample(dict(total=1, idle=0), dict(total=1, idle=0))

    def test_peak_and_sustained(self):
        rows = [dict(elapsed_s=i*5, cpu_pct=95, memory_pct=95 if i == 1 else 60)
                for i in range(1, 8)]
        self.assertEqual([s["kind"] for s in pressure(rows)], ["持续偏高", "高值样本"])
        self.assertEqual(summarize(rows)["memory_pct"]["delta"], -35)

    def test_directory_never_samples_rescue(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "var/log/syslog"
            log.parent.mkdir(parents=True)
            log.write_text("2026-12-17T12:00:00Z kernel: Out of memory: Killed process 1\n"
                           "2026-12-17T12:01:00Z kernel: I/O error, dev fd0, sector 0\n")
            row = dict(selectable=True, path=tmp, os={"id": "ubuntu", "name": "Ubuntu"})
            data = assess(row, [])
            self.assertIsNone(data["live_metrics"])
            self.assertEqual(data["boot"], "unknown")
            self.assertEqual(data["history"][1]["device"], "fd0")
            self.assertTrue(data["gaps"])

    def test_mounts(self):
        report = dict(risks=[], gaps=[], mount_checks=[], target="/dev/a")
        apply_skills("LABEL=base / ext4 defaults\nUUID=no /data ext4 defaults\n"
               "UUID=optional /tmp ext4 nofail", [dict(label="base", path="/dev/a", protected=False)], report)
        self.assertEqual(len(report["risks"]), 1)
        self.assertEqual(len(report["gaps"]), 1)
        self.assertEqual(report["mount_checks"][0]["matches"], ["/dev/a"])

    def test_metadata(self):
        report = dict(filesystem={}, risks=[], gaps=[])
        filesystem("Filesystem state: clean\nBlock count: 100\nFree blocks: 2\n"
                   "Inode count: 100\nFree inodes: 10\n", report)
        self.assertEqual(len(report["risks"]), 1)
        self.assertEqual(report["filesystem"]["free_blocks_pct"], 2)

    def test_untrusted_request(self):
        with patch("offline.debug_read") as reader:
            for obj in ({"path": "/etc"}, {"device": "8:0", "selectable": True}, []):
                self.assertIn("error", response(json.dumps(obj).encode(), []))
            reader.assert_not_called()


spec = importlib.util.spec_from_file_location("cli", Path(sys.path[0]) / "__main__.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.root = dict(path="/dev/a1", disk="/dev/a", device="8:1", type="part", status="protected",
                         mounts=["/"], selectable=False, protected=True, os={"id": "linux"},
                         uuid="abc", partuuid="xyz", fs="ext4", number=2)
        self.other = dict(self.root, mounts=[], selectable=True, protected=False, path="/dev/b1")

    def test_same_release_different_instance(self):
        self.assertEqual(cli.mode_for(self.root), "live")
        self.assertEqual(cli.mode_for(self.other), "offline")
        self.assertIsNone(cli.mode_for(dict(self.other, mounts=["/mnt"])))
        self.assertIsNone(cli.mode_for(dict(self.other, os=None)))

    def test_whole_disk_resolution(self):
        disk = dict(path="/dev/a", number=1, systems=[{"root": "/dev/a1"}])
        report = dict(devices=[disk, self.root], locations=[])
        self.assertIs(cli.system_root(disk, report), self.root)
        disk["systems"].append({"root": "/dev/a2"})
        self.assertIs(cli.system_root(disk, report), disk)

    def test_live_does_not_unlock_protected_disk(self):
        with patch.object(cli, "client_devices", return_value=[self.root]):
            self.assertIs(cli.lock_target(self.root), self.root)
            with self.assertRaises(ValueError):
                cli.confirm(self.root)
            with self.assertRaises(ValueError):
                cli.lock_target(dict(self.root, uuid="changed"))

    def test_first_screen_only_selects(self):
        with (
            patch.object(cli, "local_host"),
            patch.object(cli, "show_host_page"),
            patch.object(cli, "scan"),
            patch.object(cli, "show_disks"),
            patch("builtins.input", return_value="q"),
            patch("sys.stdout", new_callable=io.StringIO) as out
        ):
            cli.interactive(None)
            self.assertIn("选择系统盘", out.getvalue())
            self.assertNotIn("采样", out.getvalue())
            self.assertNotIn("评估", out.getvalue())

    def test_offline_rechecks_on_every_view(self):
        with (
            patch("simulation.reason", return_value="locked"),
            patch.object(cli, "confirm", return_value=self.other),
            patch.object(cli, "read_offline") as read,
            patch.object(cli, "offline_report") as show,
            patch("builtins.input", side_effect=["1", "3", "2", "1", "", "0", "0"]),
            patch("sys.stdout", io.StringIO())
        ):
            self.assertEqual(cli.detection(self.other), "0")
            self.assertEqual(read.call_count, 3)
            self.assertEqual(show.call_count, 3)

    def test_mode_labels(self):
        self.assertEqual(cli.modes(self.root)["1"][1:], (True, ""))
        self.assertEqual(cli.modes(self.root)["2"][1:], (False, ""))
        self.assertTrue(cli.modes(self.other)["1"][2])
        self.assertEqual(cli.modes(self.other)["2"][1:], (True, ""))
        self.assertTrue(cli.modes(self.root)["3"][2])

    def test_current_static_only_reads_directory(self):
        with (
            patch.object(cli, "client_devices", return_value=[self.root]),
            patch("offline.debug_read") as raw,
            patch("offline.directory_text", side_effect=lambda root, name:
                  "UUID=abc / ext4 defaults 0 1" if name == "etc/fstab" else None) as read
        ):
            report = cli.latest_static(self.root)
            self.assertEqual(report["mode"], "local_static")
            self.assertFalse(report["risks"])
            self.assertEqual(read.call_args_list[0].args, (Path("/"), "etc/fstab"))
            raw.assert_not_called()

    def test_immediate_check_before_sample(self):
        result = {"samples": [], "warning": "", "skills": []}
        fault = dict(status="risk", summary="demo.service failed", next_check="查看日志")
        with (
            patch.object(cli.sys, "platform", "linux"),
            patch.object(cli, "client_devices", return_value=result),
            patch.object(cli, "check", return_value={"skills": [fault]}),
            patch.object(cli, "deeper") as probe,
            patch("builtins.input", side_effect=["2", "q"]),
            patch("sys.stdout", new_callable=io.StringIO) as output
        ):
            cli.results(self.root, "1")
            text = output.getvalue()
            self.assertLess(text.index("demo.service failed"), text.index("趋势采样"))
            self.assertNotIn("首末差", text)
            probe.assert_called_once_with(self.root, "1")

    def test_offline_return_refreshes_original(self):
        report = dict(mode="offline", target="/dev/b1", os="Ubuntu", history=[],
                      risks=["fstab 第 2 行"], assessment="发现静态风险")
        with (
            patch.object(cli.sys, "platform", "linux"),
            patch.object(cli, "latest_static", return_value=report) as read,
            patch.object(cli, "open_case") as enter,
            patch("builtins.input", side_effect=["3", "0"]),
            patch("sys.stdout", new_callable=io.StringIO) as output
        ):
            cli.results(self.other, "2")
            self.assertEqual(read.call_count, 2)
            self.assertEqual(output.getvalue().count("fstab 第 2 行"), 2)
            enter.assert_called_once_with(self.other)

    def test_preflight_refresh_denial_and_back(self):
        import profiles
        from preferences import DEFAULT
        cloud_cfg = dict(DEFAULT, ai_enabled=True, ai_deploy="cloud", llm_key="k", key="k")
        ready = ([], dict.fromkeys(profiles.LABELS, ""), "cloud")
        with (patch("preferences.load", return_value=cloud_cfg),
              patch("preferences.configure") as configure,
              patch("profiles.inspect", return_value=ready),
              patch.object(cli, "local_host", return_value={}),
              patch("profiles.verify", return_value=True) as verify,
              patch.object(cli, "expert_menu", return_value="back") as expert,
              patch.object(cli, "user_mode", return_value="q") as user,
              patch("builtins.input", side_effect=["3", "2", "0", "2", "2", "2", "1", "1", "1"]),
              patch("sys.stdout")):
            self.assertEqual(cli.start_menu(None), 0)
            configure.assert_called_once()
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(expert.call_count, 2)
            user.assert_called_once()
            self.assertIsNone(profiles.active)

    def test_start_modes(self):
        from preferences import DEFAULT
        with (patch("preferences.load", return_value=dict(DEFAULT, ai_enabled=False)),
              patch.object(cli, "expert_menu", return_value="back") as expert,
              patch.object(cli, "user_mode", return_value="q") as simple,
              patch("builtins.input", side_effect=["2", "1"]), patch("sys.stdout")):
            self.assertEqual(cli.start_menu(None), 0)
            expert.assert_called_once_with(None)
            simple.assert_called_once_with()

    def test_plain_user_report(self):
        from simple import summary
        report = dict(skills=[dict(id="fstab.references", status="risk",
                                   summary="fstab UUID=/dev/sda16",
                                   evidence=[dict(mount="/boot", issue="invalid")])])
        text = summary(report)
        self.assertIn("可能无法正常启动", text)
        self.assertNotIn("UUID", text)
        self.assertNotIn("fstab", text)
        self.assertIn("无法判断", summary({"skills": []}))

    def test_history_is_not_a_current_failure(self):
        from simple import summary
        text = summary({"history": [{"signal": "网络解析异常"}]})
        self.assertIn("历史记录", text)
        self.assertNotIn("以前", text)
        self.assertIn("网络地址", text)
        self.assertNotIn("修复", text)

    def test_user_path_hides_raw_failures(self):
        with (patch.object(cli, "client_devices", return_value=[self.root]),
              patch.object(cli, "user_check", side_effect=ValueError("/dev/secret")),
              patch("builtins.input", side_effect=["1", "q"]),
              patch("sys.stdout", new_callable=io.StringIO) as out):
            cli.user_mode()
            self.assertNotIn("/dev", out.getvalue())
            self.assertNotIn("注入", out.getvalue())
            self.assertIn("暂时无法检查", out.getvalue())

    def test_history_has_recorded_time_only(self):
        from simple import summary
        text = summary(dict(skills=[dict(status="clear")], history=[
            dict(signal="网络解析异常", last="2026-12-17 20:20:01"),
            dict(signal="网络解析异常", last="时间未知"),
            dict(signal="软驱 I/O 错误（外设）", last="Dec 17 20:20:04")]))
        self.assertEqual(text.count("网络地址"), 1)
        self.assertEqual(text.count("2026-12-17 20:20"), 1)
        self.assertLess(text.index("本次检查"), text.index("历史记录"))
        self.assertNotIn("以前", text)

    def test_brand_only_on_mode_selection(self):
        with (patch("builtins.input", return_value="0"),
              patch.object(cli, "COLOR", False),
              patch("sys.stdout", new_callable=io.StringIO) as out):
            self.assertEqual(cli.start_menu(None), 0)
            cli.page("用户模式")
            self.assertEqual(out.getvalue().count(">_ SysTraveler"), 1)
            self.assertIn("系统旅人   /   用户模式", out.getvalue())

    def test_actions_follow_selection(self):
        with (patch.object(cli.sys, "platform", "linux"),
              patch.object(cli, "open_case") as enter,
              patch.object(cli, "lock_target", return_value=self.other),
              patch("simulation.identity", return_value="selected"),
              patch("copies.main") as copies,
              patch.object(cli, "show_host_page") as host,
              patch.object(cli, "local_host"),
              patch("builtins.input", side_effect=["4", "5", "4", "5", "5", "5", "6", "1", "5", "6", "2", "5", "3", "5", "1", "0"]),
              patch("sys.stdout", new_callable=io.StringIO) as out):
            cli.detection(self.other)
            self.assertIn("[5]  系统重装", out.getvalue())
            self.assertNotIn("保存快照", out.getvalue())
            self.assertEqual([c.args for c in enter.call_args_list],
                             [(self.other,), (self.other, "inject"), (self.other, "restore")])
            self.assertEqual([c.args[1:] for c in copies.call_args_list],
                             [("transfer", "selected"), ("install", "selected"), ("report", "selected")])
            host.assert_called_once()

    def test_protected_target_blocks_restore(self):
        with (patch.object(cli, "open_case") as enter,
              patch("builtins.input", side_effect=["4", "5", "6", "7", "0", "0"]), patch("sys.stdout")):
            cli.detection(self.root)
            enter.assert_not_called()

    def test_numbered_probe_pages(self):
        with (patch("builtins.input", side_effect=["11", "2"]),
              patch("sys.stdout")):
            choices = [(str(i), i) for i in range(15)]
            self.assertEqual(cli.select_item("test", choices), 11)

    def test_offline_probe_selection(self):
        with (patch("builtins.input", side_effect=["3", "1"]),
              patch.object(cli, "latest_static", return_value={"history": []}),
              patch.object(cli, "confirm", return_value=self.other),
              patch.object(cli, "read_offline") as read,
              patch.object(cli, "show_boot"), patch("sys.stdout")):
            cli.deeper(self.other, "2")
            read.assert_called_once_with(self.other, "ssh.service")

    def test_home_cannot_open_demo(self):
        with (
            patch.object(cli.sys, "platform", "linux"),
            patch.object(cli, "local_host"),
            patch.object(cli, "show_host_page"),
            patch.object(cli, "scan"),
            patch.object(cli, "show_disks"),
            patch.object(cli, "open_case", return_value="q") as enter,
            patch("builtins.input", return_value="0"),
            patch("sys.stdout", io.StringIO())
        ):
            self.assertEqual(cli.interactive(None), "back")
            enter.assert_not_called()

    def test_view_does_not_restart(self):
        with (
            patch.object(cli, "client_devices", return_value={"warning": "", "samples": []}) as client,
            patch("builtins.input", side_effect=["3", "1", "1", "q"]),
            patch("sys.stdout", io.StringIO())
        ):
            self.assertEqual(cli.detection(self.root), "q")
            self.assertEqual([c.kwargs["live"] for c in client.call_args_list], [b"live.start", b"live.read"])

    def test_rolling_window_rebases_intervals_and_expires(self):
        sampler = RollingSampler()
        for i in range(121):
            sampler.rows.append((15*i, dict(elapsed_s=15, cpu_pct=95, memory_pct=50)))
        self.assertEqual(len(sampler.rows), 120)
        with patch("observe.clock", return_value=1800):
            report = sampler.read()
            self.assertEqual(report["samples"][-1]["elapsed_s"], 1800)
            self.assertEqual(report["signals"][0]["longest_s"], 1800)
        with patch("observe.clock", return_value=3600):
            self.assertEqual(sampler.read()["samples"], [])
