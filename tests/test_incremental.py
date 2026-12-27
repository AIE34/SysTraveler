"""检测入口与索引缓存回归。只用合成观测和模拟向量，不访问在线服务。"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import embedding as emb
from casebook import CARDS
from extra_checks import proc_events, pressure_codes, error_deltas, ResidentTrend, static_events
from retrieval import explain
from symptoms import log_signals


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, SYST_VECTOR_CACHE=self.tmp.name)
        env.start()
        self.addCleanup(env.stop)
        mock = patch("embedding.request", side_effect=lambda texts, *_: [(1.,)+(0.,)*1023 for t in texts])
        self.post = mock.start()
        self.addCleanup(mock.stop)

    def test_increment_and_model_switch(self):
        emb.index(("a", "b", "a"), "host")
        emb.index(("b", "a"), "host")
        emb.index(("b", "c"), "host")
        with patch.object(emb, "MODEL", "other"):
            emb.index(("b",), "host")
        emb.index(("a",), "host")
        self.assertEqual([x.args[0] for x in self.post.call_args_list], [["a","b"], ["c"], ["b"]])

    def test_one_corrupt_vector(self):
        emb.index(("a", "b"), "host")
        files = list(Path(self.tmp.name).glob("*/*"))
        files[0].write_bytes(files[1].read_bytes())
        emb.index(("a", "b"), "host")
        self.assertEqual(len(self.post.call_args.args[0]), 1)

    def test_transient_query(self):
        emb.similarity("private", ["card"])
        emb.similarity("private", ["card"])
        self.assertEqual(len(list(Path(self.tmp.name).glob("*/*"))), 1)
        self.assertEqual([x.args[0] for x in self.post.call_args_list], [["private"], ["card"], ["private"]])

    def test_readonly_and_disabled(self):
        with patch.object(Path, "mkdir", side_effect=PermissionError):
            self.assertEqual(len(emb.index(("a",), "host")), 1)
        with patch.dict(os.environ, SYST_VECTOR_CACHE="off"):
            emb.index(("a",), "host")
        self.assertFalse(list(Path(self.tmp.name).iterdir()))


class Probes(unittest.TestCase):
    def hit(self, key, **report):
        self.assertIn(key, {o["id"] for o in explain(report)["options"]})

    def test_arm_efi_requires_failure_for_this_file(self):
        for line in (r"Failed to open \EFI\BOOT\BOOTAA64.EFI - Not Found",
                     "EFI/BOOT/bootaa64.efi: not found", "Failed to load 'BOOTAA64.EFI'"):
            self.assertIn("ARM 启动文件缺失", log_signals([line]))
        for line in ("Failed to open BOOTAA64.EFI.bak", "BOOTAA64.EFI loaded; config not found",
                     "BOOTX64.EFI not found, fallback BOOTAA64.EFI loaded",
                     "Failed to open settings; loaded BOOTAA64.EFI"):
            self.assertNotIn("ARM 启动文件缺失", log_signals([line]))

    def test_log_routes(self):
        for key, text in [
            ("x86.grub", "no BIOS Boot Partition"), ("arm.efi", "Failed to open BOOTAA64.EFI"),
            ("euler.kernel", "invalid module format"), ("service.mask", "Unit foo.service is masked"),
            ("service.override", "/etc/systemd/system/foo.service.d/a.conf:2: Unknown key"),
            ("boot.initramfs", "initramfs unpacking failed")]:
            with self.subTest(key=key):
                self.hit(key, mode="offline", arch="arm64" if key=="arm.efi" else "x86_64",
                         target_os={"id":"openeuler"}, history=[dict(signal=s) for s in log_signals([text])])
        for key, text in [("network.mtu","packet too big mtu 1280"), ("network.dhcp","DHCP timeout")]:
            self.hit(key, mode="check", skills=[dict(id="host.kernel", mode="check", status="clue",
                     evidence=[dict(signals=log_signals([text]))])])

    def test_simulated_only(self):
        for key, text in [("guest.controller","waiting for device /dev/vda"),
                          ("guest.firmware","No bootable device")]:
            self.hit(key, mode="simulation", serial_signals=list(log_signals([text])))
        self.hit("guest.serial", mode="simulation", silent_seconds=61)
        self.assertFalse(explain(dict(mode="simulation", silent_seconds=59))["options"])

    def test_interval(self):
        rows = error_deltas({"a": (1,2)}, {"a": (2,4)}, 1)
        self.assertFalse(error_deltas({"a": (3,4)}, {"a": (1,2)}, 1))
        for k in ("network.rx", "network.tx"):
            self.hit(k, mode="check", extra_checks=rows)
        row = dict(steal_pct=25, pswpin=400, pswpout=500, interval_s=2)
        for k in ("cpu.steal", "memory.swap"):
            self.hit(k, mode="live", samples=[row])
        self.assertFalse(pressure_codes(dict(row, steal_pct=0, interval_s=60)))

    def test_growth_and_pid_reuse(self):
        trend = ResidentTrend()
        for i in range(4):
            growth = trend.update({10: ("app",1,0,i*16)}, 1024*1024)
        self.hit("memory.leak", mode="live", samples=[dict(rss_growth_mib=growth)])
        self.assertEqual(trend.update({10: ("app",2,0,80)}, 1024*1024), 0)

    def test_proc(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p/"sys/fs").mkdir(parents=True)
            (p/"sys/fs/file-nr").write_text("95 0 100")
            for n in range(5):
                (p/str(n)/"fd").mkdir(parents=True)
                (p/str(n)/"stat").write_text("1 (a) Z 2")
            (p/"1/fd/3").touch()
            with patch("os.readlink", return_value="a (deleted)"), patch.object(Path, "stat") as info:
                info.return_value.st_mode = 0o100600
                info.return_value.st_nlink = 0
                info.return_value.st_blocks = 4096
                rows = proc_events(p)
            for k in ("service.zombie","service.fdglobal","disk.deleted"):
                self.hit(k, mode="check", extra_checks=rows)

    def test_mount(self):
        mount = dict(mount="/boot/efi", optional=False, status="risk", issue="missing", line=2)
        items = static_events(dict(mount_checks=[mount, dict(mount,line=3)]))
        for key in ("boot.esp","boot.overlay"):
            self.hit(key, mode="offline", extra_checks=items)
        # 手动查询卡不得借用其他平台的事件。
        self.assertEqual({c.key for c in CARDS if not c.signals},
                         {"win.bcd", "win.loader", "win.sequence", "mac.volume", "mac.kernel", "mac.folder", "mac.prohibitory",
                          "riscv.efi", "loong.efi"})
