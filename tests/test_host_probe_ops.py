"""本机只读探针的行为与错误路径测试。

Linux 专用的 df、journalctl、/proc 与 sysfs 来源用 mock 或临时目录替代，测试本身可在
Windows 上运行；重点核对未知不等于零、日志窗口、扫描界限、敏感字段不进入结果以及
本机探针拒绝离线/模拟目标。
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import skills.probe_ops as probe_ops
from skills import REGISTRY
from skills.probe_ops import SimulationTarget, StaticTarget

HOST_PROBES = (
    probe_ops.storage_probe,
    probe_ops.resources_probe,
    probe_ops.kernel_probe,
    probe_ops.net_detail_probe,
    probe_ops.packages_probe,
    probe_ops.security_probe,
)


def _reader(mapping):
    """按路径返回伪造文件内容；未列出的路径视为不可读。"""
    def read(path, *args, **kwargs):
        return mapping.get(str(path))
    return read


class SafeReadTests(unittest.TestCase):
    def test_read_and_int(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            text = folder / "value"
            text.write_text(" 42 \n", encoding="utf-8")
            self.assertEqual(probe_ops._safe_read(text), "42")
            self.assertEqual(probe_ops._read_int(text), 42)
            negative = folder / "negative"
            negative.write_text("-7\n", encoding="utf-8")
            self.assertEqual(probe_ops._read_int(negative), -7)

            empty = folder / "empty"
            empty.write_text("", encoding="utf-8")
            self.assertEqual(probe_ops._safe_read(empty), "")
            self.assertIsNone(probe_ops._read_int(empty))

            for name, content in (("junk", "12abc"), ("underscore", "1_0"),
                                  ("blank", "   "), ("float", "1.5")):
                (folder / name).write_text(content, encoding="utf-8")
                self.assertIsNone(probe_ops._read_int(folder / name), name)

            self.assertIsNone(probe_ops._safe_read(folder / "missing"))
            self.assertIsNone(probe_ops._read_int(folder / "missing"))
            self.assertIsNone(probe_ops._safe_read(folder))
            raw = folder / "raw"
            raw.write_bytes(b"\xff\xfe42")
            self.assertIsInstance(probe_ops._safe_read(raw), str)
            self.assertIsNone(probe_ops._read_int(raw))

    def test_bounded_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big"
            path.write_text("abcdef", encoding="utf-8")
            self.assertEqual(probe_ops._safe_read(path, limit=6), "abcdef")
            self.assertIsNone(probe_ops._safe_read(path, limit=3))
            self.assertIsNone(probe_ops._read_int(path, limit=3))
            self.assertIsNone(probe_ops._read_int(path, limit=6))


class IsolationTests(unittest.TestCase):
    def test_reject_other_targets_before_host_access(self):
        targets = (object(), StaticTarget(lambda path: None),
                   SimulationTarget({"mode": "simulation"}))
        for probe in HOST_PROBES:
            for target in targets:
                with self.subTest(probe=probe.__name__, target=type(target).__name__):
                    with patch("subprocess.run", side_effect=AssertionError("不应启动进程")), \
                         patch.object(probe_ops, "_safe_read", side_effect=AssertionError("不应读取本机文件")):
                        with self.assertRaises(ValueError):
                            probe(target)


class RegistrationTests(unittest.TestCase):
    def test_host_probes_registered_read_only(self):
        catalog = {item["id"]: item for item in REGISTRY.catalog()}
        for probe in HOST_PROBES:
            op_id = "probe." + probe.__name__.removesuffix("_probe")
            with self.subTest(op_id=op_id):
                item = catalog.get(op_id)
                self.assertIsNotNone(item)
                self.assertEqual(item["actions"], ["probe"])
                self.assertEqual(item["risk"], "read")
                self.assertTrue(item["read_only"])
                self.assertIn("host", item["modes"])
                with self.assertRaises(ValueError):
                    REGISTRY.invoke(op_id, "host", context=StaticTarget(lambda path: None))
                with self.assertRaises(ValueError):
                    REGISTRY.invoke(op_id, "offline")
                with self.assertRaises(ValueError):
                    REGISTRY.invoke(op_id, "host", unexpected=1)


class HelperTests(unittest.TestCase):
    def test_thermal_max(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, value in (("thermal_zone0", "45000"), ("thermal_zone1", "52000"),
                                ("thermal_zone2", "bad"), ("thermal_zone3", "300000")):
                zone = root / name
                zone.mkdir()
                (zone / "temp").write_text(value, encoding="utf-8")
            (root / "thermal_zone4").mkdir()
            self.assertEqual(probe_ops._thermal_max(root), (52.0, 2, "partial"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, value in (("thermal_zone0", "41000"), ("thermal_zone1", "39000")):
                zone = root / name
                zone.mkdir()
                (zone / "temp").write_text(value, encoding="utf-8")
            self.assertEqual(probe_ops._thermal_max(root), (41.0, 2, None))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "thermal_zone0").mkdir()
            (root / "thermal_zone0" / "temp").write_text("bad", encoding="utf-8")
            self.assertEqual(probe_ops._thermal_max(root), (None, 0, "unreadable"))

        empty = Path("definitely-missing-thermal-dir")
        self.assertFalse(empty.exists())
        self.assertEqual(probe_ops._thermal_max(empty), (None, 0, "unavailable"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(2):
                zone = root / f"thermal_zone{index}"
                zone.mkdir()
                (zone / "temp").write_text("40000", encoding="utf-8")
            with patch.object(probe_ops, "_MAX_THERMAL_ZONES", 1):
                self.assertEqual(probe_ops._thermal_max(root), (None, 0, "too_many"))

    def test_interface_mtus(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, value in (("eth0", "1500"), ("eth1", "bad"), ("lo", "65536"),
                                ("eth2", "70000")):
                dev = root / name
                dev.mkdir()
                (dev / "mtu").write_text(value, encoding="utf-8")
            (root / "bonding_masters").write_text("", encoding="utf-8")
            self.assertEqual(probe_ops._interface_mtus(root),
                             ({"eth0": 1500}, ["eth1", "eth2"], "partial"))

            with patch.object(probe_ops, "_MAX_ENTRIES", 1):
                self.assertEqual(probe_ops._interface_mtus(root), ({}, [], "too_many"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lo").mkdir()
            (root / "lo" / "mtu").write_text("65536", encoding="utf-8")
            self.assertEqual(probe_ops._interface_mtus(root), ({}, [], None))

        missing = Path("definitely-missing-net-dir")
        self.assertFalse(missing.exists())
        self.assertEqual(probe_ops._interface_mtus(missing), ({}, [], "unavailable"))

    def test_dm_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sda").mkdir()
            for name, uuid in (("dm-0", "CRYPT-LUKS2-abc"), ("dm-1", "LVM-xyz"),
                               ("dm-2", "mpath-1"), ("dm-3", "CRYPT-PLAIN-abc")):
                (root / name / "dm").mkdir(parents=True)
                (root / name / "dm" / "uuid").write_text(uuid, encoding="utf-8")
            self.assertEqual(probe_ops._dm_info(root),
                             (4, {"crypt": 2, "lvm": 1, "other": 1}, None))

            with patch.object(probe_ops, "_MAX_ENTRIES", 2):
                self.assertEqual(probe_ops._dm_info(root), (None, None, "too_many"))

        missing = Path("definitely-missing-block-dir")
        self.assertFalse(missing.exists())
        self.assertEqual(probe_ops._dm_info(missing), (None, None, "unavailable"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dm-0" / "dm").mkdir(parents=True)
            self.assertEqual(probe_ops._dm_info(root), (1, None, "unavailable"))

    def test_listen_scope(self):
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp", "00000000:0016"), "wildcard")
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp", "0100007F:1F90"), "loopback")
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp", "0101A8C0:01BB"), "specific")
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp", "not-an-address:1"), "unknown")
        zero = "0" * 32
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp6", zero + ":0050"), "wildcard")
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp6", "0" * 24 + "01000000:0051"),
                         "loopback")
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp6", "0" * 24 + "02000000:0052"),
                         "specific")
        self.assertEqual(probe_ops._listen_scope("/proc/net/tcp6", "zz:0052"), "unknown")

    def test_sockstat_counts(self):
        self.assertEqual(
            probe_ops._sockstat_counts(
                "sockets: used 42\n"
                "TCP: inuse 5 orphan 1 tw 2 alloc 8 mem 3\n"
                "UDP: inuse 4 mem 0\n"
                "RAW: inuse 9\n"),
            {"sockets_used": 42, "tcp_inuse": 5, "tcp_orphan": 1, "tcp_timewait": 2,
             "tcp_alloc": 8, "tcp_mem": 3, "udp_inuse": 4})
        self.assertEqual(probe_ops._sockstat_counts("TCP6: inuse 3\nUDP6: inuse 1\n"),
                         {"tcp6_inuse": 3, "udp6_inuse": 1})
        self.assertEqual(probe_ops._sockstat_counts("bad: x\n"), {})
        self.assertEqual(probe_ops._sockstat_counts("TCP: inuse huge tw -1\n"), {})
        self.assertEqual(probe_ops._sockstat_counts(""), {})

    def test_present_locks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            existing = root / "lock-frontend"
            existing.write_text("", encoding="utf-8")
            self.assertEqual(probe_ops._present_locks((str(existing), str(root / "missing"))), 1)
            self.assertEqual(probe_ops._present_locks(()), 0)
            with patch.object(Path, "lstat", side_effect=PermissionError("denied")):
                self.assertIsNone(probe_ops._present_locks((str(existing),)))


class StorageProbeTests(unittest.TestCase):
    ROWS = [
        {"mount": "/", "fs": "ext4", "used_pct": 40, "inode_pct": 12},
        {"mount": "/data", "fs": "xfs", "used_pct": 96, "inode_pct": 97},
        {"mount": "/run", "fs": "tmpfs", "used_pct": 96, "inode_pct": 3},
        {"mount": "/boot/efi", "fs": "vfat", "used_pct": 10, "inode_pct": None},
        {"mount": "/run/odd", "fs": "tmpfs", "used_pct": "-", "inode_pct": 1},
    ]
    READS = {
        "/proc/mdstat": (
            "Personalities : [raid1]\n"
            "md0 : active raid1 sda1[0] sdb1[1](F)\n"
            "       [2/1] [U_]\n"
            "      resync=DELAYED\n\n"
            "unused devices: <none>\n"
        ),
        "/proc/swaps": (
            "Filename\t\tType\t\tSize\t\tUsed\t\tPriority\n"
            "/dev/sda3\t\tpartition\t2097148\t\t0\t\t-2\n"
        ),
        "/proc/self/mountinfo": (
            "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
            "23 1 0:30 / /mnt/share rw - nfs4 server:/export rw\n"
            "24 1 0:31 / /mnt/cifs rw - cifs //server/share rw\n"
            "25 1 0:32 / /mnt/local rw - ext4 /dev/sdb1 rw\n"
        ),
    }
    EMPTY_READS = {"/proc/mdstat": "", "/proc/swaps": "", "/proc/self/mountinfo": ""}

    def test_happy_path_evidence(self):
        before = {"sda": (10, 2048, 100, 5, 4096, 50, 100)}
        after = {"sda": (20, 4096, 150, 10, 8192, 100, 160)}
        events = [
            {"code": "deleted_open", "pid": 123, "allocated": 4096},
            {"code": "zombies", "count": 7},
            {"code": "fd_global", "used": 9, "limit": 10},
        ]
        with patch("check.filesystems", return_value=self.ROWS) as wanted, \
             patch("probes.readonly", return_value=["/"]), \
             patch("probes.disks", side_effect=[before, after]), \
             patch("extra_checks.proc_events", return_value=events), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(self.READS)), \
             patch.object(probe_ops, "_dm_info",
                          return_value=(2, {"crypt": 1, "lvm": 1, "other": 0}, None)), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.storage_probe(None)

        wanted.assert_called_once_with()
        self.assertEqual(result["mounts"], self.ROWS)
        self.assertEqual(result["space_alerts"], ["/data", "/run"])
        self.assertEqual(result["inode_alerts"], ["/data"])
        self.assertEqual(result["tmpfs_alerts"], ["/run"])
        self.assertEqual(result["pct_unknown_mounts"], ["/boot/efi", "/run/odd"])
        self.assertEqual(result["readonly_paths"], ["/"])
        self.assertGreaterEqual(result["disk_sample_s"], 0.05)
        self.assertEqual(result["disks"][0]["device"], "sda")
        self.assertEqual(result["disks"][0]["operations"], 15)
        self.assertAlmostEqual(result["disks"][0]["read_mib_s"], 20.0, places=1)
        self.assertEqual(result["deleted_open"], [events[0]])
        self.assertEqual(result["raid"], {"arrays": 1, "degraded": 1, "faulty_members": 1})
        self.assertEqual(result["swap_active"], 1)
        self.assertEqual(result["remote_mounts"], 2)
        self.assertEqual(result["remote_mount_types"], ["cifs", "nfs4"])
        self.assertEqual(result["dm_devices"], 2)
        self.assertEqual(result["dm_types"], {"crypt": 1, "lvm": 1, "other": 0})
        self.assertEqual(result["gaps"], {})
        json.dumps(result)

    def test_df_is_local_only_and_no_direct_process(self):
        with patch("check.command",
                   return_value=["Mounted on Type Use% IUse%", "/ ext4 10% 5%"]) as command, \
             patch("probes.readonly", return_value=[]), \
             patch("probes.disks", return_value={}), \
             patch("extra_checks.proc_events", return_value=[]), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(self.EMPTY_READS)), \
             patch.object(probe_ops, "_dm_info",
                          return_value=(0, {"crypt": 0, "lvm": 0, "other": 0}, None)), \
             patch("skills.probe_ops.time.sleep"), \
             patch("subprocess.run", side_effect=AssertionError("storage 不应直接起进程")):
            result = probe_ops.storage_probe(None)

        command.assert_called_once()
        args = command.call_args.args
        self.assertEqual(args[0], "/usr/bin/df")
        self.assertIn("--local", args)
        self.assertIn("--output=target,fstype,pcent,ipcent", args)
        self.assertEqual(result["mounts"],
                         [{"mount": "/", "fs": "ext4", "used_pct": 10, "inode_pct": 5}])
        self.assertEqual(result["gaps"].get("disks"), "ValueError")

    def test_failures_are_gaps_not_zero(self):
        with patch("check.filesystems", side_effect=subprocess.TimeoutExpired("df", 4)), \
             patch("probes.readonly", side_effect=OSError("denied")), \
             patch("probes.disks", side_effect=OSError("no diskstats")), \
             patch("extra_checks.proc_events", side_effect=OSError("no proc")), \
             patch.object(probe_ops, "_safe_read", return_value=None), \
             patch.object(probe_ops, "_dm_info", return_value=(None, None, "unavailable")), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.storage_probe(None)

        self.assertEqual(result["gaps"], {
            "mounts": "TimeoutExpired",
            "readonly": "OSError",
            "disks": "OSError",
            "deleted_open": "OSError",
            "raid": "unavailable",
            "swap": "unavailable",
            "remote_mounts": "unavailable",
            "dm_devices": "unavailable",
        })
        for key in ("mounts", "space_alerts", "inode_alerts", "tmpfs_alerts",
                    "pct_unknown_mounts", "readonly_paths", "disks", "disk_sample_s",
                    "deleted_open", "raid", "swap_active", "remote_mounts",
                    "remote_mount_types", "dm_devices", "dm_types"):
            self.assertNotIn(key, result)
        json.dumps(result)

    def test_empty_or_malformed_df_is_unknown(self):
        cases = ([], [{"fs": "ext4", "used_pct": 10, "inode_pct": 5}],
                 [{"mount": "", "fs": "ext4"}], None)
        for rows in cases:
            with self.subTest(rows=rows):
                with patch("check.filesystems", return_value=rows), \
                     patch("probes.readonly", return_value=[]), \
                     patch("probes.disks", return_value={}), \
                     patch("extra_checks.proc_events", return_value=[]), \
                     patch.object(probe_ops, "_safe_read", side_effect=_reader(self.EMPTY_READS)), \
                     patch.object(probe_ops, "_dm_info",
                                  return_value=(0, {"crypt": 0, "lvm": 0, "other": 0}, None)), \
                     patch("skills.probe_ops.time.sleep"):
                    result = probe_ops.storage_probe(None)
                self.assertEqual(result["gaps"]["mounts"], "ValueError")
                self.assertNotIn("mounts", result)
                self.assertNotIn("space_alerts", result)

    def test_empty_but_readable_sources_are_known_zero(self):
        with patch("check.filesystems", return_value=self.ROWS), \
             patch("probes.readonly", return_value=[]), \
             patch("probes.disks", side_effect=[{"sda": (0,) * 7}, {"sda": (0,) * 7}]), \
             patch("extra_checks.proc_events", return_value=[]), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(self.EMPTY_READS)), \
             patch.object(probe_ops, "_dm_info",
                          return_value=(0, {"crypt": 0, "lvm": 0, "other": 0}, None)), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.storage_probe(None)

        self.assertEqual(result["raid"], {"arrays": 0, "degraded": 0, "faulty_members": 0})
        self.assertEqual(result["swap_active"], 0)
        self.assertEqual(result["remote_mounts"], 0)
        self.assertEqual(result["remote_mount_types"], [])
        self.assertEqual(result["deleted_open"], [])
        self.assertEqual(result["dm_devices"], 0)
        self.assertEqual(result["gaps"], {})

    def test_partial_dm_types_are_unknown(self):
        with patch("check.filesystems", return_value=self.ROWS), \
             patch("probes.readonly", return_value=[]), \
             patch("probes.disks", side_effect=[{"sda": (0,) * 7}, {"sda": (0,) * 7}]), \
             patch("extra_checks.proc_events", return_value=[]), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(self.EMPTY_READS)), \
             patch.object(probe_ops, "_dm_info", return_value=(2, None, "unavailable")), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.storage_probe(None)

        self.assertEqual(result["dm_devices"], 2)
        self.assertEqual(result["gaps"]["dm_types"], "unavailable")
        self.assertNotIn("dm_types", result)


class ResourcesProbeTests(unittest.TestCase):
    def test_happy_path(self):
        rates = {"cpu_pct": 10.0, "memory_pct": 50.0, "steal_pct": 12.0,
                 "pswpin": 0, "pswpout": 0}
        events = [
            {"code": "zombies", "count": 6},
            {"code": "fd_global", "used": 95, "limit": 100},
            {"code": "deleted_open", "pid": 1, "allocated": 4096},
        ]
        tasks = [{"pid": index, "name": f"worker {index}"} for index in range(7)]
        with patch("observe.linux_snapshot", side_effect=[{"a": 1}, {"a": 2}]), \
             patch("observe.sample", return_value=dict(rates)) as sampler, \
             patch("check.psi", side_effect=[1.5, 2.5, 0.0]), \
             patch("check.blocked", return_value=tasks), \
             patch("extra_checks.proc_events", return_value=events), \
             patch.object(probe_ops, "_safe_read",
                          side_effect=_reader({"/proc/sys/fs/file-nr": "95 5 100"})), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.resources_probe(None)

        sampler.assert_called_once()
        self.assertGreaterEqual(result["rates"]["interval_s"], 0.05)
        self.assertEqual(result["rates"]["cpu_pct"], 10.0)
        self.assertEqual(result["pressure_codes"], ["steal"])
        self.assertEqual(result["psi"], {"cpu": 1.5, "memory": 2.5, "io": 0.0})
        self.assertEqual(result["blocked_count"], 7)
        self.assertEqual(result["blocked_sample"], tasks[:5])
        self.assertEqual(result["zombies"], 6)
        self.assertEqual(result["fd_global"],
                         {"code": "fd_global", "used": 95, "limit": 100})
        self.assertEqual(result["file_table"],
                         {"allocated": 90, "limit": 100, "used_pct": 90.0})
        self.assertEqual(result["gaps"], {})
        json.dumps(result)

    def test_failures_stay_unknown(self):
        with patch("observe.linux_snapshot", side_effect=OSError("no proc")), \
             patch("check.psi", side_effect=[FileNotFoundError("cpu"),
                                             ValueError("bad memory"), 3.0]), \
             patch("check.blocked", side_effect=subprocess.TimeoutExpired("ps", 4)), \
             patch("extra_checks.proc_events", side_effect=OSError("no proc")), \
             patch.object(probe_ops, "_safe_read", return_value=None), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.resources_probe(None)

        self.assertEqual(result["gaps"], {
            "rates": "OSError",
            "psi_cpu": "FileNotFoundError",
            "psi_memory": "ValueError",
            "blocked": "TimeoutExpired",
            "proc_events": "OSError",
            "file_table": "unavailable",
        })
        self.assertEqual(result["psi"], {"io": 3.0})
        for key in ("rates", "pressure_codes", "blocked_count", "blocked_sample",
                    "zombies", "fd_global", "file_table"):
            self.assertNotIn(key, result)
        json.dumps(result)

    def test_threshold_events_are_none_not_zero(self):
        with patch("observe.linux_snapshot", side_effect=[{"a": 1}, {"a": 2}]), \
             patch("observe.sample", return_value={"cpu_pct": 1.0, "memory_pct": 2.0}), \
             patch("check.psi", side_effect=[0.0, 0.0, 0.0]), \
             patch("check.blocked", return_value=[]), \
             patch("extra_checks.proc_events", return_value=[]), \
             patch.object(probe_ops, "_safe_read",
                          side_effect=_reader({"/proc/sys/fs/file-nr": "10 0 1000"})), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.resources_probe(None)

        self.assertIsNone(result["zombies"])
        self.assertIsNone(result["fd_global"])
        self.assertEqual(result["blocked_count"], 0)
        self.assertEqual(result["blocked_sample"], [])
        self.assertEqual(result["pressure_codes"], [])
        self.assertEqual(result["file_table"],
                         {"allocated": 10, "limit": 1000, "used_pct": 1.0})
        self.assertEqual(result["gaps"], {})

    def test_sample_error_and_malformed_blocked(self):
        with patch("observe.linux_snapshot", side_effect=[{"a": 1}, {"a": 2}]), \
             patch("observe.sample", side_effect=ZeroDivisionError("ram zero")), \
             patch("check.psi", side_effect=OSError("no pressure")), \
             patch("check.blocked", return_value=[{"pid": "bad", "name": "x"}]), \
             patch("extra_checks.proc_events", return_value=[]), \
             patch.object(probe_ops, "_safe_read", return_value=None), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.resources_probe(None)

        self.assertEqual(result["gaps"]["rates"], "ZeroDivisionError")
        self.assertEqual(result["gaps"]["blocked"], "ValueError")
        self.assertEqual(result["gaps"]["psi_cpu"], "OSError")
        for key in ("rates", "pressure_codes", "blocked_count", "blocked_sample",
                    "file_table"):
            self.assertNotIn(key, result)
        self.assertIsNone(result["zombies"])
        self.assertIsNone(result["fd_global"])
        self.assertEqual(result["psi"], {})

    def test_file_table_validation(self):
        cases = (
            ("100 20 200", {"allocated": 80, "limit": 200, "used_pct": 40.0}),
            ("10 0 20", {"allocated": 10, "limit": 20, "used_pct": 50.0}),
            ("100 0 0", None),
            ("100 200 300", None),
            ("100 0", None),
            ("", None),
            ("abc 0 10", None),
        )
        for content, expected in cases:
            with self.subTest(content=content):
                with patch("observe.linux_snapshot", side_effect=[{"a": 1}, {"a": 2}]), \
                     patch("observe.sample", return_value={"cpu_pct": 1.0}), \
                     patch("check.psi", side_effect=[0.0, 0.0, 0.0]), \
                     patch("check.blocked", return_value=[]), \
                     patch("extra_checks.proc_events", return_value=[]), \
                     patch.object(probe_ops, "_safe_read",
                                  side_effect=_reader({"/proc/sys/fs/file-nr": content})), \
                     patch("skills.probe_ops.time.sleep"):
                    result = probe_ops.resources_probe(None)
                if expected is None:
                    self.assertNotIn("file_table", result)
                    self.assertIn("file_table", result["gaps"])
                else:
                    self.assertEqual(result["file_table"], expected)
                    self.assertNotIn("file_table", result["gaps"])


class KernelProbeTests(unittest.TestCase):
    def test_happy_path_and_no_sensitive_host_fields(self):
        info = {
            "kernel": "6.6.0", "architecture": "x86_64", "firmware": "UEFI",
            "gpu": [{"vendor": "NVIDIA"}, {"vendor": "Intel"}],
            "board": "SECRET-BOARD", "product": "SECRET-PRODUCT",
            "serial": "SECRET-SERIAL", "hostname": "SECRET-HOST",
        }
        with patch("probes.journal",
                   return_value={"lines": 4, "signals": {"内核崩溃": 1, "权限拒绝": 2}}) as journal, \
             patch("host.sense", return_value=info), \
             patch.object(probe_ops, "_thermal_max", return_value=(48.5, 2, None)):
            result = probe_ops.kernel_probe(None)

        journal.assert_called_once()
        self.assertEqual(journal.call_args.args[1:], ("--dmesg", "--priority=warning"))
        self.assertEqual(result["journal"]["lines"], 4)
        self.assertEqual(result["journal"]["signals"], {"内核崩溃": 1, "权限拒绝": 2})
        self.assertEqual(result["host"], {"kernel": "6.6.0", "architecture": "x86_64",
                                          "firmware": "UEFI", "gpu_count": 2})
        self.assertEqual(result["max_temp_c"], 48.5)
        self.assertEqual(result["thermal_readings"], 2)
        self.assertEqual(result["gaps"], {})
        text = json.dumps(result, ensure_ascii=False)
        for secret in ("SECRET-BOARD", "SECRET-PRODUCT", "SECRET-SERIAL", "SECRET-HOST"):
            self.assertNotIn(secret, text)

    def test_journal_failure_and_empty_are_unknown(self):
        cases = (
            (subprocess.CalledProcessError(1, ["journalctl"]), "CalledProcessError"),
            ({"lines": 0, "signals": {}}, "empty"),
            ({}, "ValueError"),
            ({"lines": 5, "signals": []}, "ValueError"),
            ({"lines": 5, "signals": {"内核崩溃": "many"}}, "ValueError"),
        )
        for outcome, gap in cases:
            with self.subTest(gap=gap, outcome=outcome):
                kwargs = ({"side_effect": outcome} if isinstance(outcome, BaseException)
                          else {"return_value": outcome})
                with patch("probes.journal", **kwargs), \
                     patch("host.sense", return_value={"kernel": "6.6",
                                                       "architecture": "x86_64",
                                                       "firmware": "UEFI", "gpu": []}), \
                     patch.object(probe_ops, "_thermal_max", return_value=(None, 0, "unavailable")):
                    result = probe_ops.kernel_probe(None)
                self.assertEqual(result["gaps"]["journal"], gap)
                self.assertNotIn("journal", result)

    def test_sense_and_thermal_failures(self):
        with patch("probes.journal", return_value={"lines": 2, "signals": {}}), \
             patch("host.sense", side_effect=OSError("no dmi")), \
             patch.object(probe_ops, "_thermal_max", return_value=(None, 0, "unreadable")):
            result = probe_ops.kernel_probe(None)

        self.assertEqual(result["gaps"]["host"], "OSError")
        self.assertEqual(result["gaps"]["thermal"], "unreadable")
        self.assertNotIn("host", result)
        self.assertNotIn("max_temp_c", result)
        self.assertEqual(result["journal"]["signals"], {})

    def test_missing_gpu_field_is_unknown_not_zero(self):
        with patch("probes.journal", return_value={"lines": 1, "signals": {}}), \
             patch("host.sense", return_value={"kernel": "6.6", "architecture": "x86_64",
                                               "firmware": "UEFI"}), \
             patch.object(probe_ops, "_thermal_max", return_value=(None, 0, "unavailable")):
            result = probe_ops.kernel_probe(None)

        self.assertIsNone(result["host"]["gpu_count"])

    def test_partial_thermal_keeps_reading_and_marks_gap(self):
        with patch("probes.journal", return_value={"lines": 1, "signals": {}}), \
             patch("host.sense", return_value={"kernel": "6.6", "architecture": "x86_64",
                                               "firmware": "UEFI", "gpu": []}), \
             patch.object(probe_ops, "_thermal_max", return_value=(42.0, 1, "partial")):
            result = probe_ops.kernel_probe(None)

        self.assertEqual(result["max_temp_c"], 42.0)
        self.assertEqual(result["thermal_readings"], 1)
        self.assertEqual(result["gaps"]["thermal"], "partial")


class NetDetailProbeTests(unittest.TestCase):
    TCP = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
        "   1: 0100007F:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 2\n"
        "   2: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3\n"
        "   3: 0101A8C0:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4\n"
    )
    TCP6 = (
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5\n"
        "   1: 00000000000000000000000001000000:0051 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6\n"
    )
    SOCKSTAT = (
        "sockets: used 42\n"
        "TCP: inuse 5 orphan 1 tw 2 alloc 8 mem 3\n"
        "UDP: inuse 4 mem 0\n"
        "UDPLITE: inuse 0\n"
        "RAW: inuse 0\n"
        "FRAG: inuse 0 memory 0\n"
    )
    SOCKSTAT6 = (
        "TCP6: inuse 2\n"
        "UDP6: inuse 1\n"
        "UDPLITE6: inuse 0\n"
        "RAW6: inuse 0\n"
        "FRAG6: inuse 0 memory 0\n"
    )
    PORT_RANGE = "32768\t60999\n"
    FULL_SOCKSTAT = {
        "sockets_used": 42, "tcp_inuse": 5, "tcp_orphan": 1, "tcp_timewait": 2,
        "tcp_alloc": 8, "tcp_mem": 3, "udp_inuse": 4, "tcp6_inuse": 2, "udp6_inuse": 1,
    }

    def test_happy_path(self):
        reads = {
            "/proc/net/tcp": self.TCP,
            "/proc/net/tcp6": self.TCP6,
            "/proc/sys/net/netfilter/nf_conntrack_count": "80",
            "/proc/sys/net/netfilter/nf_conntrack_max": "100",
            "/proc/net/sockstat": self.SOCKSTAT,
            "/proc/net/sockstat6": self.SOCKSTAT6,
            "/proc/sys/net/ipv4/ip_local_port_range": self.PORT_RANGE,
        }
        with patch("extra_checks.interface_errors", side_effect=[
                {"eth0": (0, 0), "lo": (0, 0)},
                {"eth0": (2, 1), "lo": (0, 0)}]) as errors, \
             patch.object(probe_ops, "_interface_mtus", return_value=({"eth0": 1500}, [], None)), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(reads)), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.net_detail_probe(None)

        self.assertEqual(errors.call_count, 2)
        self.assertEqual(result["error_deltas"], [
            {"code": "rx_errors", "interface": "eth0", "delta": 2},
            {"code": "tx_errors", "interface": "eth0", "delta": 1},
        ])
        self.assertGreaterEqual(result["sample_s"], 0.05)
        self.assertEqual(result["interfaces_sampled"], 2)
        self.assertEqual(result["mtus"], {"eth0": 1500})
        self.assertEqual(result["conntrack"], {"count": 80, "max": 100, "used_pct": 80.0})
        self.assertEqual(result["tcp_listen_count"], 5)
        self.assertEqual(result["tcp_listen_loopback"], 2)
        self.assertEqual(result["tcp_listen_non_loopback"], 3)
        self.assertEqual(result["tcp_listen_unknown"], 0)
        self.assertEqual(result["tcp_listen_scopes"],
                         {"wildcard": 2, "loopback": 2, "specific": 1, "unknown": 0})
        self.assertIs(result["tcp_listen_loopback_only"], False)
        self.assertEqual(result["sockstat"], self.FULL_SOCKSTAT)
        self.assertEqual(result["ephemeral_port_range"], {"min": 32768, "max": 60999})
        self.assertEqual(result["gaps"], {})
        json.dumps(result)

    def test_failures_and_rebuilds_are_unknown(self):
        reads = {
            "/proc/net/tcp": self.TCP,
            "/proc/net/tcp6": None,
            "/proc/sys/net/netfilter/nf_conntrack_count": None,
            "/proc/sys/net/netfilter/nf_conntrack_max": None,
        }
        with patch("extra_checks.interface_errors", side_effect=[
                {"eth0": (0, 0)}, {"eth1": (0, 0)}]), \
             patch.object(probe_ops, "_interface_mtus", return_value=({}, [], "unavailable")), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(reads)), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.net_detail_probe(None)

        self.assertEqual(result["gaps"], {
            "interface_errors": "ValueError",
            "mtus": "unavailable",
            "conntrack": "unavailable",
            "tcp_listen_count": "unavailable",
            "sockstat": "unavailable",
            "sockstat6": "unavailable",
            "ephemeral_port_range": "unavailable",
        })
        for key in ("error_deltas", "sample_s", "interfaces_sampled", "mtus",
                    "conntrack", "tcp_listen_count", "tcp_listen_loopback",
                    "tcp_listen_non_loopback", "tcp_listen_unknown", "tcp_listen_scopes",
                    "tcp_listen_loopback_only", "sockstat", "ephemeral_port_range"):
            self.assertNotIn(key, result)
        json.dumps(result)

    def test_partial_mtu_and_malformed_counters(self):
        reads = {
            "/proc/net/tcp": "",
            "/proc/net/tcp6": self.TCP6,
            "/proc/sys/net/netfilter/nf_conntrack_count": "80",
            "/proc/sys/net/netfilter/nf_conntrack_max": "0",
            "/proc/net/sockstat": "sockets: used 7\nTCP: inuse 3\n",
            "/proc/net/sockstat6": "RAW6: inuse 0\n",
            "/proc/sys/net/ipv4/ip_local_port_range": "70000 100\n",
        }
        with patch("extra_checks.interface_errors", side_effect=[
                {"lo": (0, 0)}, {"lo": (0, 0)}]), \
             patch.object(probe_ops, "_interface_mtus", return_value=({}, ["eth1"], "partial")), \
             patch.object(probe_ops, "_safe_read", side_effect=_reader(reads)), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.net_detail_probe(None)

        self.assertEqual(result["error_deltas"], [])
        self.assertEqual(result["mtus"], {})
        self.assertEqual(result["mtu_unknown"], ["eth1"])
        self.assertEqual(result["gaps"]["mtus"], "partial")
        self.assertEqual(result["gaps"]["conntrack"], "unparseable")
        self.assertEqual(result["gaps"]["tcp_listen_count"], "unavailable")
        self.assertEqual(result["sockstat"], {"sockets_used": 7, "tcp_inuse": 3})
        self.assertEqual(result["gaps"]["sockstat"], "partial")
        self.assertEqual(result["gaps"]["sockstat6"], "unparseable")
        self.assertEqual(result["gaps"]["ephemeral_port_range"], "unparseable")
        self.assertNotIn("conntrack", result)
        self.assertNotIn("tcp_listen_count", result)
        self.assertNotIn("tcp_listen_scopes", result)
        self.assertNotIn("ephemeral_port_range", result)

    def test_counter_reset_is_reported_not_zero_delta(self):
        with patch("extra_checks.interface_errors", side_effect=[
                {"eth0": (5, 5)}, {"eth0": (1, 0)}]), \
             patch.object(probe_ops, "_interface_mtus", return_value=({}, [], "unavailable")), \
             patch.object(probe_ops, "_safe_read", return_value=None), \
             patch("skills.probe_ops.time.sleep"):
            result = probe_ops.net_detail_probe(None)

        self.assertEqual(result["error_deltas"], [])
        self.assertEqual(result["counter_resets"], ["eth0"])
        self.assertEqual(result["interfaces_sampled"], 1)
        self.assertEqual(result["gaps"]["mtus"], "unavailable")
        self.assertEqual(result["gaps"]["conntrack"], "unavailable")
        self.assertEqual(result["gaps"]["tcp_listen_count"], "unavailable")
        self.assertEqual(result["gaps"]["sockstat"], "unavailable")
        self.assertEqual(result["gaps"]["ephemeral_port_range"], "unavailable")
        self.assertNotIn("sockstat", result)
        self.assertNotIn("ephemeral_port_range", result)

    def test_listen_aggregation_variants(self):
        header = "  sl  local_address rem_address   st\n"
        header6 = "  sl  local_address                         remote_address                        st\n"
        row = "   0: {addr} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1\n"
        row6 = "   0: {addr} 00000000000000000000000000000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1\n"
        loopback6 = "00000000000000000000000001000000:0050"
        base = {
            "/proc/net/sockstat": self.SOCKSTAT,
            "/proc/net/sockstat6": self.SOCKSTAT6,
            "/proc/sys/net/netfilter/nf_conntrack_count": "1",
            "/proc/sys/net/netfilter/nf_conntrack_max": "10",
            "/proc/sys/net/ipv4/ip_local_port_range": self.PORT_RANGE,
        }
        cases = (
            ("loopback-only",
             header + row.format(addr="0100007F:1F90", state="0A"),
             header6 + row6.format(addr=loopback6, state="0A"),
             dict(count=2, loopback=2, non_loopback=0, unknown=0, only=True)),
            ("unknown-scope",
             header + row.format(addr="zz:1F90", state="0A"), header6,
             dict(count=1, loopback=0, non_loopback=0, unknown=1, only=None)),
            ("no-listeners", header, header6,
             dict(count=0, loopback=0, non_loopback=0, unknown=0, only=None)),
        )
        for name, tcp, tcp6, expected in cases:
            with self.subTest(name=name):
                reads = dict(base, **{"/proc/net/tcp": tcp, "/proc/net/tcp6": tcp6})
                with patch("extra_checks.interface_errors", side_effect=[
                        {"lo": (0, 0)}, {"lo": (0, 0)}]), \
                     patch.object(probe_ops, "_interface_mtus",
                                  return_value=({"eth0": 1500}, [], None)), \
                     patch.object(probe_ops, "_safe_read", side_effect=_reader(reads)), \
                     patch("skills.probe_ops.time.sleep"):
                    result = probe_ops.net_detail_probe(None)
                self.assertEqual(result["tcp_listen_count"], expected["count"])
                self.assertEqual(result["tcp_listen_loopback"], expected["loopback"])
                self.assertEqual(result["tcp_listen_non_loopback"], expected["non_loopback"])
                self.assertEqual(result["tcp_listen_unknown"], expected["unknown"])
                self.assertIs(result["tcp_listen_loopback_only"], expected["only"])
                self.assertEqual(result["sockstat"], self.FULL_SOCKSTAT)
                self.assertEqual(result["ephemeral_port_range"], {"min": 32768, "max": 60999})
                self.assertEqual(result["gaps"], {})

    def test_ephemeral_port_range_validation(self):
        cases = (
            ("32768 60999", {"min": 32768, "max": 60999}, None),
            ("1024\t65535\n", {"min": 1024, "max": 65535}, None),
            (None, None, "unavailable"),
            ("", None, "unparseable"),
            ("1", None, "unparseable"),
            ("0 100", None, "unparseable"),
            ("65536 65536", None, "unparseable"),
            ("60000 32768", None, "unparseable"),
            ("1 2 3", None, "unparseable"),
        )
        for value, expected, gap in cases:
            with self.subTest(value=value):
                reads = {
                    "/proc/net/tcp": "  sl  local_address rem_address   st\n",
                    "/proc/net/tcp6": "  sl  local_address                         remote_address                        st\n",
                    "/proc/sys/net/netfilter/nf_conntrack_count": "0",
                    "/proc/sys/net/netfilter/nf_conntrack_max": "10",
                    "/proc/net/sockstat": self.SOCKSTAT,
                    "/proc/net/sockstat6": self.SOCKSTAT6,
                    "/proc/sys/net/ipv4/ip_local_port_range": value,
                }
                with patch("extra_checks.interface_errors", side_effect=[
                        {"lo": (0, 0)}, {"lo": (0, 0)}]), \
                     patch.object(probe_ops, "_interface_mtus",
                                  return_value=({"eth0": 1500}, [], None)), \
                     patch.object(probe_ops, "_safe_read", side_effect=_reader(reads)), \
                     patch("skills.probe_ops.time.sleep"):
                    result = probe_ops.net_detail_probe(None)
                if expected is None:
                    self.assertNotIn("ephemeral_port_range", result)
                    self.assertEqual(result["gaps"]["ephemeral_port_range"], gap)
                else:
                    self.assertEqual(result["ephemeral_port_range"], expected)
                    self.assertNotIn("ephemeral_port_range", result["gaps"])


class PackagesProbeTests(unittest.TestCase):
    def test_happy_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dpkg = root / "dpkg"
            dpkg.mkdir()
            for name in ("0000", "0001", "tmp.i", "notes"):
                (dpkg / name).write_text("", encoding="utf-8")
            yum = root / "yum.repos.d"
            yum.mkdir()
            for name in ("a.repo", "b.repo", "c.conf"):
                (yum / name).write_text("", encoding="utf-8")
            (yum / "d.repo").mkdir()
            lock = root / "lock-frontend"
            lock.write_text("", encoding="utf-8")
            logs = {"lines": 30, "signals": {
                "包配置中断": 2, "包管理锁冲突": 1, "共享库加载失败": 3,
                "权限拒绝": 9, "内核崩溃": 1}}
            with patch.object(probe_ops, "_DPKG_UPDATES", dpkg), \
                 patch.object(probe_ops, "_YUM_REPOS", yum), \
                 patch.object(probe_ops, "_LOCK_FILES",
                              (str(lock), str(root / "missing1"), str(root / "missing2"))), \
                 patch("probes.journal", return_value=logs) as journal:
                result = probe_ops.packages_probe(None)

            journal.assert_called_once()
            self.assertEqual(result["dpkg_pending_updates"], 2)
            self.assertEqual(result["lock_files_present"], 1)
            self.assertEqual(result["rpm_repo_files"], 2)
            self.assertEqual(result["signals"], {
                "包配置中断": 2, "包管理锁冲突": 1, "共享库加载失败": 3})
            self.assertEqual(result["journal"],
                             {"scope": "本次启动日志（最多 120 行）", "lines": 30})
            self.assertEqual(result["gaps"], {})
            text = json.dumps(result, ensure_ascii=False)
            for secret in (str(root), "0000", "a.repo"):
                self.assertNotIn(secret, text)

    def test_missing_sources_and_log_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = (
                ({"lines": 0, "signals": {}}, "empty"),
                (subprocess.CalledProcessError(1, ["journalctl"]), "CalledProcessError"),
                ({"signals": {}}, "ValueError"),
            )
            for outcome, gap in cases:
                with self.subTest(gap=gap):
                    kwargs = ({"side_effect": outcome} if isinstance(outcome, BaseException)
                              else {"return_value": outcome})
                    with patch.object(probe_ops, "_DPKG_UPDATES", root / "no-dpkg"), \
                         patch.object(probe_ops, "_YUM_REPOS", root / "no-yum"), \
                         patch.object(probe_ops, "_LOCK_FILES", (str(root / "missing"),)), \
                         patch("probes.journal", **kwargs):
                        result = probe_ops.packages_probe(None)
                    self.assertEqual(result["gaps"], {
                        "dpkg_updates": "unavailable",
                        "rpm_repos": "unavailable",
                        "journal": gap,
                    })
                    self.assertEqual(result["lock_files_present"], 0)
                    for key in ("dpkg_pending_updates", "rpm_repo_files",
                                "signals", "journal"):
                        self.assertNotIn(key, result)
                    json.dumps(result)

    def test_bounds_and_lock_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dpkg = root / "dpkg"
            dpkg.mkdir()
            for name in ("0", "1", "2"):
                (dpkg / name).write_text("", encoding="utf-8")
            yum = root / "yum"
            yum.mkdir()
            for name in ("a.repo", "b.repo", "c.repo"):
                (yum / name).write_text("", encoding="utf-8")
            with patch.object(probe_ops, "_DPKG_UPDATES", dpkg), \
                 patch.object(probe_ops, "_YUM_REPOS", yum), \
                 patch.object(probe_ops, "_MAX_ENTRIES", 2), \
                 patch.object(probe_ops, "_present_locks", return_value=None), \
                 patch("probes.journal", return_value={"lines": 2, "signals": {}}):
                result = probe_ops.packages_probe(None)

            self.assertEqual(result["gaps"], {
                "dpkg_updates": "too_many",
                "rpm_repos": "too_many",
                "lock_files": "unavailable",
            })
            for key in ("dpkg_pending_updates", "rpm_repo_files", "lock_files_present"):
                self.assertNotIn(key, result)
            self.assertEqual(result["signals"], {})
            self.assertEqual(result["journal"]["lines"], 2)


class SecurityProbeTests(unittest.TestCase):
    def test_states_and_filtered_signals(self):
        logs = {"lines": 10, "signals": {
            "权限拒绝": 2, "PAM 认证异常": 1, "签名校验失败": 1,
            "内核崩溃": 5, "证书有效期异常": 0}}
        with patch.object(probe_ops, "_safe_read", side_effect=_reader({
                "/sys/fs/selinux/enforce": "1",
                "/sys/module/apparmor/parameters/enabled": "Y"})), \
             patch("probes.journal", return_value=logs):
            result = probe_ops.security_probe(None)

        self.assertEqual(result["selinux"], "enforcing")
        self.assertIs(result["apparmor"], True)
        self.assertEqual(result["signals"], {
            "权限拒绝": 2, "PAM 认证异常": 1, "签名校验失败": 1})
        self.assertEqual(result["journal"],
                         {"scope": "本次启动日志（最多 120 行）", "lines": 10})
        self.assertEqual(result["gaps"], {})
        json.dumps(result)

    def test_state_unknown_and_parse_errors(self):
        cases = (
            ({"enforce": "0", "apparmor": "N"},
             {"selinux": "permissive", "apparmor": False}, {}),
            ({"enforce": None, "apparmor": None}, {},
             {"selinux": "unavailable", "apparmor": "unavailable"}),
            ({"enforce": "2", "apparmor": "maybe"}, {},
             {"selinux": "unparseable", "apparmor": "unparseable"}),
            ({"enforce": "0", "apparmor": None}, {"selinux": "permissive"},
             {"apparmor": "unavailable"}),
        )
        for values, expected, gaps in cases:
            with self.subTest(values=values):
                with patch.object(probe_ops, "_safe_read", side_effect=_reader({
                        "/sys/fs/selinux/enforce": values["enforce"],
                        "/sys/module/apparmor/parameters/enabled": values["apparmor"]})), \
                     patch("probes.journal", return_value={"lines": 3, "signals": {}}):
                    result = probe_ops.security_probe(None)
                for key, value in expected.items():
                    self.assertEqual(result[key], value)
                self.assertEqual(result["gaps"], gaps)
                for key in {"selinux", "apparmor"} - set(expected):
                    self.assertNotIn(key, result)

    def test_journal_failures_are_unknown(self):
        cases = (
            ({"lines": 0, "signals": {}}, "empty"),
            (subprocess.CalledProcessError(1, ["journalctl"]), "CalledProcessError"),
            ({}, "ValueError"),
        )
        for outcome, gap in cases:
            with self.subTest(gap=gap):
                kwargs = ({"side_effect": outcome} if isinstance(outcome, BaseException)
                          else {"return_value": outcome})
                with patch.object(probe_ops, "_safe_read", side_effect=_reader({
                        "/sys/fs/selinux/enforce": "0",
                        "/sys/module/apparmor/parameters/enabled": "N"})), \
                     patch("probes.journal", **kwargs):
                    result = probe_ops.security_probe(None)
                self.assertEqual(result["gaps"]["journal"], gap)
                self.assertNotIn("signals", result)
                self.assertNotIn("journal", result)

    def test_empty_signals_with_log_lines_is_known_zero(self):
        with patch.object(probe_ops, "_safe_read", side_effect=_reader({
                "/sys/fs/selinux/enforce": "0",
                "/sys/module/apparmor/parameters/enabled": "N"})), \
             patch("probes.journal", return_value={"lines": 3, "signals": {}}):
            result = probe_ops.security_probe(None)

        self.assertEqual(result["signals"], {})
        self.assertEqual(result["journal"]["lines"], 3)
        self.assertNotIn("journal", result["gaps"])
        self.assertIs(result["apparmor"], False)


if __name__ == "__main__":
    unittest.main()
