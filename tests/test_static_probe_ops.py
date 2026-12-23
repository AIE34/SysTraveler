"""离线与模拟只读探针回归：使用内存 fixture、真实解析规则与绑定 reader，不需要 root、挂载或真实磁盘。"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
from skills import REGISTRY
from skills.probe_ops import (
    SimulationTarget,
    StaticTarget,
    _read_static,
    offline_boot_probe,
    offline_config_probe,
    offline_fstab_probe,
    offline_logs_probe,
    simulation_probe,
)


def row(path, uuid="", partuuid="", label="", protected=False):
    return {"path": path, "uuid": uuid, "partuuid": partuuid, "label": label,
            "partlabel": "", "protected": protected}


ROOT = row("/dev/sda1", uuid="ROOT-UUID", partuuid="ROOT-PART", label="root")
DATA = row("/dev/sdb1", uuid="DATA-UUID", partuuid="DATA-PART", label="data")
ESP = row("/dev/sdc1", uuid="ESP-UUID", partuuid="ESP-PART", label="EFI")
SWAP = row("/dev/sdd1", uuid="SWAP-UUID", partuuid="SWAP-PART", label="swap")
ROWS = (ROOT, DATA, ESP, SWAP)
ROOT_TARGET = "/dev/sda1"


def static_target(files, *, rows=ROWS, target=ROOT_TARGET, mode="offline", copy=False, reader=None):
    calls = []

    def read(name):
        calls.append(name)
        return files.get(name)

    ctx = StaticTarget(read if reader is None else reader, mode=mode, rows=rows, target=target, copy=copy)
    return ctx, calls


def dump(value):
    return json.dumps(value, ensure_ascii=False)


class TargetContracts(unittest.TestCase):
    def test_static_target_requires_bound_reader_and_valid_fields(self):
        for kwargs in ({"reader": None}, {"reader": lambda name: None, "mode": "live"},
                       {"reader": lambda name: None, "rows": ["not-a-row"]},
                       {"reader": lambda name: None, "rows": None},
                       {"reader": lambda name: None, "target": 123},
                       {"reader": lambda name: None, "filesystem": []},
                       {"reader": lambda name: None, "copy": "yes"},
                       {"reader": lambda name: None, "mode": "local_static", "copy": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                StaticTarget(**kwargs)

    def test_static_target_keeps_binding_and_normalizes_rows(self):
        rows = [ROOT]
        ctx = StaticTarget(lambda name: None, rows=rows, target=ROOT_TARGET,
                           filesystem={"Filesystem state": "clean"})
        rows.append(DATA)
        self.assertEqual(ctx.rows, (ROOT,))
        self.assertEqual(ctx.target, ROOT_TARGET)
        self.assertEqual(ctx.mode, "offline")
        self.assertFalse(ctx.copy)
        self.assertEqual(ctx.filesystem, {"Filesystem state": "clean"})
        # 未绑定 target 时归一为空串，供规则判断“未知”，不误当根路径。
        self.assertEqual(StaticTarget(lambda name: None, target=None).target, "")

    def test_simulation_target_requires_real_simulation_mode(self):
        for bad in (None, [], "text", {"mode": "offline"}, {"silent_seconds": 0},
                    {"mode": "live", "silent_seconds": 0}):
            with self.subTest(report=bad), self.assertRaises(ValueError):
                SimulationTarget(bad)
        self.assertIsNotNone(SimulationTarget({"mode": "simulation", "silent_seconds": 0}))
        with self.assertRaises(ValueError):
            SimulationTarget({"mode": "simulation"}, mode="offline")
        report = {"mode": "simulation", "silent_seconds": 0, "serial_signals": []}
        ctx = SimulationTarget(report)
        report["mode"] = "offline"
        report["serial_signals"] = ["篡改"]
        self.assertEqual(ctx.report["mode"], "simulation")
        self.assertEqual(ctx.report["serial_signals"], [])


class ReadStatic(unittest.TestCase):
    def test_only_fixed_relative_paths_reach_reader(self):
        called = []
        ctx = StaticTarget(lambda name: called.append(name) or "")
        for bad in ("/etc/fstab", "../etc/passwd", "etc/../etc/fstab", "boot/../../etc/passwd",
                    "etc/fstab\x00", "etc\\fstab", "proc/self/environ", "etc/fstab\n",
                    "etc/" + "a" * 201, "", None, 7):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                _read_static(ctx, bad)
        self.assertEqual(called, [])
        self.assertEqual(_read_static(ctx, "etc/fstab"), "")
        self.assertEqual(called, ["etc/fstab"])

    def test_unreadable_and_invalid_reader_results(self):
        def denied(name):
            raise OSError("permission denied")

        def changed(name):
            raise ValueError("离线目标已变化")

        self.assertIsNone(_read_static(StaticTarget(lambda name: None), "etc/fstab"))
        self.assertIsNone(_read_static(StaticTarget(denied), "etc/fstab"))
        with self.assertRaises(ValueError):
            _read_static(StaticTarget(changed), "etc/fstab")
        with self.assertRaises(ValueError):
            _read_static(StaticTarget(lambda name: {"unit": "a.service"}), "etc/fstab")
        with self.assertRaises(ValueError):
            _read_static(None, "etc/fstab")

    def test_text_is_bounded_not_truncated(self):
        exact = "x" * 65536
        over = "x" * 65537
        self.assertEqual(len(_read_static(StaticTarget(lambda name: exact), "var/log/syslog")), 65536)
        self.assertIsNone(_read_static(StaticTarget(lambda name: over), "var/log/syslog"))


class FstabProbe(unittest.TestCase):
    def test_real_parse_extracts_mounts_swap_and_esp(self):
        files = {"etc/fstab": """# /etc/fstab
UUID=ROOT-UUID / ext4 defaults 0 1
UUID=DATA-UUID /home ext4 defaults 0 2
UUID=ESP-UUID /boot/efi vfat umask=0077 0 2
UUID=SWAP-UUID none swap sw 0 0
"""}
        ctx, calls = static_target(files)
        result = offline_fstab_probe(ctx)
        self.assertEqual(calls, ["etc/fstab", "etc/crypttab"])
        self.assertEqual(result["scope"], "static")
        self.assertEqual(result["mode"], "offline")
        self.assertFalse(result["copy"])
        self.assertEqual(result["runtime"], "unknown")
        self.assertTrue(result["readable"])
        self.assertEqual(result["status"], "clear")
        self.assertEqual(result["entries"], 4)
        self.assertEqual(result["risk_count"], 0)
        self.assertEqual(result["clue_count"], 0)
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["signals"], [])
        self.assertEqual(result["swap_entries"], 1)
        self.assertEqual(result["esp_entries"], 1)
        self.assertEqual(result["swap_issues"], [])
        self.assertEqual(result["esp_issues"], [])
        self.assertEqual([(c["line"], c["mount"]) for c in result["checks"]],
                         [(2, "/"), (3, "/home"), (4, "/boot/efi"), (5, "none")])
        self.assertFalse(result["gaps"])

    def test_missing_duplicate_syntax_are_extracted_without_raw_references(self):
        files = {"etc/fstab": """# comment
UUID=ROOT-UUID / ext4 defaults 0 1
UUID=DATA-UUID /home ext4 defaults 0 2
UUID=DATA-UUID /home ext4 defaults 0 2
UUID=ABSENT-UUID /old ext4 defaults 0 2
broken
"""}
        result = offline_fstab_probe(static_target(files)[0])
        self.assertEqual(result["status"], "risk")
        self.assertEqual(result["entries"], 5)
        self.assertEqual(result["reasons"], ["duplicate", "missing", "syntax"])
        self.assertEqual(result["risk_count"], 3)
        by_mount = {(c["line"], c["mount"]): c for c in result["checks"]}
        self.assertEqual(by_mount[(5, "/old")]["reasons"], ["missing"])
        self.assertEqual(by_mount[(5, "/old")]["status"], "risk")
        self.assertIn("duplicate", by_mount[(4, "/home")]["reasons"])
        self.assertIn("syntax", by_mount[(6, "")]["reasons"])
        # 不返回原始引用、UUID、设备路径或匹配清单。
        text = dump(result)
        for raw in ("ROOT-UUID", "DATA-UUID", "ABSENT-UUID", "matches", "reference"):
            self.assertNotIn(raw, text)
        self.assertIn("missing", result["signals"])
        self.assertIn("duplicate", result["signals"])
        self.assertIn("syntax", result["signals"])

    def test_syntax_line_arbitrary_token_is_not_echoed(self):
        files = {"etc/fstab": "UUID=ROOT-UUID / ext4 defaults 0 1\nUUID=ROOT-UUID SECRETTOKEN\n"}
        result = offline_fstab_probe(static_target(files)[0])
        check = next(c for c in result["checks"] if c["line"] == 2)
        self.assertEqual(check["reasons"], ["syntax"])
        self.assertEqual(check["mount"], "")
        self.assertNotIn("SECRETTOKEN", dump(result))
        self.assertIn("syntax", result["signals"])

    def test_optional_missing_is_clue_and_optional_signal(self):
        files = {"etc/fstab": """UUID=ROOT-UUID / ext4 defaults 0 1
UUID=GONE-UUID /backup ext4 nofail 0 2
"""}
        result = offline_fstab_probe(static_target(files)[0])
        self.assertEqual(result["status"], "clue")
        self.assertEqual(result["risk_count"], 0)
        self.assertEqual(result["clue_count"], 1)
        self.assertEqual(result["reasons"], ["missing"])
        check = next(c for c in result["checks"] if c["mount"] == "/backup")
        self.assertTrue(check["optional"])
        self.assertIn("missing", result["signals"])
        self.assertIn("optional", result["signals"])

    def test_protected_only_for_offline_not_local_static(self):
        files = {"etc/fstab": "UUID=ROOT-UUID / ext4 defaults 0 1\nUUID=DATA-UUID /mnt ext4 defaults 0 2\n"}
        rows = (ROOT, row("/dev/sdb1", uuid="DATA-UUID", protected=True))
        offline = offline_fstab_probe(static_target(files, rows=rows)[0])
        local = offline_fstab_probe(static_target(files, rows=rows, mode="local_static")[0])
        check = next(c for c in offline["checks"] if c["mount"] == "/mnt")
        self.assertEqual(check["reasons"], ["protected"])
        self.assertEqual(check["status"], "risk")
        self.assertIn("protected", offline["signals"])
        self.assertTrue(all(c["status"] == "clear" for c in local["checks"]))
        self.assertEqual(local["status"], "clear")
        self.assertEqual(local["mode"], "local_static")
        self.assertNotIn("protected", local["signals"])

    def test_root_identity_risk_and_missing_target_downgrades_to_unknown(self):
        files = {"etc/fstab": "UUID=DATA-UUID / ext4 defaults 0 1\n"}
        mismatch = offline_fstab_probe(static_target(files, rows=(ROOT, DATA), target=ROOT_TARGET)[0])
        check = mismatch["checks"][0]
        self.assertEqual(check["reasons"], ["identity"])
        self.assertEqual(mismatch["status"], "risk")
        self.assertIn("identity", mismatch["signals"])
        unknown = offline_fstab_probe(static_target(files, rows=(ROOT, DATA), target="")[0])
        check = unknown["checks"][0]
        self.assertEqual(check["reasons"], ["inventory"])
        self.assertEqual(check["status"], "unknown")
        self.assertEqual(unknown["status"], "unknown")
        self.assertEqual(unknown["risk_count"], 0)
        self.assertEqual(unknown["signals"], [])
        self.assertTrue(any("目标根标识" in gap for gap in unknown["gaps"]))

    def test_without_rows_every_reference_is_unknown_not_risk(self):
        files = {"etc/fstab": """UUID=ROOT-UUID / ext4 defaults 0 1
UUID=MISSING /data ext4 defaults 0 2
"""}
        result = offline_fstab_probe(static_target(files, rows=())[0])
        self.assertTrue(result["readable"])
        self.assertEqual(result["entries"], 2)
        self.assertEqual(result["risk_count"], 0)
        self.assertEqual(result["unknown_count"], 2)
        self.assertEqual(result["reasons"], ["inventory"])
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["signals"], [])
        self.assertTrue(any("设备清单" in gap for gap in result["gaps"]))

    def test_unreadable_and_empty_fstab_do_not_report_zero_counts(self):
        missing = offline_fstab_probe(static_target({})[0])
        self.assertFalse(missing["readable"])
        self.assertEqual(missing["status"], "unknown")
        for key in ("entries", "risk_count", "clue_count", "unknown_count", "swap_entries",
                    "esp_entries", "crypttab_entries"):
            self.assertIsNone(missing[key], key)
        self.assertIsNone(missing["reasons"])
        self.assertEqual(missing["checks"], [])
        self.assertFalse(missing["crypttab"]["readable"])
        self.assertIsNone(missing["crypttab"]["risk_count"])
        empty = offline_fstab_probe(static_target({"etc/fstab": "", "etc/crypttab": ""})[0])
        self.assertTrue(empty["readable"])
        self.assertEqual(empty["entries"], 0)
        self.assertEqual(empty["status"], "unknown")
        self.assertEqual(empty["summary"], "没有可核对的挂载条目")
        self.assertEqual(empty["checks"], [])
        self.assertEqual(empty["reasons"], [])
        # 可读的空 crypttab 是已知 0 项，不是未知。
        self.assertTrue(empty["crypttab_readable"])
        self.assertEqual(empty["crypttab_entries"], 0)
        self.assertEqual(empty["crypttab"]["entries"], 0)
        self.assertEqual(empty["crypttab"]["risk_count"], 0)

    def test_crypttab_actual_parse_and_secret_keyfile_never_returned(self):
        files = {
            "etc/fstab": "UUID=ROOT-UUID / ext4 defaults 0 1\n",
            "etc/crypttab": """# map encrypted volumes
cryptroot UUID=ROOT-UUID /root/KEYFILE_SECRET luks,discard
cryptdata UUID=NOPE-UUID none luks
cryptplain UUID=SWAP-UUID none plain
cryptroot UUID=ROOT-UUID none luks
brokenline
""",
        }
        result = offline_fstab_probe(static_target(files)[0])
        crypt = result["crypttab"]
        self.assertTrue(crypt["readable"])
        self.assertEqual(crypt["entries"], 5)
        self.assertEqual(crypt["mappings"], ["cryptroot", "cryptdata", "cryptplain"])
        self.assertEqual(crypt["luks"], ["cryptdata", "cryptroot"])
        self.assertEqual(crypt["risk_count"], 3)
        self.assertEqual(crypt["luks_issue_count"], 2)
        issues = {(item["line"], item["issue"]) for item in crypt["issues"]}
        self.assertIn((3, "crypttab 源设备未在可见清单中匹配"), issues)
        self.assertIn((5, "crypttab 映射名重复"), issues)
        self.assertIn((6, "crypttab 条目缺少源设备"), issues)
        self.assertIn("crypttab", result["signals"])
        self.assertIn("luks", result["signals"])
        text = dump(result)
        for secret in ("KEYFILE_SECRET", "luks,discard", "none plain"):
            self.assertNotIn(secret, text)

    def test_crypttab_source_unknown_without_inventory(self):
        files = {"etc/fstab": "UUID=ROOT-UUID / ext4 defaults 0 1\n",
                 "etc/crypttab": "cryptroot UUID=ROOT-UUID none luks\n"}
        result = offline_fstab_probe(static_target(files, rows=())[0])
        crypt = result["crypttab"]
        self.assertEqual(crypt["entries"], 1)
        self.assertEqual(crypt["risk_count"], 0)
        self.assertEqual(crypt["inventory_refs"], 1)
        self.assertNotIn("crypttab", result["signals"])
        self.assertTrue(any("crypttab" in gap for gap in result["gaps"]))
        self.assertEqual(result["status"], "unknown")

    def test_swap_and_esp_issues_use_real_lines(self):
        files = {"etc/fstab": """UUID=ROOT-UUID / ext4 defaults 0 1
UUID=SWAP-MISSING none swap sw 0 0
UUID=ESP-MISSING /boot/efi vfat defaults 0 2
UUID=DATA-UUID /efi ext4 defaults 0 2
"""}
        result = offline_fstab_probe(static_target(files, rows=(ROOT, DATA))[0])
        self.assertEqual(result["swap_entries"], 1)
        self.assertEqual(result["esp_entries"], 2)
        self.assertEqual([item["line"] for item in result["swap_issues"]], [2])
        self.assertEqual({item["line"] for item in result["esp_issues"]}, {3, 4})
        self.assertEqual(result["status"], "risk")
        self.assertIn("swap", result["signals"])
        self.assertIn("esp", result["signals"])

    def test_large_fstab_is_parsed_but_sample_is_bounded(self):
        lines = ["UUID=ROOT-UUID / ext4 defaults 0 1"]
        lines += [f"UUID=ROOT-UUID /mnt/data{i} ext4 defaults 0 2" for i in range(70)]
        result = offline_fstab_probe(static_target({"etc/fstab": "\n".join(lines) + "\n"})[0])
        self.assertEqual(result["entries"], 71)
        self.assertEqual(len(result["checks"]), 64)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["status"], "clear")

    def test_reader_target_change_propagates(self):
        def changed(name):
            raise ValueError("离线目标已变化")

        with self.assertRaises(ValueError):
            offline_fstab_probe(StaticTarget(changed, rows=ROWS, target=ROOT_TARGET))


class BootProbe(unittest.TestCase):
    GRUB = """menuentry 'Ubuntu' {
  linux /boot/vmlinuz-6.8 root=UUID=ROOT-UUID ro quiet splash
  initrd /boot/initrd.img-6.8
}
"""
    DEFAULT = """GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"
GRUB_CMDLINE_LINUX="console=ttyS0,115200n8 resume=UUID=SWAP-UUID"
"""
    ENV = "# GRUB Environment Block\nsaved_entry=gnulinux-advanced-abc\n# padding\n"

    def files(self, **overrides):
        files = {"boot/grub/grub.cfg": self.GRUB, "etc/default/grub": self.DEFAULT,
                 "boot/grub/grubenv": self.ENV}
        files.update(overrides)
        return files

    def test_real_parse_clear_with_actual_names_and_only_fixed_paths(self):
        ctx, calls = static_target(self.files())
        result = offline_boot_probe(ctx)
        self.assertEqual(calls, ["boot/grub/grub.cfg", "etc/default/grub", "boot/grub/grubenv"])
        self.assertEqual(result["scope"], "static")
        self.assertEqual(result["runtime"], "unknown")
        self.assertEqual(result["status"], "clear")
        self.assertEqual(result["grub_config"], "boot/grub/grub.cfg")
        self.assertEqual(result["kernels"], ["vmlinuz-6.8"])
        self.assertEqual(result["initrds"], ["initrd.img-6.8"])
        self.assertEqual(result["kernel_entries"], 1)
        self.assertEqual(result["initrd_entries"], 1)
        self.assertEqual(result["root"]["references"], 1)
        self.assertTrue(result["root"]["matched"])
        self.assertEqual(result["root"]["mismatched_lines"], [])
        self.assertTrue(result["has_default_grub"])
        self.assertEqual(result["cmdline"]["issues"], [])
        self.assertTrue(result["grubenv_valid"])
        self.assertEqual(result["grubenv"]["saved_entry"], "gnulinux-advanced-abc")
        self.assertEqual(result["grubenv"]["entries"], 1)
        self.assertEqual(result["signals"], [])
        self.assertEqual(result["gaps"], [])
        self.assertFalse(result["truncated"])
        self.assertIn("未验证内核/initrd 文件是否存在", result["limits"])

    def test_kernel_root_mismatch_is_risk_but_never_echoes_raw_value(self):
        grub = """menuentry 'bad' {
  linux /boot/vmlinuz-6.8 root=UUID=OTHER-SECRET ro
  initrd /boot/initrd.img-6.8
}
"""
        result = offline_boot_probe(static_target(self.files(**{"boot/grub/grub.cfg": grub}))[0])
        self.assertEqual(result["status"], "risk")
        self.assertEqual(result["kernels"], ["vmlinuz-6.8"])
        self.assertFalse(result["root"]["matched"])
        self.assertTrue(result["root"]["kernel_mismatch"])
        self.assertEqual(result["root"]["mismatched_lines"], [2])
        self.assertIn("rootfs", result["signals"])
        self.assertIn("boot.grub", result["signals"])
        self.assertNotIn("OTHER-SECRET", dump(result))
        self.assertNotIn("OTHER-SECRET", result["summary"])

    def test_cmdline_root_mismatch_resume_and_console_checks(self):
        root_bad = 'GRUB_CMDLINE_LINUX="root=UUID=OTHER-SECRET quiet"\n'
        result = offline_boot_probe(static_target(self.files(**{"etc/default/grub": root_bad}))[0])
        self.assertEqual(result["status"], "risk")
        self.assertTrue(result["root"]["cmdline_mismatch"])
        self.assertFalse(result["root"]["matched"])
        self.assertIn("rootfs", result["signals"])
        self.assertIn("cmdline", result["signals"])
        self.assertNotIn("OTHER-SECRET", dump(result))
        resume_bad = 'GRUB_CMDLINE_LINUX="resume=UUID=GONE-SECRET console=bad,port"\n'
        result = offline_boot_probe(static_target(self.files(**{"etc/default/grub": resume_bad}))[0])
        self.assertEqual(result["status"], "clue")
        self.assertEqual(result["cmdline"]["issue_count"], 2)
        self.assertEqual({item["line"] for item in result["cmdline"]["issues"]}, {1})
        self.assertIn("cmdline", result["signals"])
        self.assertNotIn("GONE-SECRET", dump(result))

    def test_unpaired_quote_in_default_grub_is_clue(self):
        result = offline_boot_probe(static_target(self.files(**{
            "etc/default/grub": 'GRUB_CMDLINE_LINUX="quiet\n'}))[0])
        self.assertEqual(result["status"], "clue")
        self.assertIn("cmdline", result["signals"])
        self.assertGreaterEqual(result["cmdline"]["issue_count"], 1)
        self.assertTrue(result["has_default_grub"])

    def test_grubenv_invalid_header_and_malformed_lines(self):
        env = "corrupt header\nsaved_entry=ok\nbad line\n"
        result = offline_boot_probe(static_target(self.files(**{"boot/grub/grubenv": env}))[0])
        self.assertEqual(result["status"], "clue")
        self.assertFalse(result["grubenv_valid"])
        self.assertIn("grub_env", result["signals"])
        self.assertEqual(result["grubenv"]["entries"], 1)
        self.assertEqual(result["grubenv"]["saved_entry"], "ok")
        self.assertEqual({item["line"] for item in result["grubenv"]["issues"]}, {1, 3})

    def test_unreadable_and_empty_boot_config_are_unknown_not_zero(self):
        result = offline_boot_probe(static_target({})[0])
        self.assertEqual(result["status"], "unknown")
        self.assertFalse(result["readable"])
        self.assertIsNone(result["grub_config"])
        self.assertIsNone(result["kernel_entries"])
        self.assertIsNone(result["initrd_entries"])
        self.assertIsNone(result["has_default_grub"])
        self.assertIsNone(result["grubenv_valid"])
        self.assertIsNone(result["root"]["references"])
        self.assertIsNone(result["root"]["matched"])
        self.assertIsNone(result["grubenv"]["saved_entry"])
        self.assertEqual(result["signals"], [])
        self.assertTrue(any("未读取到" in gap for gap in result["gaps"]))
        empty = offline_boot_probe(static_target({"boot/grub/grub.cfg": "",
                                                  "etc/default/grub": ""})[0])
        self.assertTrue(empty["readable"])
        self.assertEqual(empty["grub_config"], "boot/grub/grub.cfg")
        self.assertEqual(empty["kernel_entries"], 0)
        self.assertEqual(empty["initrd_entries"], 0)
        self.assertEqual(empty["status"], "unknown")
        self.assertFalse(empty["has_default_grub"])
        self.assertIsNone(empty["grubenv_valid"])
        self.assertIn("GRUB 主配置为空", empty["gaps"])

    def test_grub2_fallback_and_grubenv_fallback(self):
        files = {"boot/grub2/grub.cfg": self.GRUB,
                 "etc/default/grub": self.DEFAULT,
                 "boot/grub2/grubenv": self.ENV}
        result = offline_boot_probe(static_target(files)[0])
        self.assertEqual(result["grub_config"], "boot/grub2/grub.cfg")
        self.assertEqual(result["grubenv"]["path"], "boot/grub2/grubenv")
        self.assertEqual(result["status"], "clear")

    def test_missing_root_and_dynamic_refs_are_unknown_not_clear(self):
        no_root = """menuentry 'x' {
  linux /boot/vmlinuz-6.8 ro quiet
  initrd /boot/initrd.img-6.8
}
"""
        result = offline_boot_probe(static_target(self.files(**{"boot/grub/grub.cfg": no_root}))[0])
        self.assertEqual(result["kernels"], ["vmlinuz-6.8"])
        self.assertFalse(result["root"]["matched"])
        self.assertEqual(result["root"]["unverified_lines"], [2])
        self.assertEqual(result["status"], "unknown")
        self.assertTrue(any("根分区引用" in gap for gap in result["gaps"]))
        dynamic = """menuentry 'x' {
  linux /boot/vmlinuz-$ver root=$root ro
  initrd /boot/initrd.img-6.8
}
"""
        result = offline_boot_probe(static_target(self.files(**{"boot/grub/grub.cfg": dynamic}))[0])
        self.assertEqual(result["status"], "unknown")
        self.assertIn("boot.grub", result["signals"])
        self.assertEqual(result["unresolved_lines"], [2])
        # 有 rows 但未提供 target/清单中无目标根时同样只是未知。
        result = offline_boot_probe(static_target(self.files(), rows=())[0])
        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["root"]["matched"])
        self.assertEqual(result["signals"], [])

    def test_missing_initrd_is_clue_and_no_kernel_is_unknown(self):
        no_initrd = """menuentry 'x' {
  linux /boot/vmlinuz-6.8 root=UUID=ROOT-UUID ro
}
"""
        result = offline_boot_probe(static_target(self.files(**{"boot/grub/grub.cfg": no_initrd}))[0])
        self.assertEqual(result["status"], "clue")
        self.assertEqual(result["initrd_entries"], 0)
        self.assertEqual(result["initrds"], [])
        self.assertIn("initramfs", result["signals"])
        self.assertTrue(any("initrd" in gap for gap in result["gaps"]))
        no_kernel = "menuentry 'x' {\n  chainloader +1\n}\n"
        result = offline_boot_probe(static_target(self.files(**{"boot/grub/grub.cfg": no_kernel}))[0])
        self.assertEqual(result["kernel_entries"], 0)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("boot.grub", result["signals"])

def clean_config(**overrides):
    files = {
        "etc/hostname": "myhost\n",
        "etc/hosts": "127.0.0.1 localhost\n127.0.1.1 myhost\n",
        "etc/resolv.conf": "nameserver 223.5.5.5\nnameserver 1.1.1.1\n",
        "etc/ssh/sshd_config": "Port 22\nPermitRootLogin no\n",
        "etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
        "etc/default/keyboard": "XKBLAYOUT=us\n",
        "etc/systemd/timesyncd.conf": "[Time]\nNTP=ntp.aliyun.com\n",
        "etc/logrotate.conf": "rotate 4\n",
        "etc/default/console-setup": "CHARMAP=UTF-8\n",
    }
    files.update(overrides)
    return files


class ConfigProbe(unittest.TestCase):
    def test_clean_config_extracts_facts_without_raw_content(self):
        ctx, calls = static_target(clean_config())
        result = offline_config_probe(ctx)
        self.assertEqual(result["scope"], "static")
        self.assertEqual(result["runtime"], "unknown")
        self.assertEqual(result["status"], "clear")
        self.assertEqual(result["config_issues"], [])
        self.assertEqual(result["rules_checked"], 5)
        self.assertEqual(result["resolv_nameservers"], 2)
        self.assertTrue(result["hosts_has_localhost"])
        self.assertTrue(result["hosts_maps_hostname"])
        self.assertTrue(result["hostname_readable"])
        self.assertTrue(result["sshd_config_readable"])
        self.assertEqual(result["sshd"]["ports"], [22])
        self.assertEqual(result["sshd"]["issues"], [])
        self.assertTrue(result["sudoers_readable"])
        self.assertEqual(result["signals"], [])
        self.assertEqual(result["gaps"], [])
        self.assertEqual([item["line"] for item in result["sshd"]["issues"]], [])
        for path in ("etc/hosts", "etc/hostname", "etc/resolv.conf", "etc/ssh/sshd_config",
                     "etc/sudoers", "etc/default/keyboard", "etc/logrotate.conf"):
            self.assertIn(path, result["files_readable"])
        # 只请求固定路径，且结果不泄露文件内容。
        self.assertTrue(all(path.startswith(("etc/", "usr/lib/")) for path in calls))
        self.assertNotIn("etc/../etc/shadow", calls)
        text = dump(result)
        for raw in ("myhost", "223.5.5.5", "PermitRootLogin", "root ALL", "ntp.aliyun.com"):
            self.assertNotIn(raw, text)

    def test_real_remedies_rules_report_keys_and_labels(self):
        files = clean_config(**{"etc/hostname": "bad_host!\n",
                                "etc/default/keyboard": "XKBLAYOUT=bad-layout!\n"})
        result = offline_config_probe(static_target(files)[0])
        self.assertEqual(result["status"], "risk")
        self.assertEqual(set(result["config_issues"]), {"hostname", "keyboard"})
        self.assertIn("主机名错误", result["summary"])
        self.assertIn("键盘布局错误", result["summary"])
        self.assertTrue({"hostname", "keyboard"} <= set(result["signals"]))

    def test_hosts_resolv_and_sshd_static_checks(self):
        no_map = clean_config(**{"etc/hosts": "127.0.0.1 localhost\n"})
        result = offline_config_probe(static_target(no_map)[0])
        self.assertEqual(result["status"], "clue")
        self.assertTrue(result["hosts_has_localhost"])
        self.assertFalse(result["hosts_maps_hostname"])
        self.assertIn("hosts_map", result["signals"])
        empty_hosts = offline_config_probe(static_target(clean_config(**{
            "etc/hosts": "# empty\n"}))[0])
        self.assertFalse(empty_hosts["hosts_has_localhost"])
        self.assertEqual(empty_hosts["hosts"]["issue_count"], 2)
        self.assertIn("hosts_map", empty_hosts["signals"])

        resolv_empty = offline_config_probe(static_target(clean_config(**{
            "etc/resolv.conf": "# no nameserver\n"}))[0])
        self.assertEqual(resolv_empty["status"], "clue")
        self.assertEqual(resolv_empty["resolv_nameservers"], 0)
        self.assertIn("resolv_broken", resolv_empty["signals"])

        resolv_none = offline_config_probe(static_target(clean_config(**{
            "etc/resolv.conf": None}))[0])
        self.assertIsNone(resolv_none["resolv_nameservers"])
        self.assertNotIn("resolv_broken", resolv_none["signals"])
        self.assertTrue(any("resolv.conf" in gap for gap in resolv_none["gaps"]))

        sshd = clean_config(**{"etc/ssh/sshd_config":
                               "Port 22 # primary\nPort 2222\nAuthorizedKeysFile SECRETPATH\n"})
        good = offline_config_probe(static_target(sshd)[0])
        self.assertEqual(good["sshd"]["ports"], [22, 2222])
        self.assertEqual(good["sshd"]["issues"], [])
        self.assertNotIn("sshd_config", good["signals"])
        self.assertNotIn("SECRETPATH", dump(good))
        bad = clean_config(**{"etc/ssh/sshd_config":
                              "Port 70000\nBadDirective\nBad_Directive SECRETTOKEN\nPort 22\n"})
        result = offline_config_probe(static_target(bad)[0])
        self.assertEqual(result["status"], "clue")
        self.assertEqual(result["sshd"]["ports"], [22])
        self.assertEqual({item["line"] for item in result["sshd"]["issues"]}, {1, 2, 3})
        self.assertIn("sshd_config", result["signals"])
        for raw in ("BadDirective", "Bad_Directive", "SECRETTOKEN"):
            self.assertNotIn(raw, dump(result))

    def test_unreadable_config_is_unknown_not_clear(self):
        result = offline_config_probe(static_target({})[0])
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["config_issues"], [])
        self.assertEqual(result["files_readable"], [])
        self.assertEqual(result["rules_checked"], 0)
        self.assertIsNone(result["resolv_nameservers"])
        self.assertIsNone(result["hosts_has_localhost"])
        self.assertIsNone(result["hosts_maps_hostname"])
        self.assertFalse(result["hostname_readable"])
        self.assertFalse(result["sshd_config_readable"])
        self.assertFalse(result["sshd"]["readable"])
        self.assertIsNone(result["sshd"]["issue_count"])
        self.assertFalse(result["sudoers_readable"])
        self.assertEqual(result["signals"], [])
        self.assertTrue(any("未读取到可巡检的配置规则文件" in gap for gap in result["gaps"]))

    def test_copy_and_local_static_modes_are_explicit(self):
        copy = offline_config_probe(static_target(clean_config(), copy=True)[0])
        self.assertEqual(copy["scope"], "static")
        self.assertTrue(copy["copy"])
        local = offline_config_probe(static_target(clean_config(), mode="local_static")[0])
        self.assertEqual(local["mode"], "local_static")
        self.assertFalse(local["copy"])
        self.assertEqual(local["runtime"], "unknown")


class LogsProbe(unittest.TestCase):
    def test_history_scope_counts_codes_last_seen_without_raw_lines(self):
        files = {
            "var/log/syslog": (
                "2026-12-20T10:00:00+08:00 host kernel: kernel panic - not syncing SECRETTOKEN\n"
                "2026-12-20T10:01:00+08:00 host kernel: I/O error, dev sda\n"),
            "var/log/kern.log": "Dec 20 10:02:00 host kernel: I/O error, dev sdb\n",
            "var/log/boot.log": "nothing matched here\n",
        }
        ctx, calls = static_target(files)
        result = offline_logs_probe(ctx)
        self.assertEqual(calls, ["var/log/syslog", "var/log/messages",
                                 "var/log/kern.log", "var/log/boot.log"])
        self.assertEqual(result["scope"], "history")
        self.assertEqual(result["mode"], "offline")
        self.assertEqual(result["runtime"], "unknown")
        self.assertEqual(result["status"], "clue")
        self.assertEqual(result["sources"], ["var/log/syslog", "var/log/kern.log", "var/log/boot.log"])
        self.assertEqual(result["missing"], ["var/log/messages"])
        self.assertEqual(result["signals"], {"内核崩溃": 1, "存储 I/O 错误": 2})
        self.assertEqual(result["codes"], ["io_error", "panic"])
        detail = {(item["signal"], item["source"]): item for item in result["detail"]}
        self.assertEqual(detail[("内核崩溃", "var/log/syslog")]["last"], "2026-12-20T10:00:00+08:00")
        self.assertEqual(detail[("存储 I/O 错误", "var/log/syslog")]["last"], "2026-12-20T10:01:00+08:00")
        self.assertEqual(detail[("存储 I/O 错误", "var/log/kern.log")]["last"], "Dec 20 10:02:00")
        self.assertEqual(detail[("存储 I/O 错误", "var/log/kern.log")]["code"], "io_error")
        self.assertTrue(any("messages" in gap for gap in result["gaps"]))
        text = dump(result)
        for raw in ("SECRETTOKEN", "dev sda", "dev sdb", "nothing matched"):
            self.assertNotIn(raw, text)

    def test_rotated_logs_are_not_read(self):
        files = {"var/log/syslog.1": "kernel panic - not syncing\n",
                 "var/log/syslog": "clean line\n"}
        ctx, calls = static_target(files)
        result = offline_logs_probe(ctx)
        self.assertEqual(calls, ["var/log/syslog", "var/log/messages",
                                 "var/log/kern.log", "var/log/boot.log"])
        self.assertEqual(result["sources"], ["var/log/syslog"])
        self.assertEqual(result["signals"], {})
        self.assertEqual(result["codes"], [])
        self.assertEqual(result["status"], "clear")

    def test_no_readable_logs_is_unknown_not_zero(self):
        result = offline_logs_probe(static_target({})[0])
        self.assertEqual(result["scope"], "history")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["sources"], [])
        self.assertEqual(len(result["missing"]), 4)
        self.assertIsNone(result["signals"])
        self.assertIsNone(result["codes"])
        self.assertIsNone(result["detail"])
        self.assertTrue(any("未取得" in gap for gap in result["gaps"]))

    def test_no_match_but_timestampless_match(self):
        result = offline_logs_probe(static_target({"var/log/syslog": "kernel panic - not syncing\n"})[0])
        self.assertEqual(result["status"], "clue")
        self.assertEqual(result["detail"][0]["last"], "时间未知")
        self.assertEqual(result["codes"], ["panic"])
        self.assertEqual(result["missing"], ["var/log/messages", "var/log/kern.log", "var/log/boot.log"])

class SimulationProbe(unittest.TestCase):
    def test_production_fields_and_controlled_codes(self):
        report = {
            "mode": "simulation",
            "silent_seconds": 75.5,
            "skills": [{"id": "guest.boot", "status": "risk", "summary": "内核崩溃",
                        "evidence": ["内核崩溃"]}],
            "serial_signals": ["模拟根设备不可见", "内核崩溃"],
            "serial_text": "SECRETSERIAL", "cmdline": "SECRETCMD",
            "stage": "内核已加载", "firmware": "FAKEFW", "controller": "FAKECTL",
        }
        result = simulation_probe(SimulationTarget(report))
        self.assertEqual(result["scope"], "simulation")
        self.assertEqual(result["mode"], "simulation")
        self.assertEqual(result["runtime"], "unknown")
        self.assertEqual(result["stage"], "内核崩溃")
        self.assertEqual(result["silent_seconds"], 75.5)
        self.assertTrue(result["silent"])
        self.assertEqual(result["serial_signals"], ["模拟根设备不可见", "内核崩溃"])
        self.assertEqual(result["codes"], ["panic", "silent", "virt_controller"])
        self.assertEqual(result["status"], "risk")
        self.assertEqual(result["gaps"], [])
        self.assertFalse(result["truncated"])
        text = dump(result)
        for raw in ("SECRETSERIAL", "SECRETCMD", "FAKEFW", "FAKECTL", "内核已加载"):
            self.assertNotIn(raw, text)
        self.assertNotIn("firmware", result)
        self.assertNotIn("controller", result)

    def test_stage_and_silent_thresholds(self):
        def report(stage, silent):
            skills = [{"id": "guest.boot", "evidence": [stage]}] if stage else []
            return {"mode": "simulation", "silent_seconds": silent, "skills": skills,
                    "serial_signals": []}

        clue = simulation_probe(SimulationTarget(report("已出现串口登录提示", 0)))
        self.assertEqual(clue["status"], "clue")
        self.assertEqual(clue["stage"], "已出现串口登录提示")
        self.assertFalse(clue["silent"])
        self.assertEqual(clue["codes"], [])
        self.assertEqual(clue["gaps"], [])
        waiting = simulation_probe(SimulationTarget(report(None, 0)))
        self.assertEqual(waiting["status"], "unknown")
        self.assertEqual(waiting["codes"], [])
        self.assertEqual(waiting["gaps"], ["未解析到启动阶段（skills 中缺少 guest.boot 证据）"])
        just_waiting = simulation_probe(SimulationTarget(report(None, 59.9)))
        self.assertFalse(just_waiting["silent"])
        self.assertEqual(just_waiting["status"], "unknown")
        silent = simulation_probe(SimulationTarget(report(None, 60)))
        self.assertTrue(silent["silent"])
        self.assertEqual(silent["status"], "clue")
        self.assertEqual(silent["codes"], ["silent"])
        self.assertIn("60 秒", silent["summary"])

    def test_missing_or_invalid_fields_are_unknown_not_zero(self):
        minimal = simulation_probe(SimulationTarget({"mode": "simulation"}))
        self.assertIsNone(minimal["stage"])
        self.assertIsNone(minimal["silent_seconds"])
        self.assertIsNone(minimal["silent"])
        self.assertIsNone(minimal["serial_signals"])
        self.assertIsNone(minimal["codes"])
        self.assertEqual(minimal["status"], "unknown")
        self.assertEqual(minimal["gaps"], [
            "未解析到启动阶段（skills 中缺少 guest.boot 证据）",
            "报告缺少有效 serial_signals，无法核对串口线索",
            "报告缺少有效 silent_seconds，静默时长未知",
        ])
        for bad in (True, False, "30", -1, float("nan"), float("inf"), None):
            with self.subTest(silent=bad):
                result = simulation_probe(SimulationTarget({
                    "mode": "simulation", "silent_seconds": bad,
                    "skills": [], "serial_signals": []}))
                self.assertIsNone(result["silent_seconds"])
                self.assertIsNone(result["silent"])
                self.assertTrue(any("silent_seconds" in gap for gap in result["gaps"]))
        for bad in ("not-a-list", [1], [""], ["x" * 81], [float("nan")]):
            with self.subTest(serial=bad):
                result = simulation_probe(SimulationTarget({
                    "mode": "simulation", "silent_seconds": 0,
                    "skills": [], "serial_signals": bad}))
                self.assertIsNone(result["serial_signals"])
                self.assertTrue(any("serial_signals" in gap for gap in result["gaps"]))

    def test_stage_only_from_controlled_enum(self):
        forged = {"mode": "simulation", "skills": [
            {"id": "guest.boot", "evidence": ["伪造阶段"]}], "serial_signals": []}
        result = simulation_probe(SimulationTarget(forged))
        self.assertIsNone(result["stage"])
        self.assertEqual(result["status"], "unknown")
        other = {"mode": "simulation", "skills": [
            {"id": "other.skill", "evidence": ["内核崩溃"]}], "serial_signals": []}
        self.assertIsNone(simulation_probe(SimulationTarget(other))["stage"])
        loaded = simulation_probe(SimulationTarget({
            "mode": "simulation", "skills": [
                {"id": "guest.boot", "evidence": ["内核已加载"]}], "serial_signals": []}))
        self.assertEqual(loaded["stage"], "内核已加载")
        self.assertEqual(loaded["status"], "clue")
        self.assertEqual(loaded["codes"], [])

    def test_serial_labels_map_to_codes_and_are_bounded(self):
        report = {"mode": "simulation", "silent_seconds": 0,
                  "skills": [], "serial_signals": ["进入紧急模式", "未知自定义标签"]}
        result = simulation_probe(SimulationTarget(report))
        self.assertEqual(result["serial_signals"], ["进入紧急模式"])
        self.assertEqual(result["unknown_signal_count"], 1)
        self.assertEqual(result["codes"], ["emergency"])
        self.assertEqual(result["status"], "clue")
        self.assertNotIn("未知自定义标签", dump(result))
        self.assertTrue(any("未识别" in gap for gap in result["gaps"]))
        from symptoms import SIGNALS as LABELS
        labels = list(LABELS)[:65]
        many = {"mode": "simulation", "silent_seconds": 0, "skills": [], "serial_signals": labels}
        large = simulation_probe(SimulationTarget(many))
        self.assertEqual(len(large["serial_signals"]), 64)
        self.assertEqual(large["unknown_signal_count"], 0)
        self.assertTrue(large["truncated"])


class ScopeAndSafety(unittest.TestCase):
    def test_registry_invoke_keeps_modes_and_target_binding(self):
        files = {"etc/fstab": "UUID=ROOT-UUID / ext4 defaults 0 1\n"}
        ctx = StaticTarget(lambda name: files.get(name), rows=ROWS, target=ROOT_TARGET)
        result = REGISTRY.invoke("probe.offline_fstab", "offline", context=ctx)
        self.assertEqual(result["scope"], "static")
        self.assertEqual(result["status"], "clear")
        report = {"mode": "simulation", "silent_seconds": 0,
                  "skills": [{"id": "guest.boot", "evidence": ["已进入 systemd"]}],
                  "serial_signals": []}
        sim = REGISTRY.invoke("probe.simulation", "simulation", context=SimulationTarget(report))
        self.assertEqual(sim["scope"], "simulation")
        self.assertEqual(sim["stage"], "已进入 systemd")
        with self.assertRaises(ValueError):
            REGISTRY.invoke("probe.offline_fstab", "simulation", context=ctx)
        with self.assertRaises(ValueError):
            REGISTRY.invoke("probe.simulation", "offline", context=SimulationTarget(report))
        # 既有离线单元探针的 reader 契约不受本次改动影响。
        unit = REGISTRY.invoke(
            "probe.offline_unit", "offline",
            context=StaticTarget(lambda name: {"unit": name, "links": {}, "runtime": "unknown"}),
            unit="a.service")
        self.assertEqual(unit["unit"], "a.service")

    def test_probes_use_only_bound_reader_and_never_open_host_files(self):
        # 预加载惰性依赖，确保断言只覆盖探针执行期间的文件访问。
        import evidence  # noqa: F401
        import offline  # noqa: F401
        import remedies  # noqa: F401
        import simulation  # noqa: F401
        import symptoms  # noqa: F401

        def boom(*args, **kwargs):
            raise AssertionError("探针不应直接读写主机文件")

        files = {
            "etc/fstab": "UUID=ROOT-UUID / ext4 defaults 0 1\n",
            "etc/crypttab": "",
            "boot/grub/grub.cfg": BootProbe.GRUB,
            "etc/default/grub": BootProbe.DEFAULT,
            "boot/grub/grubenv": BootProbe.ENV,
            "var/log/syslog": "kernel panic - not syncing\n",
        }
        calls = []

        def read(name):
            calls.append(name)
            return files.get(name)

        ctx = StaticTarget(read, rows=ROWS, target=ROOT_TARGET)
        report = {"mode": "simulation", "silent_seconds": 0,
                  "skills": [{"id": "guest.boot", "evidence": ["已进入 systemd"]}],
                  "serial_signals": []}
        with patch("builtins.open", boom), patch("pathlib.Path.open", boom), \
                patch("pathlib.Path.read_text", boom), patch("pathlib.Path.write_text", boom), \
                patch("pathlib.Path.write_bytes", boom):
            fstab = offline_fstab_probe(ctx)
            boot = offline_boot_probe(ctx)
            config = offline_config_probe(ctx)
            logs = offline_logs_probe(ctx)
            sim = simulation_probe(SimulationTarget(report))
        self.assertEqual(fstab["scope"], "static")
        self.assertEqual(boot["scope"], "static")
        self.assertEqual(config["status"], "unknown")
        self.assertEqual(logs["scope"], "history")
        self.assertEqual(sim["scope"], "simulation")
        self.assertTrue(all(name.startswith(("etc/", "usr/lib/", "boot/", "var/log/")) for name in calls))
        self.assertEqual(calls, ["etc/fstab", "etc/crypttab", "boot/grub/grub.cfg",
                                 "etc/default/grub", "boot/grub/grubenv",
                                 "etc/hostname", "etc/default/keyboard",
                                 "etc/apt/sources.list.d/ubuntu.sources",
                                 "etc/systemd/timesyncd.conf", "etc/logrotate.conf",
                                 "etc/default/console-setup", "etc/resolv.conf", "etc/hosts",
                                 "etc/ssh/sshd_config", "etc/sudoers",
                                 "var/log/syslog", "var/log/messages", "var/log/kern.log",
                                 "var/log/boot.log"])

    def test_scope_separation_between_copy_history_and_simulation(self):
        static = offline_fstab_probe(static_target({"etc/fstab": ""}, copy=True)[0])
        history = offline_logs_probe(static_target({"var/log/syslog": "ok\n"})[0])
        simulation = simulation_probe(SimulationTarget({
            "mode": "simulation", "silent_seconds": 0, "skills": [], "serial_signals": []}))
        self.assertEqual((static["scope"], static["copy"]), ("static", True))
        self.assertEqual((history["scope"], history["copy"]), ("history", False))
        self.assertEqual(simulation["scope"], "simulation")
        for result in (static, history, simulation):
            self.assertEqual(result["runtime"], "unknown")
            self.assertNotIn("current", result)


if __name__ == "__main__":
    unittest.main()
