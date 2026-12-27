"""本地开发版入口、目标联动与真实 zipapp 打包验收测试。

全部测试仅在独立临时目录和内存模拟数据中运行，严禁访问真实块设备或网络。
"""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import zipapp

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
sys.path.insert(0, str(_SRC))

import i18n  # noqa: E402
import service  # noqa: E402
import simple  # noqa: E402


def _load_cli():
    spec = importlib.util.spec_from_file_location("syst_delivery_main", _SRC / "__main__.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load_cli()


def _run_pyz(archive, *args, env=None):
    """在隔离模式下通过子进程执行临时打包的 zipapp 程序包。"""
    base_env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "NO_COLOR": "1",
        "SYST_LANG": "zh",
    }
    if env:
        base_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", "-I", "-X", "utf8", str(archive), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        stdin=subprocess.DEVNULL,
        timeout=30,
        env=base_env,
        check=False,
    )


def _fake_row(**overrides):
    base = {
        "path": "/dev/sdb1",
        "disk": "/dev/sdb",
        "device": "8:17",
        "depth": 1,
        "type": "part",
        "size": 20 * 2**30,
        "model": "TestDisk",
        "fs": "ext4",
        "uuid": "11111111-1111-4111-8111-111111111111",
        "partuuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "ro": False,
        "label": "root",
        "partlabel": "",
        "mounts": [],
        "protected": False,
        "conflict": False,
        "selectable": True,
        "os": {"id": "ubuntu", "name": "Ubuntu 24.04.5 LTS", "version": "24.04.5"},
        "status": "Linux 系统候选",
        "number": 1,
    }
    base.update(overrides)
    return base


class TestDeliveryZipapp(unittest.TestCase):
    """使用真实 zipapp 临时打包验证全部 CLI 入口。"""

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="syst-delivery-")
        cls.work_root = Path(cls._tmpdir.name)
        cls.archive = cls.work_root / "syst.pyz"
        zipapp.create_archive(
            _SRC,
            cls.archive,
            interpreter="/usr/bin/python3 -I",
            compressed=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def test_script_manifest_preview(self):
        path = str(self.work_root / "scripts.json")
        made = _run_pyz(self.archive, "scripts", "template", path)
        self.assertEqual(made.returncode, 0, made.stderr)
        text = _run_pyz(self.archive, "--lang", "ascii", "scripts", "preview", path)
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("Missing", text.stdout)
        self.assertIn("Disabled", text.stdout)
        result = _run_pyz(self.archive, "--lang", "ascii", "scripts", "preview", path, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["authorized"])
        self.assertEqual(report["scripts"][0]["state"], "missing")

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX ownership")
    def test_register_script_requires_explicit_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            path = str(folder / "manifest.json")
            env = {"XDG_CONFIG_HOME": str(folder / "config")}
            target = folder / "config/syst/registered-scripts.json"
            made = _run_pyz(self.archive, "scripts", "template", path, env=env)
            self.assertEqual(made.returncode, 0, made.stderr)
            script = folder / "check_boot.py"
            script.write_bytes(b"raise SystemExit(99)")
            script.chmod(0o600)
            Path(path).chmod(0o600)
            args = ("scripts", "register", path, "--json")
            preview = _run_pyz(self.archive, *args, env=env)
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertFalse(target.exists())
            token = json.loads(preview.stdout)["digest"]
            saved = _run_pyz(self.archive, *args, "--confirm", token, env=env)
            self.assertEqual(saved.returncode, 0, saved.stderr)
            self.assertFalse(json.loads(saved.stdout)["authorized"])
            self.assertFalse(json.loads(target.read_text())["scripts"][0]["enabled"])
            status = _run_pyz(self.archive, "scripts", "status", path, "--json", env=env)
            self.assertTrue(json.loads(status.stdout)["matches"])
            undo = ("scripts", "unregister", "--json")
            plan = _run_pyz(self.archive, *undo, env=env)
            self.assertTrue(target.exists())
            code = json.loads(plan.stdout)["confirmation"]
            removed = _run_pyz(self.archive, *undo, "--confirm", code, env=env)
            self.assertFalse(json.loads(removed.stdout)["registered"])
            self.assertFalse(target.exists())
            self.assertTrue(script.exists())

    def test_narrow_ascii_brief_does_not_translate_json(self):
        env = {"COLUMNS": "38", "NO_COLOR": "1"}
        cli = ("--lang", "ascii", "capabilities", "--target", "/dev/missing")
        brief = _run_pyz(self.archive, *cli, "--brief", env=env)
        self.assertEqual(brief.returncode, 0, brief.stderr)
        self.assertTrue(brief.stdout.isascii())
        self.assertNotIn("\\u", brief.stdout)
        self.assertNotIn("\x1b", brief.stdout)
        self.assertTrue(all(len(line) <= 38 for line in brief.stdout.splitlines()))
        self.assertIn("Read-only", brief.stdout)
        self.assertIn("No other target selected", brief.stdout)
        machine = _run_pyz(self.archive, *cli, "--json", env=env)
        self.assertEqual(machine.returncode, 0, machine.stderr)
        report = json.loads(machine.stdout)
        self.assertFalse(report["authorized"])
        self.assertIsNone(report["discovery"]["target"])

    def test_version_and_help_entries(self):
        ver = _run_pyz(self.archive, "--version")
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertIn(f"SysTraveler {cli.VERSION}", ver.stdout)

        help_proc = _run_pyz(self.archive, "--lang", "ascii", "--help")
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertTrue(help_proc.stdout.isascii(), help_proc.stdout)
        self.assertNotIn("??", help_proc.stdout)
        normalized_help = help_proc.stdout.replace("-\n", "-")
        for subcmd in ("capabilities", "mount-plan"):
            self.assertIn(subcmd, normalized_help)
        self.assertNotIn("windows", normalized_help)
        self.assertNotIn("sandbox", normalized_help)

        cap_help = _run_pyz(self.archive, "capabilities", "--help")
        self.assertEqual(cap_help.returncode, 0, cap_help.stderr)
        self.assertIn("--json", cap_help.stdout)

        mp_help = _run_pyz(self.archive, "--lang", "ascii", "mount-plan", "--help")
        self.assertEqual(mp_help.returncode, 0, mp_help.stderr)
        self.assertIn("--input", mp_help.stdout)

    def test_mount_plan_readonly_json_unpolluted_by_ascii_lang(self):
        zh_proc = _run_pyz(self.archive, "--lang", "zh", "mount-plan")
        ascii_proc = _run_pyz(self.archive, "--lang", "ascii", "mount-plan")
        self.assertEqual(zh_proc.returncode, 0, zh_proc.stderr)
        self.assertEqual(ascii_proc.returncode, 0, ascii_proc.stderr)

        zh_data = json.loads(zh_proc.stdout)
        ascii_data = json.loads(ascii_proc.stdout)
        # mount-plan 为只读 JSON 子命令，必须不受 --lang ascii 转换影响
        self.assertEqual(ascii_data, zh_data)
        self.assertEqual(ascii_data["schema"], "syst.mount_plan/1")
        self.assertTrue(ascii_data["read_only"])
        self.assertEqual(ascii_data["status"], "plan")
        self.assertEqual(len(ascii_data["proposals"]), 1)
        self.assertEqual(len(ascii_data["refused"]), 1)
        self.assertFalse(ascii_proc.stdout.isascii(), "原始 JSON 应保留中文字段而非被转义")


class TestTargetIntegrationAndGuards(unittest.TestCase):
    """验证 XFS/Btrfs/LVM/Windows 选择联动及整盘/登记保护不放宽。"""

    def tearDown(self):
        i18n.set_mode("zh")

    def test_mode_for_supports_xfs_btrfs_and_single_lvm(self):
        self.assertEqual(cli.mode_for(_fake_row(fs="xfs")), "offline")
        self.assertEqual(cli.mode_for(_fake_row(fs="btrfs")), "offline")
        self.assertEqual(cli.mode_for(_fake_row(fs="XFS")), "offline")
        self.assertEqual(
            cli.mode_for(_fake_row(type="lvm", path="/dev/mapper/vg-root", partuuid="", fs="xfs",
                                   lvm_parents=["/dev/sdb"])),
            "offline",
        )
        # Windows、受保护、已挂载均不得进入离线 Linux 诊断
        self.assertIsNone(cli.mode_for(_fake_row(fs="ntfs", os={"id": "windows", "name": "Windows"})))
        self.assertIsNone(cli.mode_for(_fake_row(fs="xfs", protected=True)))
        self.assertIsNone(cli.mode_for(_fake_row(fs="btrfs", mounts=["/mnt/tmp"])))

    def test_direct_repair_vs_lab_tools_boundaries(self):
        xfs_row = _fake_row(fs="xfs")
        btrfs_row = _fake_row(fs="btrfs")
        lvm_single = _fake_row(
            type="lvm", path="/dev/mapper/vg-root", partuuid="", fs="ext4",
            lvm_parents=["/dev/sdb"],
        )
        lvm_multi = _fake_row(
            type="lvm", path="/dev/mapper/vg-span", partuuid="", fs="ext4",
            lvm_parents=["/dev/sdb", "/dev/sdc"],
        )
        ext4_row = _fake_row(fs="ext4")
        win_row = _fake_row(fs="ntfs", os={"id": "windows", "name": "Windows"})

        with mock.patch.object(cli.sys, "platform", "linux"):
            self.assertTrue(cli._direct_repair_allowed(ext4_row))
            self.assertTrue(cli._direct_repair_allowed(xfs_row))
            self.assertTrue(cli._direct_repair_allowed(btrfs_row))
            self.assertTrue(cli._direct_repair_allowed(lvm_single))
            self.assertFalse(cli._direct_repair_allowed(lvm_multi))
            self.assertFalse(cli._direct_repair_allowed(win_row))
            self.assertFalse(cli._direct_repair_allowed(_fake_row(fs="ext4", protected=True)))
            self.assertFalse(cli._direct_repair_allowed(_fake_row(fs="ext4", mounts=["/mnt"])))
            self.assertFalse(cli._direct_repair_allowed(_fake_row(fs="ext4", ro=True)))
            self.assertFalse(cli._direct_repair_allowed(_fake_row(fs="ext4", conflict=True)))

            # 整盘/登记实验工具仍严格限定于普通离线 ext4 分区
            self.assertTrue(cli._lab_tools_allowed(ext4_row))
            self.assertFalse(cli._lab_tools_allowed(xfs_row))
            self.assertFalse(cli._lab_tools_allowed(btrfs_row))
            self.assertFalse(cli._lab_tools_allowed(lvm_single))
            self.assertFalse(cli._lab_tools_allowed(lvm_multi))
            self.assertFalse(cli._lab_tools_allowed(win_row))

    def test_system_root_refuses_multi_disk_lvm_autoselect(self):
        lvm_multi = _fake_row(
            type="lvm", path="/dev/mapper/vg-span", partuuid="", fs="ext4",
            lvm_parents=["/dev/sdb", "/dev/sdc"], number=2,
        )
        disk = _fake_row(
            type="disk", path="/dev/sdb", depth=0, fs="", number=1,
            systems=[{"root": "/dev/mapper/vg-span", "os": lvm_multi["os"]}],
        )
        report = {"devices": [disk, lvm_multi], "locations": []}
        with self.assertRaises(ValueError):
            cli.system_root(disk, report)

    def test_show_target_and_detection_menu_entries(self):
        win_row = _fake_row(
            path="/dev/sdc1", disk="/dev/sdc", fs="ntfs",
            os={"id": "windows", "name": "Windows 11"},
            status="Windows 系统候选",
        )
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            cli.show_target(win_row)
        out = buf.getvalue()
        self.assertIn("来源", out)
        self.assertIn("能力限制", out)
        self.assertIn("Windows", out)

        calls = []
        fake_cap = types.ModuleType("capabilities")
        fake_cap.main = lambda argv: calls.append(("capabilities", argv)) or 0

        inputs = iter(["c", "w", "s", "0"])
        menu_buf = io.StringIO()
        with mock.patch.dict(sys.modules, {"capabilities": fake_cap}), \
                mock.patch.object(cli, "lock_target", return_value=win_row), \
                mock.patch("builtins.input", side_effect=lambda _p="": next(inputs)), \
                mock.patch.object(sys, "stdout", menu_buf):
            result = cli.detection(win_row)
        self.assertEqual(result, "0")
        menu_out = menu_buf.getvalue()
        self.assertIn("[C] 能力自检", menu_out)
        self.assertNotIn("[W] Windows 客户端", menu_out)
        self.assertNotIn("[S] 隔离沙箱", menu_out)
        self.assertEqual(calls, [
            ("capabilities", ["--brief", "--target", "/dev/sdc1"]),
        ])

    def test_service_and_simple_messages_updated(self):
        err = service.response(b"{bad-json", [])
        self.assertIn("XFS", err["error"])
        self.assertIn("Btrfs", err["error"])

        dirty_report = {
            "skills": [],
            "filesystem": {"fs": "btrfs", "Filesystem state": "dirty", "num_devices": 2},
            "history": [],
        }
        i18n.set_mode("zh")
        text = simple.summary(dirty_report)
        self.assertIn("文件存储异常", text)


if __name__ == "__main__":
    unittest.main()
