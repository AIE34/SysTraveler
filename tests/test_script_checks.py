"""经实际 CLI 生成报告，验证声明式检查的输入与登记边界。"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
from script_checks import conditions, observations


class RuleTests(unittest.TestCase):
    def test_linux_fields_are_enumerated(self):
        for expected in ({"host": "detected"}, {"distro": "unknown"}, {"grub": True},
                         {"boot_health": "present"}, {"kernel": "present"}, {"network": "risk"}):
            with self.assertRaises(ValueError):
                conditions(json.dumps(dict(schema="syst.check/1", system="linux", all=expected)).encode())

    def test_logs_allow_only_supported_positive_matches(self):
        for expected in ({"block_medium": "not_observed"}, {"count": 2}, {"source": "observed"},
                         {"cmd": "observed"}, {"block_medium": True}, {"distro": "debian"}):
            with self.assertRaises(ValueError):
                conditions(json.dumps(dict(schema="syst.check/1", system="linux-logs", all=expected)).encode())

    def test_rejects_commands_unknown_fields_and_ambiguous_json(self):
        for bad in ('{}', '{"../kernel":"present"}', '{"cmd":"echo"}',
                    '{"kernel":true}', '{"kernel":"empty","kernel":"present"}',
                    '{"kernel_file":"empty"}', '{"kernel":"*"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                conditions(('{"schema":"syst.check/1","system":"windows","all":' + bad + '}').encode())


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX ownership")
class CheckCLI(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.report = self.root / "report.json"
        self.rule = self.root / "sample.syst"
        self.args = ["scripts", "check", "manifest.json", "--id", "user.boot", "--report", "report.json"]

    def cli(self, *args, ok=True):
        result = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(SRC), *args, "--json"],
                                cwd=self.root, env=dict(os.environ, XDG_CONFIG_HOME=str(self.root)),
                                timeout=15, capture_output=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr.decode())
        if ok:
            return json.loads(result.stdout)
        self.assertNotIn(b"Traceback", result.stderr)

    def prepare(self, system, filename="sample.syst"):
        paths = (["Windows/System32/ntoskrnl.exe", "Windows/System32/config/SYSTEM"]
                 if system == "windows" else ["System/Library/CoreServices/SystemVersion.plist", "sbin/launchd"])
        for name in paths:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        report = self.cli("boot-files", ".")
        self.assertEqual(report["system"], system)
        self.report.write_text(json.dumps(report))
        self.rule = self.root / filename
        self.rule.write_text(json.dumps(dict(schema="syst.check/1", system=system, all={"kernel": "present"})))
        self.register(filename)

    def register(self, filename):
        entry = dict(id="user.boot", file=filename, purpose="check", permission="read", enabled=False)
        (self.root / "manifest.json").write_text(json.dumps(dict(schema="syst.scripts/1", scripts=[entry])))
        self.cli(*self.args, ok=False)
        register = ["scripts", "register", "manifest.json"]
        token = self.cli(*register)["digest"]
        self.cli(*register, "--confirm", token)
        self.cli(*self.args, "--confirm", token, ok=False)

    def test_derived_rule_registers_and_compares_to_new_report(self):
        for name in ("Windows/System32/ntoskrnl.exe", "Windows/System32/config/SYSTEM"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        self.report.write_text(json.dumps(self.cli("boot-files", ".")))
        result = self.cli("scripts", "derive", "check", "--report", self.report.name,
                          "--field", "kernel", "--field", "winload_efi")
        self.assertEqual(result["fields"], {"kernel": "present", "winload_efi": "unconfirmed"})
        self.assertFalse(self.cli("scripts", "status")["registered"])
        register = ["scripts", "register", "check/scripts.json"]
        self.cli(*register, "--confirm", self.cli(*register)["digest"])
        cmd = ["scripts", "check-all", "check/scripts.json", "--report", self.report.name]
        plan = self.cli(*cmd)
        self.assertEqual(self.cli(*cmd, "--confirm", plan["confirmation"])["matched_count"], 1)
        (self.root / "Windows/System32/winload.efi").write_bytes(b"restored")
        self.report.write_text(json.dumps(self.cli("boot-files", ".")))
        self.cli(*cmd, "--confirm", plan["confirmation"], ok=False)
        self.assertEqual(self.cli(*cmd, "--confirm", self.cli(*cmd)["confirmation"])["matched_count"], 0)

    def test_batch_is_confirmed_as_one_snapshot_and_skips_native(self):
        for name in ("ntoskrnl.exe", "winload.efi"):
            path = self.root / "Windows/System32" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"sample")
        report = self.cli("boot-files", ".")
        self.report.write_text(json.dumps(report))
        entries = []
        for key, system, test in (("boot", "windows", {"kernel": "present"}),
                                  ("other", "macos", {"launchd": "present"}),
                                  ("loader", "windows", {"winload_efi": "empty"})):
            name = key + ".syst"
            (self.root / name).write_text(json.dumps(dict(schema="syst.check/1", system=system, all=test)))
            entries.append(dict(id="user." + key, file=name, purpose="check", permission="read", enabled=False))
        native = self.root / "never.py"
        native.write_text("open('executed', 'w').close()")
        entries.append(dict(id="user.native", file=native.name, purpose="check", permission="read", enabled=False))
        (self.root / "manifest.json").write_text(json.dumps(dict(schema="syst.scripts/1", scripts=entries)))
        args = ["scripts", "check-all", "manifest.json", "--report", self.report.name]
        self.cli(*args, ok=False)
        register = ["scripts", "register", "manifest.json"]
        self.cli(*register, "--confirm", self.cli(*register)["digest"])
        preview = self.cli(*args)
        token = preview["confirmation"]
        self.assertFalse(preview["evaluated"])
        self.assertEqual(preview["skipped"], dict(native=1, other_system=1))
        self.assertNotIn("matched", json.dumps(preview))
        self.assertNotIn("actual", json.dumps(preview))
        self.assertEqual([r["id"] for r in preview["rules"]], ["user.boot", "user.loader"])
        single = self.cli(*self.args)["confirmation"]
        self.cli(*args, "--confirm", single, ok=False)
        self.cli(*self.args, "--confirm", token, ok=False)
        result = self.cli(*args, "--confirm", token)
        self.assertEqual([r["matched"] for r in result["rules"]], [True, False])
        self.assertEqual(result["matched_count"], 1)
        self.assertTrue(result["read_only"])
        self.assertFalse(result["authorized"])
        self.assertNotIn(str(self.root), json.dumps(result))
        self.report.write_text(json.dumps(report) + "\n")
        self.cli(*args, "--confirm", token, ok=False)
        self.report.write_text(json.dumps(report))
        native.write_text("raise RuntimeError()")
        self.cli(*args, "--confirm", token, ok=False)
        self.assertFalse((self.root / "executed").exists())

    def test_batch_rejects_unsupported_or_inapplicable_report(self):
        self.prepare("macos")
        args = ["scripts", "check-all", "manifest.json", "--report", self.report.name]
        for other in ({}, {"schema": "syst.boot_files/1", "system": "ambiguous"},
                      {"schema": "syst.boot_files/1", "read_only": True, "authorized": False,
                       "system": "windows", "candidates": {"windows": dict(
                           kernel="present", system_hive="present", loader="unconfirmed",
                           winload_efi="unconfirmed", winload_exe="unconfirmed")}}):
            self.report.write_text(json.dumps(other))
            self.cli(*args, ok=False)

    def test_missing_boot_uuid_matches_historical_summary_only(self):
        self.match_history("mount: /boot/efi: can't find UUID=C707-7421.", "boot_uuid")

    def test_boot_rule_matches_historical_summary_only(self):
        self.match_history("systemd[1]: Dependency failed for boot.mount - /boot.", "boot_dependency")

    def test_namespace_rule_matches_historical_summary_only(self):
        self.match_history("systemd[1]: private-app.service: Main process exited, code=exited, status=226/NAMESPACE",
                           "unit_namespace")

    def test_environment_rule_requires_history(self):
        self.match_history("systemd[1]: private-app.service: Main process exited, code=exited, status=200/CHDIR",
                           "env_missing")

    def test_unit_stdio_is_a_history_rule(self):
        self.match_history("systemd[1]: private-app.service: Main process exited, code=exited, status=209/STDOUT",
                           "unit_stdio")

    def match_history(self, message, code):
        target = self.root / "private-target"
        (target / "etc").mkdir(parents=True)
        (target / "etc/os-release").write_text("ID=debian\nNAME=Debian\n")
        logs = target / "var/log"
        logs.mkdir(parents=True)
        (logs / "syslog").write_text(message)
        (logs / "messages").write_text(message)
        doc = self.cli("probes", "probe.offline_logs", "--root", str(target), "--run")
        self.report.write_text(json.dumps(doc))
        self.rule.write_text(json.dumps(dict(schema="syst.check/1", system="linux-logs",
                                             all={code: "observed"})))
        self.register(self.rule.name)
        token = self.cli(*self.args)["confirmation"]
        result = self.cli(*self.args, "--confirm", token)
        self.assertTrue(result["matched"])
        self.assertEqual(result["scope"], "history")
        args = ["scripts", "check-all", "manifest.json", "--report", self.report.name]
        preview = self.cli(*args)
        self.assertEqual(preview["scope"], "history")
        batch = self.cli(*args, "--confirm", preview["confirmation"])
        self.assertEqual(batch["matched_count"], 1)
        self.assertEqual(batch["scope"], "history")
        self.assertNotIn("private-", str(batch))
        self.assertFalse(result["authorized"])
        self.assertNotIn("private-", str(result))

    def test_history_rule_checks_only_exported_probe_summary(self):
        target = self.root / "private-target"
        (target / "etc").mkdir(parents=True)
        (target / "etc/os-release").write_text("ID=debian\nNAME=Debian\n")
        logs = target / "var/log"
        logs.mkdir(parents=True)
        probe = ["probes", "probe.offline_logs", "--root", str(target), "--run"]
        unavailable = self.cli(*probe)
        self.rule.write_text(json.dumps(dict(schema="syst.check/1", system="linux-logs",
                                             all={"block_medium": "observed"})))
        self.register(self.rule.name)
        self.report.write_text(json.dumps(unavailable))
        self.cli(*self.args, ok=False)
        line = "critical medium error, dev private-device, sector 1024 op 0x0:(READ) flags 0x700"
        (logs / "syslog").write_text(line)
        (logs / "messages").write_text(line)
        doc = self.cli(*probe)
        self.report.write_text(json.dumps(doc))
        token = self.cli(*self.args)["confirmation"]
        (logs / "syslog").write_text("ok")
        (logs / "messages").write_text("ok")
        result = self.cli(*self.args, "--confirm", token)
        self.assertTrue(result["matched"])
        self.assertEqual(result["scope"], "history")
        self.assertEqual(result["actual"], {"block_medium": "observed"})
        self.assertFalse(result["authorized"])
        self.assertNotIn("private-", str(result))
        self.report.write_text(json.dumps(self.cli(*probe)))
        self.cli(*self.args, "--confirm", token, ok=False)
        fresh = self.cli(*self.args)["confirmation"]
        result = self.cli(*self.args, "--confirm", fresh)
        self.assertFalse(result["matched"])
        self.assertEqual(result["actual"], {"block_medium": "not_observed"})
        for change in (dict(scope="current"), dict(mode="live"), dict(runtime="active"),
                       dict(truncated=True), dict(authorized=True), dict(codes=[]), dict(status="clear"),
                       dict(sources=["/tmp/file"]), dict(signals={"块设备介质错误": True}),
                       dict(detail=[None]), dict(detail=doc["result"]["detail"][:1]),
                       dict(detail=doc["result"]["detail"][:1] * 2)):
            with self.assertRaises(ValueError):
                observations(json.dumps(dict(doc, result=dict(doc["result"], **change))).encode(), "linux-logs")

    def test_clear_needs_nonempty_matching_files_in_inventory(self):
        target = self.root / "debian"
        for folder in ("etc", "boot/grub", "usr/lib/modules/6.1"):
            (target / folder).mkdir(parents=True)
        (target / "etc/os-release").write_text("ID=debian\nNAME=Debian\n")
        (target / "boot/vmlinuz-6.1").write_bytes(b"kernel")
        (target / "boot/initrd.img-6.1").write_bytes(b"image")
        (target / "boot/grub/grub.cfg").write_text("linux /vmlinuz-6.1\ninitrd /initrd.img-6.1\n")
        report = self.cli("capabilities", "--target", str(target))
        self.assertEqual(observations(json.dumps(report).encode(), "linux")["boot_health"], "clear")
        boot = report["boot_health"]
        kernel, = boot["kernels"]
        image, = boot["initramfs"]
        for change in (dict(kernels=[]), dict(kernels=[dict(kernel, modules_present=False)]),
                       dict(initramfs=[dict(image, key="6.2")]), dict(initramfs=[dict(image, bytes=0)]),
                       dict(initramfs=[dict(image, bytes=True)]),
                       dict(initramfs=[dict(image, matched_kernel=None)]),
                       dict(initramfs=[dict(image, path="boot/initrd.img-6.2")]),
                       dict(initramfs=[image, image]),
                       dict(pairing=dict(boot["pairing"], paired_kernels=[{}]))):
            altered = dict(report, boot_health=dict(boot, **change))
            with self.assertRaises(ValueError):
                observations(json.dumps(altered).encode(), "linux")

    def test_linux_cli_requires_consistent_target_evidence(self):
        target = self.root / "private-target"
        (target / "etc").mkdir(parents=True)
        (target / "etc/os-release").write_text("ID=alpine\nNAME=Alpine\n")
        (target / "sbin").mkdir()
        (target / "sbin/apk").write_bytes(b"fixture")
        report = self.cli("capabilities", "--target", str(target))
        self.report.write_text(json.dumps(report))
        expected = {"package_manager": "partial", "distro": "alpine", "boot_health": "unknown"}
        self.rule.write_text(json.dumps(dict(schema="syst.check/1", system="linux", all=expected)))
        self.register(self.rule.name)
        result = self.cli(*self.args, "--confirm", self.cli(*self.args)["confirmation"])
        self.assertTrue(result["matched"])
        self.assertFalse(result["authorized"])
        self.assertEqual(result["actual"], expected)
        self.assertNotIn("private-target", json.dumps(result))
        for section, field, value in (
            ("platform", "evidence_scope", "rescue_host"), ("boot_health", "distro_id", "ubuntu"),
            ("boot_health", "status", "clear"), ("boot_health", "executed_host_commands", True),
            ("boot_health", "schema", "unknown"), ("platform", "schema", "unknown"),
            ("boot_health", "source", "/different"), ("boot_health", "auto_execute", True),
            ("evidence_separation", "mixed", True), ("discovery", "target", None),
            ("platform", "components", []), ("platform", "executed_target_programs", True),
        ):
            changed = dict(report)
            changed[section] = {**report[section], field: value}
            with self.assertRaises(ValueError):
                observations(json.dumps(changed).encode(), "linux")
        boot = report["boot_health"]
        for status, detail in (("clear", {}), ("unknown", {"missing_modules": ["6.1"]}),
                              ("unknown", {"empty_media": {}})):
            pairing = dict(boot["pairing"], status=status, **detail)
            changed = dict(report, boot_health=dict(boot, status=status, pairing=pairing))
            self.report.write_text(json.dumps(changed))
            self.cli(*self.args, ok=False)
        empty = dict(boot["pairing"], status="clear", paired_kernels=[])
        changed = dict(report, boot_health=dict(boot, status="clear", gaps=[], pairing=empty))
        self.report.write_text(json.dumps(changed))
        self.cli(*self.args, ok=False)
        for field in ("authorized", "executed_host_commands"):
            self.report.write_text(json.dumps({**report, field: True}))
            self.cli(*self.args, ok=False)

    def test_register_validates_whole_batch_and_displays_conditions(self):
        native = dict(id="user.native", file="other.py", purpose="check", permission="read", enabled=False)
        (self.root / "other.py").write_text("raise RuntimeError()")
        entry = dict(native, id="user.boot", file="sample.syst")
        (self.root / "manifest.json").write_text(json.dumps(dict(schema="syst.scripts/1", scripts=[native, entry])))
        args = ["scripts", "register", "manifest.json"]
        valid = json.dumps(dict(schema="syst.check/1", system="windows", all={"kernel": "empty"})).encode()
        self.rule.write_bytes(valid.ljust(8192))
        preview = self.cli(*args)
        self.assertEqual(preview["rules"], {"user.boot": {"system": "windows", "expected": {"kernel": "empty"}}})
        self.assertFalse(preview["authorized"])
        for raw in (valid.ljust(8193), b"{}", valid.replace(b"kernel", b"command"), b"[" * 1500):
            self.rule.write_bytes(raw)
            self.cli(*args, ok=False)
            self.cli(*args, "--confirm", preview["digest"], ok=False)
        self.assertFalse(self.cli("scripts", "status")["registered"])
        self.rule.write_bytes(valid.ljust(8192))
        self.cli(*args, "--confirm", preview["digest"])
        self.rule.write_bytes(b"{}")
        self.cli("scripts", "status", "manifest.json", ok=False)
        token = self.cli("scripts", "unregister")["confirmation"]
        self.assertFalse(self.cli("scripts", "unregister", "--confirm", token)["registered"])

    def test_reject_inconsistent_windows_identity_and_loader(self):
        self.prepare("windows")
        doc = json.loads(self.report.read_bytes())
        states = doc["candidates"]["windows"]
        for changed in ({"kernel": "empty"}, {"system_hive": "unconfirmed"},
                        {"loader": "present"}, {"winload_efi": "empty"}):
            with self.subTest(changed=changed):
                doc["candidates"]["windows"] = dict(states, **changed)
                self.report.write_text(json.dumps(doc))
                self.cli(*self.args, ok=False)
        doc["candidates"]["windows"] = dict(states, loader="present", winload_exe="present", winload_efi="empty")
        self.report.write_text(json.dumps(doc))
        self.assertFalse(self.cli(*self.args)["evaluated"])

    def test_reject_inconsistent_macos_identity_and_kernel(self):
        self.prepare("macos")
        doc = json.loads(self.report.read_bytes())
        states = doc["candidates"]["macos"]
        for changed in ({"version_plist": "empty"}, {"launchd": "unconfirmed"},
                        {"kernel": "present"}, {"kernel_file": "empty"}):
            with self.subTest(changed=changed):
                doc["candidates"]["macos"] = dict(states, **changed)
                self.report.write_text(json.dumps(doc))
                self.cli(*self.args, ok=False)
        doc["candidates"]["macos"] = dict(states, kernel="empty", kernel_collection="empty")
        self.report.write_text(json.dumps(doc))
        self.assertFalse(self.cli(*self.args)["evaluated"])

    def test_windows_confirmation_binds_both_files(self):
        self.prepare("windows")
        before = self.report.read_bytes()
        preview = self.cli(*self.args)
        self.assertFalse(preview["evaluated"])
        self.assertNotIn("matched", preview)
        args = self.args + ["--confirm", preview["confirmation"]]
        result = self.cli(*args)
        self.assertTrue(result["matched"])
        self.assertFalse(result["authorized"])
        self.assertEqual(self.report.read_bytes(), before)
        self.report.write_bytes(before + b" ")
        self.cli(*args, ok=False)
        self.report.write_bytes(before)
        self.rule.write_bytes(self.rule.read_bytes() + b" ")
        self.cli(*args, ok=False)

    def test_mac_unconfirmed_is_not_present(self):
        self.prepare("macos")
        result = self.cli(*self.args, "--confirm", self.cli(*self.args)["confirmation"])
        self.assertFalse(result["matched"])
        self.assertEqual(result["actual"], {"kernel": "unconfirmed"})
        doc = json.loads(self.report.read_bytes())
        for change in (dict(authorized=True), dict(system="ambiguous"), dict(candidates={})):
            self.report.write_text(json.dumps(dict(doc, **change)))
            self.cli(*self.args, ok=False)
        self.report.unlink()
        self.report.symlink_to(self.rule)
        self.cli(*self.args, ok=False)

    def test_native_extension_even_with_rule_bytes_is_refused(self):
        self.prepare("windows", "native.py")
        self.cli(*self.args, ok=False)
