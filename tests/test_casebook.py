"""验证目标过滤、手工浏览和只读修复指引的边界。"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from casebook import CARDS, RUNBOOKS, eligible
from host import release
from kb.repair import lookup, PLANS
from kb.model import Card, card
from retrieval import explain, search
from skills import REGISTRY
from symptoms import log_signals


class SearchCLI(unittest.TestCase):
    def test_boot_search_is_readable_across_languages(self):
        with tempfile.TemporaryDirectory() as root:
            def run(lang, *args):
                return subprocess.check_output(
                    [sys.executable, "-I", "-B", "-X", "utf8", str(Path(__file__).resolve().parents[1] / "src"),
                     "--lang", lang, "search", "--system", "debian", "mount: /boot/efi: can't find UUID=C707-7421.", *args],
                    env=dict(os.environ, XDG_CONFIG_HOME=root, COLUMNS="100"), cwd=root, timeout=20).decode("utf8")

            self.assertIn("启动分区挂载依赖失败", run("zh"))
            original = json.loads(run("zh", "--json"))
            for lang in ("en", "ascii"):
                text = run(lang)
                self.assertNotRegex(text, r"\\u[0-9a-f]{4}|[\u3400-\u9fff]")
                self.assertIn("unverified", text)
                self.assertIn("original disks", text)
                for key in ("probe.offline_logs", "probe.offline_fstab", "probe.simulation"):
                    self.assertIn(key, text)
                if lang == "ascii":
                    self.assertTrue(text.isascii())
                self.assertEqual(json.loads(run(lang, "--json")), original)

    def test_boot_mount_log_is_not_architecture_evidence(self):
        query = "mount: /boot/efi: can't find UUID=C707-7421."
        child = "Dependency failed for boot-efi.mount - /boot/efi."
        both = ("\x1b[K[\x1b[31mDEPEND\x1b[0m] Dependency failed for boot.mount - /boot.\r\r\n"
                "[DEPEND] " + child)
        for line in (query, child, both, query + "\n\n" + child):
            for online in (False, "local"):
                with patch("library.changes", return_value={}), patch("preferences.load", return_value={}), \
                        patch("embedding.similarity_local", side_effect=lambda q, docs, cfg: [1.] * len(docs)):
                    result = search(line, online, system="debian", mode="offline")
                    self.assertEqual(result["backend"], "bm25+local-embed" if online else "bm25")
                    rows = result["options"]
                    self.assertEqual([row["id"] for row in rows], ["boot.mount"])
        custom = dict(title="EFI", symptoms=query, counter="check", check="fstab", code="boot_uuid")
        with patch("library.changes", return_value={"user.efi": custom, "boot.mount": None}):
            self.assertEqual([r["id"] for r in search(query)["options"]], ["user.efi"])
        with patch("library.changes", return_value={}):
            for arch, filename, key in (("arm64", "BOOTAA64.EFI", "arm.efi"),
                                        ("loong64", "BOOTLOONGARCH64.EFI", "loong.efi"),
                                        ("riscv64", "BOOTRISCV64.EFI", "riscv.efi")):
                self.assertEqual(search(filename)["options"][0]["id"], key)
                self.assertIn(key, [row["id"] for row in search(query, arch=arch)["options"]])
                self.assertIn(key, [row["id"] for row in search(both + "\n" + filename)["options"]])

    def test_local_search_without_service_and_conflicting_options(self):
        with tempfile.TemporaryDirectory() as root:
            def run(*args):
                return subprocess.run(
                    [sys.executable, "-I", "-B", "-X", "utf8", str(Path(__file__).resolve().parents[1] / "src"),
                     "search", "--json", *args], env=dict(os.environ, XDG_CONFIG_HOME=root, SYST_LANG="en"),
                    capture_output=True, cwd=root, timeout=15)

            self.assertIn(b"loopback embeddings", run("--help").stdout)
            for system, query in (("windows", "winload.exe"), ("macos", "APFS"), ("alpine", "APKINDEX.tar.gz")):
                base = json.loads(run(query, "--system", system).stdout)
                local = json.loads(run(query, "--system", system, "--local").stdout)
                self.assertEqual(base["backend"], "bm25")
                self.assertEqual(local["backend"], "bm25-fallback")
                self.assertTrue(base["options"])
                self.assertEqual(local["options"], base["options"])
            for args in (("--plan", "test"), ("--online", "APFS")):
                self.assertEqual(run("--local", *args).returncode, 2)


def ids(**kwargs):
    return {c.key for c in eligible(**kwargs)}


class CardContract(unittest.TestCase):
    def test_old_six_arguments_keep_text_and_defaults(self):
        old = Card("test", ("a", "b"), "标题", "现象", "反证", "下一步")
        self.assertEqual(old, card("test", "a b", "标题", "现象", "反证", "下一步"))
        self.assertEqual(old.text, "标题。现象。反证。下一步")
        self.assertEqual((old.user_phrases, old.questions, old.probes, old.route), ((), (), (), ""))

    def test_only_spoken_phrases_extend_search_text(self):
        example = card("test", "a", "标题", "现象", "反证", "下一步",
                       user_phrases=("口述甲", "口述乙"), questions=("补问？",),
                       probes=("probe.network",), route="分流说明")
        self.assertEqual(example.text, "标题。现象。反证。下一步。口述甲。口述乙")
        with patch("library.changes", return_value={}):
            for key in ("disk.space", "boot.emergency"):
                entry = next(c for c in CARDS if c.key == key)
                self.assertTrue(entry.questions and entry.route and entry.user_phrases)
                phrase = entry.user_phrases[0]
                self.assertIn(phrase, entry.text)
                self.assertEqual(search(phrase)["options"][0]["id"], key)

    def test_contracts_only_reference_registered_read_only_probes(self):
        allowed = {op["id"] for op in REGISTRY.catalog()
                   if op["read_only"] and op["actions"] == ["probe"]}
        self.assertEqual({entry.key for entry in CARDS if entry.user_phrases and entry.questions
                          and entry.route.strip()}, set(PLANS))
        for entry in CARDS:
            with self.subTest(key=entry.key):
                self.assertIsInstance(entry.probes, tuple)
                self.assertLessEqual(set(entry.probes), allowed)
                self.assertIn(entry.key, PLANS)
        for invalid in ("probe.unknown", "repair.boot", "disk.publish", "lab.verify"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                card("bad", "", "标题", "现象", "反证", "检查", probes=(invalid,))

    def test_local_edits_do_not_inherit_or_supply_probes(self):
        from library import overlay
        row = dict(title="本地", symptoms="症状", counter="反证", check="检查",
                   probes=("probe.network",), route="本地路由")
        original = next(c for c in CARDS if c.key == "boot.emergency")
        self.assertTrue(original.probes)
        cards = overlay((original,), {}, True, {original.key: row, "user." + "a"*32: row})
        self.assertEqual(len(cards), 2)
        for entry in cards:
            self.assertEqual((entry.probes, entry.route), ((), ""))


class Cases(unittest.TestCase):
    @patch("library.changes", return_value={})
    def test_nvme_offline_search(self, _changes):
        for query in ("NVMe I/O timeout", "nvme0: I/O 23 QID 2 timeout, aborting"):
            result = search(query)
            self.assertEqual(result["backend"], "bm25")
            self.assertEqual(result["options"][0]["id"], "disk.io")
            self.assertEqual(result["options"][0]["confidence"], "待核实")

    def test_coverage(self):
        self.assertEqual(set(PLANS), ids(browse=True))
        self.assertTrue(RUNBOOKS.keys() <= PLANS.keys())
        known = {op["id"] for op in REGISTRY.catalog() if op["id"].startswith("repair.")}
        related = {lookup(c.key, browse=True)["related_skill"] for c in CARDS}
        self.assertEqual(related - {None}, known)
        for c in CARDS:
            self.assertTrue(all(PLANS[c.key]))

    def test_unknown_target(self):
        self.assertNotIn("arm.dtb", ids(mode="offline"))
        self.assertNotIn("config.updates", ids(system="ubuntu", mode="offline"))
        self.assertEqual(ids(system="windows"), {"win.bcd", "win.loader", "win.sequence"})
        self.assertFalse(ids(system="windows", mode="live"))
        self.assertFalse(ids(mode="other"))

    def test_non_linux_aliases_exclude_linux_cards_and_plans(self):
        with patch("library.changes", return_value={}):
            for name in ("macOS", " Darwin ", "osx", "win32", "win64", "windows"):
                with self.subTest(name=name):
                    self.assertNotIn("disk.mount_opts", ids(system=name, browse=True))
                    self.assertFalse(search("dpkg was interrupted", system=name)["options"])
                    with self.assertRaises(ValueError):
                        lookup("disk.changed", system=name)

    @patch("library.changes", return_value={})
    def test_manual_boot_file_cards(self, _changes):
        for system, phrase, expected in (("win32", "BCD", "win.bcd"),
                                         ("win64", "sequence_mismatch", "win.sequence"),
                                         ("darwin", "闪烁问号文件夹", "mac.folder"),
                                         ("osx", "开机出现禁止标志", "mac.prohibitory"),
                                         ("windows", "winload.exe", "win.loader"),
                                         ("darwin", "APFS", "mac.volume"),
                                         ("macOS", "BootKernelExtensions.kc", "mac.kernel")):
            with self.subTest(system=system):
                row = search(phrase, system=system, mode="offline")["options"][0]
                self.assertEqual(row["id"], expected)
                self.assertFalse(row["auto"])
                plan = lookup(expected, system=system)
                self.assertTrue(plan["advisory_only"])
                self.assertIsNone(plan["related_skill"])
                self.assertNotIn(expected, ids(system="ubuntu", browse=True))
                with self.assertRaises(ValueError):
                    lookup(expected, system="ubuntu")
                self.assertFalse(ids(mode="simulation", system=system))

    @patch("library.changes", return_value={})
    def test_platform_guides_are_not_auto_remedies(self, _changes):
        for key, query, context in (
            ("apk.index", "APKINDEX.tar.gz", {"system": "alpine"}),
            ("pacman.lock", "pacman db.lck", {"system": "arch"}),
            ("zypp.lock", "zypper PackageKit", {"system": "opensuse-tumbleweed"}),
            ("loong.efi", "BOOTLOONGARCH64.EFI", {"arch": "loongarch64"}),
            ("riscv.efi", "BOOTRISCV64.EFI", {"arch": "riscv64"}),
        ):
            with self.subTest(key=key):
                result = search(query, mode="offline", **context)["options"][0]
                self.assertEqual(result["id"], key)
                self.assertEqual(result["auto"], not key.endswith(".efi"))
                self.assertIsNone(lookup(key, mode="offline", **context)["related_skill"])
                with self.assertRaises(ValueError):
                    lookup(key, system="windows", arch="amd64")
                if key.endswith(".efi"):
                    self.assertNotIn(key, ids(mode="live", **context))

    def test_platform(self):
        ctx = release("ID=ubuntu\nVERSION_ID=24.04\nNAME=Ubuntu\nARCHITECTURE=arm64")
        result = ids(system=ctx["id"], version=ctx["version"], arch=ctx["arch"], mode="offline")
        self.assertTrue({"disk.inode", "arm.dtb", "config.updates", "deb.dpkg"} <= result)
        self.assertFalse({"rpm.repo", "x86.grub", "guest.serial", "cpu.load"} & result)
        self.assertIn("euler.kernel", ids(system="openEuler", mode="check"))
        self.assertIn("x86.microcode", ids(arch="amd64"))
        self.assertIn("guest.serial", ids(mode="simulation"))

    def test_plans_fail_closed(self):
        for kwargs in ({}, dict(system="debian", version="24.04"),
                       dict(system="ubuntu", version="24.04", mode="live")):
            with self.assertRaises(ValueError):
                lookup("config.updates", **kwargs)
        self.assertTrue(lookup("config.updates", system="ubuntu", version="24.04")["advisory_only"])
        with self.assertRaises(ValueError):
            lookup("unknown")

    def test_filter_before_online(self):
        with patch("embedding.similarity", side_effect=TimeoutError) as api:
            search("启动", True, mode="offline", arch="x86_64", system="debian")
        texts = " ".join(api.call_args.args[1])
        self.assertIn("传统 BIOS", texts)
        self.assertNotIn("ARM64", texts)
        self.assertNotIn("Netplan", texts)

    def test_log_from_other_os(self):
        signals = log_signals(["dpkg was interrupted", "nf_conntrack: table full"])
        report = dict(mode="offline", target_os={"id": "openeuler"},
                      history=[dict(signal=label) for label in signals])
        self.assertEqual([o["id"] for o in explain(report)["options"]], ["network.conntrack"])
        report["target_os"]["id"] = "debian"
        self.assertIn("deb.dpkg", {o["id"] for o in explain(report)["options"]})

    def test_manual_guide_not_in_search(self):
        for option in search("inode")["options"]:
            self.assertNotIn("guidance", option)
            self.assertNotIn("related_skill", option)
