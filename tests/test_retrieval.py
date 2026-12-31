"""离线验证检索、证据隔离与外发边界。常规测试不依赖网络和密钥。"""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import embedding
from casebook import CARDS
from evidence import normalize
from knowledge import enrich
from offline import new_report, apply_skills
from retrieval import search, explain
from skills import REGISTRY


class RetrievalTests(unittest.TestCase):
    @patch("library.changes", return_value={})
    def test_exact_service_exit_does_not_recommend_other_failure_types(self, _):
        for status, key in (("200/CHDIR", "env"), ("203/EXEC", "env"),
                            ("208/STDIN", "stdio"), ("209/STDOUT", "stdio"), ("222/STDERR", "stdio"),
                            ("216/GROUP", "identity"), ("217/USER", "identity"), ("226/NAMESPACE", "namespace")):
            event = f"\x1b[1mlab-out.service: Main process exited, code=exited, status={status}\x1b[0m"
            with patch("embedding.similarity", side_effect=lambda q, docs: [1.0] * len(docs)) as scorer:
                for query in ("status=" + status, event):
                    for online in (False, True):
                        rows = search(query, online, system="debian")["options"]
                        self.assertEqual([r["id"] for r in rows], ["service." + key])
                self.assertEqual(len(scorer.call_args.args[1]), 1)
        items = search("status=209/STDOUT status=217/USER", system="fedora")["options"]
        self.assertTrue({"service.stdio", "service.identity"} <= {r["id"] for r in items})

    def test_fulltext(self):
        self.assertEqual(len(CARDS), len({c.key for c in CARDS}))
        for q, key in (("还有剩余空间却无法新建文件", "disk.inode"),
                       ("内核崩溃 kernel panic", "boot.panic"), ("网卡未启用", "network.link")):
            self.assertEqual(search(q)["options"][0]["id"], key)
        self.assertFalse(search("zzznotfound")["options"])

    def test_fallback(self):
        with patch("embedding.similarity", side_effect=TimeoutError):
            data = search("inode", True)
        self.assertEqual(data["backend"], "bm25-fallback")
        self.assertEqual(data["options"], search("inode")["options"])

    def test_invalid_reranking_discards_whole_batch(self):
        for backend, func in ((True, "similarity"), ("local", "similarity_local")):
            for tail in ([], [1, 1], [True], [float("nan")], [float("inf")], [-1.5], ["1"]):
                with self.subTest(backend=backend, tail=tail), patch(
                    "embedding." + func, side_effect=lambda q, texts, *cfg: [1] * (len(texts) - 1) + tail
                ):
                    result = search("zzznomatch", backend)
                    self.assertEqual(result["backend"], "bm25-fallback")
                    self.assertEqual(result["options"], [])
        with patch("embedding.similarity", side_effect=lambda q, texts: [1] * len(texts)), \
                patch("embedding.model_name", side_effect=ValueError):
            self.assertEqual(search("inode", True)["options"], search("inode")["options"])

    def test_vector_reranking_is_not_confidence(self):
        with patch("embedding.similarity", return_value=[0.1]*(len(CARDS)-1)+[.99]):
            result = search("zzznomatch", True)
        self.assertEqual(result["options"][0]["id"], CARDS[-1].key)
        self.assertEqual(result["options"][0]["confidence"], "待核实")

    def test_redacted(self):
        r = new_report("offline", "SECRET", "SECRET")
        apply_skills("UUID=SECRET /boot ext4 defaults", [dict(path="SECRET", uuid="x")], r)
        with patch("embedding.similarity", return_value=[0.9]*len(CARDS)) as post:
            result = explain(r, True)
        self.assertNotIn("SECRET", str(post.call_args))
        self.assertEqual({c["id"] for c in result["options"]}, {"disk.changed", "disk.absent"})
        self.assertTrue(all(c["confidence"] == "待核实" for c in result["options"]))

    def test_confidence_distinguishes_history(self):
        r = dict(mode="offline", history=[dict(signal="空间不足")],
                 skills=REGISTRY.run("offline", filesystem={"free_inodes_pct": 2, "free_blocks_pct": 60}))
        options = {o["id"]: o for o in explain(r)["options"]}
        self.assertEqual(options["disk.inode"]["confidence"], "中")
        self.assertEqual(options["disk.space"]["confidence"], "待核实")
        self.assertEqual(len(options["disk.inode"]["refs"]), 2)

    @patch("library.changes", return_value={})
    def test_noncurrent_risk_cannot_borrow_a_current_source(self, _changes):
        rows = [dict(source="probe", scope="offline", codes=["io_error"], ref="a", status="clue"),
                dict(source="skill", scope="offline", codes=["io_error"], ref="b", status="clue")]
        for scope in ("history", "simulation", "offline"):
            with self.subTest(scope=scope):
                extra = dict(rows[0], scope=scope, ref="c", status="risk")
                found = search("I/O", evidence=rows + [extra], mode="offline", system="debian")
                option = next(x for x in found["options"] if x["id"] == "disk.io")
                self.assertEqual(option["confidence"], "高" if scope == "offline" else "中")
                self.assertEqual(option["refs"], ["a", "b", "c"])

    @patch("library.changes", return_value={})
    def test_historical_metric_cannot_confirm_generic_current_space_error(self, _changes):
        for metric in ("inode", "space"):
            rows = [dict(source="probe", scope="offline", codes=["full"], ref="a", status="risk"),
                    dict(source="log", scope="history", codes=[metric], ref="b", status="risk")]
            found = search("ENOSPC", evidence=rows, mode="offline", system="debian")
            option = next(x for x in found["options"] if x["id"] == "disk." + metric)
            self.assertTrue(option["current"])
            self.assertEqual(option["confidence"], "待核实")

    def test_history_cannot_displace_current_candidates(self):
        r = new_report("offline", "/dev/demo", "Linux")
        apply_skills("UUID=absent /boot ext4 defaults", [dict(path="demo", uuid="x")], r)
        r["history"] = [{"signal": "挂载或设备等待失败"}, {"signal": "存储 I/O 错误"}]
        with patch("embedding.similarity", return_value=[-1, -1]+[1]*(len(CARDS)-2)):
            options = explain(r, True)["options"]
        self.assertEqual({o["id"] for o in options[:2]}, {"disk.absent", "disk.changed"})

    def test_simulation_isolated(self):
        r = dict(mode="simulation", skills=REGISTRY.run("simulation", stage="内核崩溃"),
                 history=[dict(signal="存储 I/O 错误")])
        options = explain(r)["options"]
        self.assertEqual([o["id"] for o in options], ["boot.panic"])
        self.assertEqual(options[0]["confidence"], "待核实")
        self.assertFalse(normalize(dict(r, mode="live"))["records"])

    def test_live_and_check(self):
        current = REGISTRY.run("check", kernel={"lines": 3, "signals": ["内存耗尽或 OOM 终止"]})
        live = REGISTRY.run("live", samples=[dict(oom_kill=2)], signals=[])
        report = dict(mode="live", skills=live, check=dict(skills=current))
        options = explain(report)["options"]
        self.assertEqual(options[0]["confidence"], "高")
        self.assertEqual(options[0]["id"], "memory.oom")
        self.assertEqual(len(options[0]["refs"]), 2)

    def test_no_request_for_unknown(self):
        with patch("embedding.similarity") as api:
            self.assertEqual(explain(dict(mode="offline"), True)["backend"], "none")
            api.assert_not_called()

    def test_invalid_vector(self):
        for v in [[0.0]*1024, [1.0], [float("nan")]*1024]:
            with self.assertRaises(ValueError):
                embedding.normalize(v)

    @patch.dict("os.environ", SYST_VECTOR_CACHE="off")
    def test_batching(self):
        with patch("embedding.request", side_effect=lambda b, *_: [(1,)]*len(b)) as post:
            self.assertEqual(len(embedding.index(tuple(map(str, range(24))), "test")), 24)
            self.assertEqual([len(x.args[0]) for x in post.call_args_list], [10, 10, 4])

    def test_response_reordered(self):
        vec = [1.0] + [0.0]*1023
        with patch.dict("os.environ", DASHSCOPE_API_KEY="mock"), patch("embedding.http.client.HTTPSConnection") as cli:
            response = cli.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps(dict(data=[
                dict(index=1, embedding=vec[::-1]), dict(index=0, embedding=vec)])).encode()
            self.assertEqual(embedding.request(["a", "b"], "test", 1)[0][0], 1)
            response.read.return_value = b'{"data":[]}'
            with self.assertRaises(ValueError):
                embedding.request(["a"], "test", 1)

    def test_bad_indices_and_oversized_response(self):
        vec = [1.0] + [0.0]*1023
        with patch("embedding.preferences.key_for", return_value="mock"), patch(
            "embedding.http.client.HTTPSConnection"
        ) as cli:
            response = cli.return_value.getresponse.return_value
            response.status = 200
            for idx in (False, 0.0, "0", None, -1, 1, 0):
                raw = json.dumps(dict(data=[dict(index=idx, embedding=vec)])).encode()
                response.read.return_value = raw.ljust(2_000_001) if type(idx) is int and idx == 0 else raw
                with self.subTest(index=idx), self.assertRaises(ValueError):
                    embedding.request(["x"], "test", 1)


class HistorySearchTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from offline import BASE_LOGS
        from retrieval import search_log_report
        self.lookup = search_log_report
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "my report.json"
        source, *missing = BASE_LOGS
        result = dict(mode="offline", scope="history", copy=False, runtime="unknown", status="clue",
                      sources=[source], missing=missing, signals={"服务标准流设置失败": 1},
                      codes=["unit_stdio"], truncated=False, summary="PRIVATE",
                      detail=[dict(signal="服务标准流设置失败", code="unit_stdio", count=1, source=source)])
        self.doc = dict(probe="probe.offline_logs", mode="offline", result=result)
        self.save()

    def save(self):
        self.path.write_bytes(json.dumps(self.doc).encode())

    def test_history_cannot_become_current_or_leave_the_machine(self):
        key = "user." + "a" * 32
        custom = {key: dict(title="test", symptoms="test", counter="test", check="test",
                            system="debian", mode="offline", code="unit_stdio")}
        before = self.path.read_bytes()
        with (patch("library.changes", return_value=custom),
              patch("socket.socket", side_effect=AssertionError),
              patch("embedding.similarity_local", side_effect=AssertionError) as local,
              patch("embedding.similarity", side_effect=AssertionError) as remote):
            result = self.lookup(self.path, "debian")
            self.assertEqual({x["id"] for x in result["options"]}, {"service.stdio", key})
            self.assertEqual([x["id"] for x in self.lookup(self.path)["options"]], ["service.stdio"])
            local.assert_not_called()
            remote.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(result["authorized"])
        self.assertTrue(result["read_only"])
        self.assertNotIn("PRIVATE", str(result))
        self.assertNotIn(str(self.path), str(result))
        for item in result["options"]:
            self.assertFalse(item["current"])
            self.assertEqual(item["confidence"], "待核实")
            self.assertEqual(item["refs"], ["unit_stdio"])
            self.assertEqual("guide" in item, item["id"] != key)

    def test_reject_incomplete_ambiguous_and_over_limit(self):
        with self.assertRaises(ValueError):
            self.lookup(self.path, "windows")
        original = self.doc["result"]
        for edit in (dict(scope="live"), dict(truncated=True), dict(codes=["missing"]),
                     dict(authorized=True), dict(detail=[]), dict(runtime="running")):
            self.doc["result"] = dict(original, **edit)
            self.save()
            with self.assertRaises(ValueError):
                self.lookup(self.path)
        for raw in (b'{"probe":1,"probe":2}', b"["*2000, b"x"*131073, b"\xff"):
            self.path.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.lookup(self.path)

    def test_shareable_brief_omits_local_overrides_and_untrusted_content(self):
        import review
        self.doc["result"]["summary"] = "<script>PRIVATE</script>"
        self.save()
        with patch("library.changes", side_effect=AssertionError), patch("embedding.similarity", side_effect=AssertionError):
            doc = review.summarize(self.path, "debian")
            payload = review.html(doc)
        self.assertEqual(doc["scope"], "history")
        self.assertFalse(doc["authorized"])
        self.assertIn("service.stdio", payload)
        self.assertNotIn(str(self.path), payload)
        self.assertNotIn("PRIVATE", payload + str(doc))
        self.assertNotIn("<script", payload)
        self.assertIn("default-src 'none'", payload)
        self.assertIn("<details", payload)
        html = self.path.with_name("brief.html")
        review.save(html, payload)
        self.assertEqual(html.read_text(encoding="utf-8"), payload)
        with self.assertRaises(FileExistsError):
            review.save(html, "other")
        with self.assertRaises(ValueError):
            review.save(self.path, "other")
        self.assertEqual(html.read_text(encoding="utf-8"), payload)

    def test_brief_rejects_inconsistent_or_unrecognized_sources(self):
        import review
        self.doc["result"]["codes"] = ["env_missing"]
        self.save()
        with self.assertRaises(ValueError):
            review.summarize(self.path)
        with self.assertRaises(ValueError):
            review.summarize(self.path.parent, cycle=True)
        with self.assertRaises(ValueError):
            review.save(self.path.parent / ".." / "skip.html", "other")

    def test_menu_previews_first_card_and_exports_same_snapshot(self):
        import review
        dst = self.path.with_suffix(".html")
        choices = iter(["snapshot", 0, "save", "save", "save", None])

        def choose(title, options):
            item = next(choices)
            if item is not None:
                self.assertIn(item, [key for label, key in options])
            if item == "save":
                self.path.write_bytes(b"unrelated")
            return item

        with (patch("builtins.input", side_effect=[str(self.path), "", str(dst), str(dst)]),
              patch("builtins.print") as output, patch("library.changes", side_effect=AssertionError),
              patch("socket.socket", side_effect=AssertionError)):
            self.assertEqual(review.browse(choose), 0)
        self.assertIn("service.stdio", str(output.call_args_list))
        text = dst.read_text(encoding="utf-8")
        self.assertIn("service.stdio", text)
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn("unrelated", text)

    def test_menu_cancellation_and_rejection_do_not_write(self):
        import review
        with (patch("builtins.input", side_effect=["", EOFError, str(self.path)]),
              patch("builtins.print"), patch("review.save", side_effect=AssertionError)):
            for rc in (0, 0, 1):
                self.path.write_bytes(b"{}")
                self.assertEqual(review.browse(lambda *_: "snapshot"), rc)

    def test_clean_log_does_not_create_diagnosis(self):
        self.doc["result"].update(status="clear", codes=[], signals={}, detail=[])
        self.save()
        self.assertEqual(self.lookup(self.path)["options"], [])

    def test_report_cli_no_source_or_external_service_required(self):
        import os
        import subprocess
        root = self.path.parent
        def run(*args, code=0):
            cmd = [sys.executable, "-I", "-B", "-X", "utf8", str(Path(__file__).resolve().parents[1] / "src"),
                   "--lang", "ascii", "search", "--report", str(self.path), *args]
            env = dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root), NO_COLOR="1", COLUMNS="38")
            result = subprocess.run(cmd, cwd=root, env=env, timeout=30, capture_output=True)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertNotIn(b"PRIVATE", result.stdout + result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)
            if code:
                self.assertFalse(result.stdout)
            return result.stdout.decode("utf-8" if "--json" in args else "ascii")
        result = json.loads(run("--json"))
        self.assertEqual(result["options"][0]["guide"], "syst search --plan service.stdio")
        self.assertIn("Historical clues", run())
        for extra in ("--online", "--local", "--mode=live"):
            run(extra, code=2)
        self.doc["result"].update(status="clear", codes=[], signals={}, detail=[])
        self.save()
        self.assertIn("No matching cases", run())

    def test_do_not_follow_links(self):
        link = self.path.with_name("alias.json")
        try:
            link.symlink_to(self.path)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            self.lookup(link)


class BootSearchTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        import boot_inventory
        from retrieval import search_log_report
        self.boot = boot_inventory
        self.lookup = search_log_report
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.root / "PRIVATE.json"

    def put(self, path, data):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)

    def query(self, report, system=None):
        self.path.write_bytes(json.dumps(report).encode())
        with patch("embedding.similarity", side_effect=AssertionError), patch("library.changes", side_effect=AssertionError):
            result = self.lookup(self.path, system)
        self.assertEqual(result["scope"], "snapshot")
        self.assertTrue(result["read_only"])
        self.assertFalse(result["authorized"])
        self.assertNotIn("PRIVATE", str(result))
        for row in result["options"]:
            self.assertFalse(row["current"] or row["auto"])
            self.assertEqual(row["guide"], f"syst search --system {result['system']} --plan {row['id']}")
        return {r["id"]: r["refs"] for r in result["options"]}

    def test_windows_multiple_clues_and_tamper(self):
        from test_boot_inventory import BcdHeaderTests, BootInventory
        self.put("WINDOWS/System32/NTOSKRNL.exe", BootInventory.pe(0x8664))
        self.put("WINDOWS/System32/WinLoad.EFI", BootInventory.pe(0xAA64))
        self.put("esp/EFI/Microsoft/Boot/BCD", BcdHeaderTests.header(second=2).ljust(8192))
        doc = self.boot.inspect_root(self.root, self.root / "esp", architecture=True, bcd=True)
        self.assertEqual(self.query(doc), {"win.sequence": ["bcd.sequence_mismatch"],
                                          "win.loader": ["architecture_conflict"]})
        for edit in (dict(architecture_conflicts=[]), dict(windows_efi=None), dict(authorized=True),
                     dict(bcd_header="PRIVATE"), dict(architectures={"system": {}}),
                     dict(system="unknown"), dict(probe="probe.offline_logs")):
            with self.assertRaises(ValueError):
                self.query(dict(doc, **edit))
        with self.assertRaises(ValueError):
            self.query(doc, "macos")
        self.put("esp/EFI/Microsoft/Boot/BCD", b"")
        self.put("WINDOWS/System32/WinLoad.EFI", b"MZ")
        doc = self.boot.inspect_root(self.root, self.root / "esp", architecture=True, bcd=True)
        self.assertEqual(self.query(doc), {"win.bcd": ["bcd.truncated", "bcd.empty"]})
        with self.assertRaises(ValueError):
            self.query(dict(doc, bcd_header="sequence_mismatch"))
        self.put("esp/EFI/Microsoft/Boot/BCD", BcdHeaderTests.header().ljust(8192))
        self.assertFalse(self.query(self.boot.inspect_root(self.root, self.root / "esp", architecture=True, bcd=True)))

    def test_mac_consistent_and_unknown_abstain(self):
        import struct
        def image(cpu):
            return struct.pack("<II", 0xFEEDFACF, cpu) + bytes(24)
        self.put("System/Library/CoreServices/SystemVersion.plist", b"PRIVATE")
        self.put("sbin/launchd", image(0x0100000C))
        for data, refs in ((None, []), (b"unknown", []), (image(0x0100000C), []),
                           (image(0x01000007), ["architecture_conflict"]), (b"", ["kernel_file.empty"])):
            if data is not None:
                self.put("System/Library/Kernels/kernel", data)
            doc = self.boot.inspect_root(self.root, architecture=True, version=True)
            self.assertEqual(self.query(doc, "macos"), {"mac.kernel": refs} if refs else {})
        doc["architectures"]["system"]["sbin/launchd"] = "PRIVATE"
        with self.assertRaises(ValueError):
            self.query(doc)

    def test_boot_cli_unavailable_source(self):
        import subprocess
        self.put("Windows/System32/ntoskrnl.exe", b"x")
        self.put("Windows/System32/config/SYSTEM", b"x")
        self.put("Windows/System32/winload.exe", b"")
        cmd = [sys.executable, "-I", "-B", "-X", "utf8", str(Path(__file__).resolve().parents[1] / "src"), "--lang", "ascii"]
        self.path.write_bytes(subprocess.check_output(cmd + ["boot-files", str(self.root), "--json"]))
        (self.root / "Windows").rename(self.root / "unavailable")
        cmd += ["search", "--report", str(self.path)]
        self.assertIn(b"win.loader", subprocess.check_output(cmd))
        output = json.loads(subprocess.check_output(cmd + ["--json"]))
        self.assertEqual(output["options"][0]["refs"], ["winload_exe.empty"])
        guide = output["options"][0]["guide"].split()
        self.assertIn(b"win.loader", subprocess.check_output(cmd[:-3] + guide[1:] + ["--json"]))
        for opts in (["--online"], ["--local"], ["--system", "debian"]):
            result = subprocess.run(cmd + opts, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertNotIn(b"PRIVATE", result.stderr)
