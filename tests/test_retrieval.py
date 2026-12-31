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
        for status, key in (("208/STDIN", "stdio"), ("209/STDOUT", "stdio"), ("222/STDERR", "stdio"),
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
