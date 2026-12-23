"""验证依赖下载清单一致性、摘要校验、防降级和失败清理，不访问外网。"""
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import downloads


class _FakeResponse:
    def __init__(self, payload, url):
        self._stream = io.BytesIO(payload)
        self._url = url
        self.headers = {"Content-Length": str(len(payload))}

    def read(self, size=-1):
        return self._stream.read(size)

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, payload, url="https://example.org/file.bin"):
        self.payload = payload
        self.url = url

    def open(self, req, timeout=30):
        return _FakeResponse(self.payload, self.url)


class DownloadTests(unittest.TestCase):
    def test_catalog_matches_sources_json(self):
        sources = json.loads((Path(__file__).resolve().parents[1] / "catalog/sources.json").read_text(encoding="utf8"))
        file_items = {row["id"]: row for row in sources["components"]}
        code_items = {row["id"]: row for row in downloads.COMPONENTS}
        self.assertEqual(set(file_items), set(code_items))
        for item_id, row in code_items.items():
            other = file_items[item_id]
            self.assertEqual(row["mode"], other["mode"])
            for field in ("url", "sha256", "sha512"):
                self.assertEqual(row.get(field), other.get(field))

    def test_validate_rejects_unsafe_items(self):
        good_hash = hashlib.sha256(b"ok").hexdigest()
        for bad in (
            dict(url="http://example.org/a", filename="a", sha256=good_hash),
            dict(url="https://u:p@example.org/a", filename="a", sha256=good_hash),
            dict(url="https://example.org/a", filename="../a", sha256=good_hash),
            dict(url="https://example.org/a", filename="a"),
        ):
            with self.assertRaises(ValueError):
                downloads.validate_item(bad)

    def test_download_verify_exists_and_cleanup(self):
        payload = b"hello systraveler"
        digest = hashlib.sha256(payload).hexdigest()
        item = dict(id="t", category="model", name="test", filename="model.gguf",
                    size_bytes=len(payload), url="https://example.org/model.gguf", sha256=digest)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            # 摘要不匹配时清理临时文件且不落盘目标文件
            with self.assertRaises(ValueError):
                downloads.download_file(item, dest, opener=_FakeOpener(b"corrupt"))
            self.assertFalse((dest / "model.gguf").exists())
            self.assertEqual(list(dest.glob(".syst-*.part")), [])
            # 校验通过后落盘；重复调用识别已存在且跳过下载
            status, path = downloads.download_file(item, dest, opener=_FakeOpener(payload))
            self.assertEqual(status, "downloaded")
            self.assertEqual(path.read_bytes(), payload)
            status2, _ = downloads.download_file(item, dest, opener=_FakeOpener(b"ignored"))
            self.assertEqual(status2, "exists")
            # 已存在但被篡改的文件禁止静默覆盖
            path.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                downloads.download_file(item, dest, opener=_FakeOpener(payload))
            # 响应被降级为 HTTP 时中止
            path.unlink()
            with self.assertRaises(ValueError):
                downloads.download_file(item, dest, opener=_FakeOpener(payload, "http://example.org/x"))
            self.assertFalse(path.exists())

    def test_install_packages_rejects_flags(self):
        with patch("sys.platform", "linux"), patch("shutil.which", return_value="/usr/bin/dnf"):
            with self.assertRaises(ValueError):
                downloads.install_packages(["--nogpgcheck", "linux-firmware"])

    def test_gpu_guide_identifies_virtual_gpu(self):
        fake = {"gpu": [dict(vendor="VMware", name="VMware SVGA II（虚拟显卡）", driver="vmwgfx", virtual=True)]}
        with patch("host.sense", return_value=fake), patch("sys.stdout", new_callable=io.StringIO) as out:
            downloads.show_gpu_guide()
            self.assertIn("VMware 虚拟环境不需要", out.getvalue())
