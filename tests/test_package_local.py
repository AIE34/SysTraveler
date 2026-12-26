"""tests/test_package_local.py —— 本地可复现构建与验收脚本单元测试。

所有构建与验收均在独立 tempfile 临时目录中完成，不触碰仓内 dist/ 或任何真实盘。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import package_local  # noqa: E402


class PackageLocalTest(unittest.TestCase):
    """验证 package_local 的可复现构建、安全防护与验收能力。"""

    def test_build_and_verify_reproducible_in_tempdir(self) -> None:
        """在独立临时目录中构建两次并完整验收，验证产物逐字节可复现且验收通过。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_test_") as tmp:
            tmp_path = Path(tmp)
            out_a = tmp_path / "run-a"
            out_b = tmp_path / "run-b"

            rc_a = package_local.main(["--build", "--verify", "--output-dir", str(out_a)])
            rc_b = package_local.main(["--build", "--output-dir", str(out_b)])
            self.assertEqual(rc_a, 0)
            self.assertEqual(rc_b, 0)

            for name in (
                package_local.APP_NAME,
                package_local.README_NAME,
                package_local.MANIFEST_NAME,
                f"SysTraveler-{package_local.parse_version(REPO_ROOT / 'src')}-local.zip",
            ):
                self.assertTrue((out_a / name).is_file(), f"缺少产物 {name}")
                self.assertEqual(
                    (out_a / name).read_bytes(),
                    (out_b / name).read_bytes(),
                    f"两次构建产物不一致：{name}",
                )

            # 校验 shebang 与 zipapp 仅含常规 .py
            raw = (out_a / package_local.APP_NAME).read_bytes()
            self.assertTrue(raw.startswith(b"#!/usr/bin/env python3\n"))
            with zipfile.ZipFile(out_a / package_local.APP_NAME, "r") as zf:
                names = zf.namelist()
                self.assertTrue(all(n.endswith(".py") for n in names))
                self.assertIn("__main__.py", names)

    def test_refuses_overwrite_and_old_dist_syst(self) -> None:
        """拒绝覆盖已存在目录，拒绝写入旧 dist/syst 路径。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_guard_") as tmp:
            existing = Path(tmp) / "already"
            existing.mkdir()
            with self.assertRaises(package_local.PackageError):
                package_local.resolve_build_dir(
                    root=REPO_ROOT,
                    version="3.0.0",
                    output_dir=existing,
                )
            with self.assertRaises(package_local.PackageError):
                package_local.resolve_build_dir(
                    root=REPO_ROOT,
                    version="3.0.0",
                    output_dir=REPO_ROOT / "dist" / "syst",
                )
            with self.assertRaises(package_local.PackageError):
                package_local.validate_suffix("../escape")
            self.assertEqual(package_local.validate_suffix("rc1"), "rc1")

    def test_rejects_symlink_in_source_tree(self) -> None:
        """源码目录包含符号链接时必须拒绝打包并给出可操作错误。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_sym_") as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "__main__.py").write_text('VERSION = "3.0.0"\n', encoding="utf-8")
            target = Path(tmp) / "secret.py"
            target.write_text("x = 1\n", encoding="utf-8")
            link = src / "evil.py"
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest("当前环境不支持创建符号链接")
            with self.assertRaises(package_local.PackageError) as ctx:
                package_local.collect_sources(src)
            self.assertIn("拒绝", str(ctx.exception))

    def test_verify_detects_tampered_artifact_and_source_mismatch(self) -> None:
        """验收能够检测产物篡改与源码不一致并给出可操作原因。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_tamper_") as tmp:
            out_dir = Path(tmp) / "pkg"
            self.assertEqual(package_local.main(["--build", "--output-dir", str(out_dir)]), 0)
            readme_path = out_dir / package_local.README_NAME
            readme_path.write_text("tampered\n", encoding="utf-8")

            report = package_local.verify_package(
                out_dir=out_dir,
                src_dir=REPO_ROOT / "src",
                doc_paths=[REPO_ROOT / "doc" / "usage.md"],
                root=REPO_ROOT,
            )
            self.assertFalse(report["ok"])
            manifest_check = next(c for c in report["checks"] if c["name"] == "manifest")
            self.assertFalse(manifest_check["ok"])
            self.assertTrue(manifest_check["action"])

    def test_markdown_relative_link_validation(self) -> None:
        """新增文档 Markdown 相对路径校验：有效通过、断链和越界失败。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_doc_") as tmp:
            root = Path(tmp)
            doc_dir = root / "doc"
            doc_dir.mkdir()
            (root / "README.md").write_text("# ok\n", encoding="utf-8")
            good_doc = doc_dir / "good.md"
            good_doc.write_text(
                "参见 [主页](../README.md) 与 [外链](https://example.com)。\n"
                "```md\n[示例忽略](not-exist.md)\n```\n",
                encoding="utf-8",
            )
            ok_res = package_local.check_markdown_links([good_doc], root)
            self.assertTrue(ok_res.ok, ok_res.detail)

            bad_doc = doc_dir / "bad.md"
            bad_doc.write_text("断链 [缺失](missing.md) 与越界 [外部](../../outside.md)。\n", encoding="utf-8")
            bad_res = package_local.check_markdown_links([bad_doc], root)
            self.assertFalse(bad_res.ok)
            self.assertIn("missing.md", bad_res.detail)
            self.assertIn("越出仓库根", bad_res.detail)

    def test_verify_cli_checks_repo_doc_links_and_json_contract(self) -> None:
        """通过 CLI JSON 输出验证仓内 doc/usage.md 相对路径与 mount-plan 契约。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_cli_") as tmp:
            out_dir = Path(tmp) / "pkg"
            rc = package_local.main(["--build", "--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            report = package_local.verify_package(
                out_dir=out_dir,
                src_dir=REPO_ROOT / "src",
                doc_paths=[REPO_ROOT / "doc" / "usage.md"],
                root=REPO_ROOT,
            )
            self.assertTrue(report["ok"], json.dumps(report, ensure_ascii=False, indent=2))
            by_name = {c["name"]: c for c in report["checks"]}
            for required in (
                "manifest",
                "source_match",
                "dist_zip",
                "cli_version",
                "cli_ascii_help",
                "cli_mount_plan",
                "doc_links",
            ):
                self.assertIn(required, by_name)
                self.assertTrue(by_name[required]["ok"], f"{required}: {by_name[required]['detail']}")

    def test_verify_blocks_cli_when_zipapp_has_trailing_bytes_or_extra_entry(self) -> None:
        """zipapp 存在尾随字节或额外成员时，必须阻止运行其 CLI。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_untrusted_") as tmp:
            out_dir = Path(tmp) / "pkg"
            self.assertEqual(package_local.main(["--build", "--output-dir", str(out_dir)]), 0)
            app_path = out_dir / package_local.APP_NAME
            original = app_path.read_bytes()

            # 场景 1：在 zipapp 末尾追加字节，ZIP 目录仍可读，但整包字节不一致
            app_path.write_bytes(original + b"TRAIL")
            with mock.patch.object(package_local, "_run_zipapp") as mocked_run:
                report = package_local.verify_package(
                    out_dir=out_dir,
                    src_dir=REPO_ROOT / "src",
                    doc_paths=[REPO_ROOT / "doc" / "usage.md"],
                    root=REPO_ROOT,
                )
            self.assertFalse(report["ok"])
            mocked_run.assert_not_called()
            by_name = {c["name"]: c for c in report["checks"]}
            self.assertFalse(by_name["source_match"]["ok"])
            for cli_name in ("cli_version", "cli_ascii_help", "cli_mount_plan"):
                self.assertFalse(by_name[cli_name]["ok"])
                self.assertIn("已阻止运行", by_name[cli_name]["detail"])

            # 场景 2：在 zipapp 内注入额外 .py 文件
            with zipfile.ZipFile(app_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                with zipfile.ZipFile(
                    __import__("io").BytesIO(original[len(package_local.SHEBANG) + 1 :]),
                    mode="r",
                ) as orig_zf:
                    for info in orig_zf.infolist():
                        zf.writestr(info, orig_zf.read(info.filename))
                zf.writestr("evil_extra.py", b"print('boom')\n")
            app_path.write_bytes((package_local.SHEBANG + "\n").encode("utf-8") + app_path.read_bytes())

            with mock.patch.object(package_local, "_run_zipapp") as mocked_run:
                report_extra = package_local.verify_package(
                    out_dir=out_dir,
                    src_dir=REPO_ROOT / "src",
                    doc_paths=[REPO_ROOT / "doc" / "usage.md"],
                    root=REPO_ROOT,
                )
            self.assertFalse(report_extra["ok"])
            mocked_run.assert_not_called()
            self.assertIn("多余", next(c for c in report_extra["checks"] if c["name"] == "source_match")["detail"])

    def test_default_doc_links_cover_readme_and_all_doc_markdown(self) -> None:
        """默认文档收集覆盖 README.md 与 doc/ 下全部 .md 文件，并准确报告坏链。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_all_docs_") as tmp:
            root = Path(tmp)
            sub_dir = root / "doc" / "sub"
            sub_dir.mkdir(parents=True)
            (root / "README.md").write_text("查看 [指南](doc/guide.md)\n", encoding="utf-8")
            (root / "doc" / "guide.md").write_text("查看 [细节](sub/detail.md)\n", encoding="utf-8")
            (sub_dir / "detail.md").write_text("返回 [主页](../../README.md)\n", encoding="utf-8")

            docs = package_local.collect_default_doc_paths(root)
            rel_docs = [p.relative_to(root).as_posix() for p in docs]
            self.assertEqual(rel_docs, ["README.md", "doc/guide.md", "doc/sub/detail.md"])
            ok_res = package_local.check_markdown_links(docs, root)
            self.assertTrue(ok_res.ok, ok_res.detail)

            # 注入坏链后应报告具体文件与坏链目标
            (sub_dir / "detail.md").write_text("坏链 [缺失](no-such.md)\n", encoding="utf-8")
            bad_res = package_local.check_markdown_links(docs, root)
            self.assertFalse(bad_res.ok)
            self.assertIn("doc/sub/detail.md", bad_res.detail)
            self.assertIn("no-such.md", bad_res.detail)

    def test_verify_chinese_path_and_temp_zipapp_cli_exit_codes(self) -> None:
        """在中文临时路径下构建验收，并检查临时 zipapp 与 CLI 失败退出码。"""
        with tempfile.TemporaryDirectory(prefix="syst_pkg_中文_") as tmp:
            out_dir = Path(tmp) / "中文产物目录"
            rc_build = package_local.main(["--build", "--output-dir", str(out_dir)])
            self.assertEqual(rc_build, 0)

            app_path = out_dir / package_local.APP_NAME
            ok_proc = package_local._run_zipapp(app_path, ["--version"])
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn("SysTraveler", ok_proc.stdout)

            bad_proc = package_local._run_zipapp(app_path, ["--definitely-invalid-flag"])
            self.assertNotEqual(bad_proc.returncode, 0)

            # package_local.py CLI 失败码检查
            self.assertEqual(
                package_local.main(["--verify", str(Path(tmp) / "missing-dir"), "--json"]),
                1,
            )
            self.assertEqual(
                package_local.main(["--build", "--output-dir", str(out_dir), "--json"]),
                1,
            )
            self.assertEqual(
                package_local.main(["--build", "--suffix", "../bad", "--json"]),
                1,
            )
            bad_doc = Path(tmp) / "bad.md"
            bad_doc.write_text("[broken](nope.md)\n", encoding="utf-8")
            self.assertEqual(
                package_local.main(["--verify", str(out_dir), "--doc", str(bad_doc), "--json"]),
                1,
            )
            with self.assertRaises(SystemExit) as ctx:
                package_local.main([])
            self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
