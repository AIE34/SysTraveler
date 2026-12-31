"""国际化（i18n）、终端保守 ASCII 降级与子命令预留单元测试。"""
import builtins
import importlib.util
import io
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

_SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(_SRC))

import i18n  # noqa: E402
import simple  # noqa: E402


def _load_cli():
    spec = importlib.util.spec_from_file_location("syst_main", _SRC / "__main__.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load_cli()


class FakeStream:
    """模拟不同编码和 TTY 状态的终端输出流。"""

    def __init__(self, encoding="utf-8", isatty=True):
        self.encoding = encoding
        self._isatty = isatty

    def isatty(self):
        return self._isatty

    def fileno(self):
        return 1


class TestI18nDetection(unittest.TestCase):
    def tearDown(self):
        i18n.set_mode("zh")

    def test_parse_lang_valid_and_invalid(self):
        for mode in ("auto", "zh", "en", "ascii"):
            self.assertEqual(i18n.parse_lang(mode), mode)
            self.assertEqual(i18n.parse_lang(mode.upper()), mode)
        with self.assertRaises(ValueError):
            i18n.parse_lang("fr")

    def test_extract_lang_arg_respects_double_dash(self):
        lang, rest = i18n.extract_lang_arg(["--lang", "ascii", "scan", "--", "--lang", "zh"])
        self.assertEqual(lang, "ascii")
        self.assertEqual(rest, ["scan", "--", "--lang", "zh"])

        lang2, rest2 = i18n.extract_lang_arg(["windows", "--lang=en", "--flag"])
        self.assertEqual(lang2, "en")
        self.assertEqual(rest2, ["windows", "--flag"])

        with self.assertRaises(ValueError):
            i18n.extract_lang_arg(["--lang"])
        with self.assertRaises(ValueError):
            i18n.extract_lang_arg(["--lang", "jp"])

    def test_syst_lang_env_overrides(self):
        stream = FakeStream("utf-8", True)
        self.assertEqual(i18n.detect_mode({"SYST_LANG": "en"}, stream, "linux"), "en")
        self.assertEqual(i18n.detect_mode({"SYST_LANG": "ascii"}, stream, "linux"), "ascii")
        self.assertEqual(i18n.detect_mode({"SYST_LANG": "zh_CN.UTF-8"}, stream, "linux"), "zh")
        self.assertEqual(i18n.detect_mode({"SYST_LANG": "en_US.UTF-8"}, stream, "linux"), "en")
        self.assertEqual(i18n.detect_mode({"SYST_LANG": "C"}, stream, "linux"), "ascii")
        self.assertEqual(i18n.detect_mode({"SYST_LANG": "POSIX"}, stream, "linux"), "ascii")

    def test_linux_tty_and_missing_font_fallback_to_ascii(self):
        utf8_tty = FakeStream("utf-8", True)
        self.assertEqual(
            i18n.detect_mode({"TERM": "linux", "LANG": "zh_CN.UTF-8"}, utf8_tty, "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "vt100", "LANG": "zh_CN.UTF-8"}, utf8_tty, "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "dumb", "LANG": "zh_CN.UTF-8"}, utf8_tty, "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode(
                {"TERM": "xterm-256color", "LANG": "zh_CN.UTF-8"},
                utf8_tty,
                "linux",
                ttyname=lambda _fd: "/dev/tty1",
            ),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode(
                {"TERM": "xterm-256color", "LANG": "zh_CN.UTF-8"},
                utf8_tty,
                "linux",
                ttyname=lambda _fd: "/dev/console",
            ),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "xterm-256color", "SYST_NO_CJK": "1"}, utf8_tty, "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "xterm-256color", "SYST_FONT": "missing"}, utf8_tty, "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "xterm-256color", "LANG": "C"}, utf8_tty, "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "xterm-256color", "LANG": "en_US.ISO-8859-1"}, utf8_tty, "linux"),
            "ascii",
        )

    def test_non_utf8_stream_fallback_to_ascii(self):
        self.assertEqual(
            i18n.detect_mode({"TERM": "xterm-256color", "LANG": "zh_CN.UTF-8"}, FakeStream("ascii", True), "linux"),
            "ascii",
        )
        self.assertEqual(
            i18n.detect_mode({"TERM": "xterm-256color", "LANG": "zh_CN.UTF-8"}, FakeStream("latin-1", True), "linux"),
            "ascii",
        )

    def test_utf8_pty_selects_zh_or_en(self):
        utf8_tty = FakeStream("utf-8", True)
        self.assertEqual(
            i18n.detect_mode(
                {"TERM": "xterm-256color", "LANG": "zh_CN.UTF-8"},
                utf8_tty,
                "linux",
                ttyname=lambda _fd: "/dev/pts/0",
            ),
            "zh",
        )
        self.assertEqual(
            i18n.detect_mode(
                {"TERM": "xterm-256color", "LANG": "en_US.UTF-8"},
                utf8_tty,
                "linux",
                ttyname=lambda _fd: "/dev/pts/0",
            ),
            "en",
        )

    def test_allow_color_disabled_in_ascii(self):
        utf8_tty = FakeStream("utf-8", True)
        i18n.set_mode("ascii")
        self.assertFalse(i18n.allow_color(stdout=utf8_tty, env={"TERM": "xterm-256color"}))
        i18n.set_mode("en")
        self.assertTrue(i18n.allow_color(stdout=utf8_tty, env={"TERM": "xterm-256color"}))


class TestTranslationAndAsciiSafety(unittest.TestCase):
    def tearDown(self):
        i18n.set_mode("zh")

    def test_ascii_never_uses_question_mark_replacement(self):
        i18n.set_mode("ascii")
        samples = [
            "系统旅人",
            "无法识别的新型动态中文错误消息",
            "路径 /dev/sda1 与命令 syst assess --target /mnt/root 出现未翻译故障",
            "──  主菜单  ·  →  ↳  •  ≥  ×  —  …  ›",
            "UUID=1234-ABCD 确认令牌 TOKEN-9988 仍保持原样",
        ]
        for text in samples:
            rendered = i18n.to_ascii(text)
            self.assertTrue(rendered.isascii(), f"非 ASCII 输出: {rendered!r}")
            self.assertNotIn("??", rendered, f"禁止问号替换: {rendered!r}")
            self.assertNotIn("[text]", rendered, f"禁止有损占位替换: {rendered!r}")

        # 验证关键路径、命令、UUID 与令牌原样保留
        mixed = i18n.to_ascii("路径 /dev/sda1 命令 syst assess --target /mnt/root 令牌 CONFIRM-42")
        self.assertIn("/dev/sda1", mixed)
        self.assertIn("syst assess --target /mnt/root", mixed)
        self.assertIn("CONFIRM-42", mixed)

    def test_non_ascii_path_reversible_escape(self):
        i18n.set_mode("ascii")
        original = "/tmp/测试目录/配置文件_α😀/fstab"
        escaped = i18n.to_ascii(original)
        self.assertTrue(escaped.isascii(), escaped)
        self.assertNotIn("??", escaped)
        self.assertNotIn("[text]", escaped)
        self.assertIn("/tmp/", escaped)
        self.assertIn("/fstab", escaped)
        self.assertEqual(i18n.unescape_ascii(escaped), original)

        # 纯 ASCII 路径和确认令牌必须原样保持
        for pure in ("/dev/sda1", r"C:\Users\Admin\disk.img", "TOKEN-9988-ABCD"):
            self.assertEqual(i18n.to_ascii(pure), pure)

    def test_error_and_ai_output_safe_fallback(self):
        i18n.set_mode("en")
        self.assertEqual(i18n.format_error("设备不在当前清单中"), "Device is not in the current list")
        self.assertEqual(
            i18n.format_error("vfat 分区仅允许只读检查"),
            "vfat partition is read-only check only (writes refused)",
        )
        # 未翻译 AI 输出在 en 模式下安全保留原文
        self.assertEqual(i18n.format_ai_output("自定义 AI 建议 /etc/fstab"), "自定义 AI 建议 /etc/fstab")

        i18n.set_mode("ascii")
        ai_ascii = i18n.format_ai_output("自定义 AI 建议 /etc/fstab")
        self.assertTrue(ai_ascii.isascii())
        self.assertIn("/etc/fstab", ai_ascii)
        self.assertNotIn("??", ai_ascii)
        self.assertNotIn("[text]", ai_ascii)
        self.assertIn("AI", ai_ascii)

    def test_terminal_io_scoped_and_no_global_pollution(self):
        orig_stdout = sys.stdout
        orig_stderr = sys.stderr
        orig_input = builtins.input
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        seen_prompts = []

        def fake_input(prompt=""):
            seen_prompts.append(prompt)
            return "CONFIRM-42"

        i18n.set_mode("ascii")
        with mock.patch.object(sys, "stdout", out_buf), \
                mock.patch.object(sys, "stderr", err_buf), \
                mock.patch.object(builtins, "input", fake_input):
            with i18n.terminal_io():
                print("vfat 分区仅允许只读检查")
                print("审批拒绝", file=sys.stderr)
                token = builtins.input("请输入确认令牌 CONFIRM-42 > ")
                self.assertEqual(token, "CONFIRM-42")
                with i18n.raw_output():
                    print('{"note": "原样中文"}')
            # 退出上下文后立即恢复
            self.assertIs(sys.stdout, out_buf)
            self.assertIs(sys.stderr, err_buf)
            self.assertIs(builtins.input, fake_input)

        self.assertIs(sys.stdout, orig_stdout)
        self.assertIs(sys.stderr, orig_stderr)
        self.assertIs(builtins.input, orig_input)

        out_text = out_buf.getvalue()
        err_text = err_buf.getvalue()
        self.assertIn("vfat partition is read-only check only", out_text)
        self.assertIn('{"note": "原样中文"}', out_text)
        self.assertIn("Approval denied", err_text)
        self.assertTrue(seen_prompts[0].isascii(), seen_prompts[0])
        self.assertIn("CONFIRM-42", seen_prompts[0])

    def test_simple_summary_modes(self):
        report = {
            "skills": [
                {"id": "host.units", "status": "risk", "evidence": []},
                {"id": "fstab.references", "status": "clue", "evidence": [{"mount": "/boot", "issue": "missing"}]},
            ],
            "history": [{"signal": "存储 I/O 错误", "last": "2026-12-20 10:00:00"}],
        }
        i18n.set_mode("zh")
        zh_text = simple.summary(report)
        self.assertIn("本次检查   ·   发现异常线索", zh_text)
        self.assertIn("历史记录   ·   不代表当前仍有故障", zh_text)

        i18n.set_mode("en")
        en_text = simple.summary(report)
        self.assertIn("Current Check | Anomaly clues found", en_text)
        self.assertIn("Some system services failed to start.", en_text)
        self.assertIn("File I/O error", en_text)

        i18n.set_mode("ascii")
        ascii_text = simple.summary(report)
        self.assertTrue(ascii_text.isascii(), ascii_text)
        self.assertNotIn("??", ascii_text)


class TestCLIIntegration(unittest.TestCase):
    def tearDown(self):
        i18n.set_mode("zh")

    def test_local_vector_label_follows_request_even_with_same_model_name(self):
        for backend in ("bm25+shared", "bm25-fallback"):
            for option, expected, other in (("--local", "Loopback", "Online"), ("--online", "Online", "Loopback")):
                with (mock.patch.object(sys, "argv", ["syst", "--lang", "ascii", "search", option, "BCD"]),
                      mock.patch("retrieval.search", return_value=dict(backend=backend, options=[])),
                      mock.patch.object(sys, "stdout", new_callable=io.StringIO) as buf):
                    cli.main()
                    self.assertIn(expected, buf.getvalue())
                    self.assertNotIn(other, buf.getvalue())

    def test_search_wraps_at_38_columns(self):
        import unicodedata

        def render(lang, width, args):
            with (mock.patch.object(sys, "argv", ["syst", "--lang", lang, "search", *args]),
                  mock.patch.object(cli.shutil, "get_terminal_size", return_value=os.terminal_size((width, 24))),
                  mock.patch.object(cli, "COLOR", False),
                  mock.patch("library.changes", return_value={}),
                  mock.patch.object(sys, "stdout", new_callable=io.StringIO) as buf):
                cli.main()
                return buf.getvalue()

        for lang in ("zh", "ascii", "en"):
            for args in (["--plan", "boot.mount"], ["mount: /boot/efi: can't find UUID=C707-7421."]):
                narrow = render(lang, 38, args)
                self.assertNotIn("\\x1b", narrow)
                for line in narrow.splitlines():
                    self.assertLessEqual(sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1
                                             for c in line), 38, line)
                flat = "".join(narrow.split())
                self.assertIn("UUID", flat)
                self.assertIn(("回滚" if lang == "zh" else "rollback") if "--plan" in args else "probe.offline_fstab", flat)
                self.assertEqual(render(lang, 38, args + ["--json"]), render(lang, 100, args + ["--json"]))

    def test_service_exit_search_is_readable_on_narrow_terminals(self):
        import unicodedata

        def render(lang, args):
            with (mock.patch.object(sys, "argv", ["syst", "--lang", lang, "search", "--system", "debian", *args]),
                  mock.patch.object(cli.shutil, "get_terminal_size", return_value=os.terminal_size((38, 24))),
                  mock.patch.object(cli, "COLOR", False),
                  mock.patch("library.changes", return_value={}),
                  mock.patch.object(sys, "stdout", new_callable=io.StringIO) as buf):
                cli.main()
                return buf.getvalue()

        for status, key in (("209/STDOUT", "stdio"), ("217/USER", "identity"), ("226/NAMESPACE", "namespace")):
            for args in (["status=" + status], ["--plan", "service." + key]):
                data = json.loads(render("zh", args + ["--json"]))
                for lang in ("zh", "en", "ascii"):
                    text = render(lang, args)
                    self.assertNotIn("\\u", text)
                    if lang != "zh":
                        self.assertTrue((text if lang == "ascii" else text.replace("·", "-")).isascii(), text)
                    for line in text.splitlines():
                        self.assertLessEqual(sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1
                                                 for c in line), 38, line)
                    self.assertEqual(json.loads(render(lang, args + ["--json"])), data)

    def test_boot_guides_are_readable_and_json_is_unchanged(self):
        def render(lang, args):
            with (mock.patch.object(sys, "argv", ["syst", "--lang", lang, "search", *args]),
                  mock.patch.object(cli.shutil, "get_terminal_size", return_value=os.terminal_size((100, 24))),
                  mock.patch.object(sys, "stdout", new_callable=io.StringIO) as buf):
                cli.main()
                return buf.getvalue()

        for system, keys in (("windows", ("win.sequence", "win.bcd", "win.loader")),
                             ("macos", ("mac.folder", "mac.prohibitory", "mac.volume", "mac.kernel")),
                             ("debian", ("boot.mount",))):
            for key in keys:
                args = ["--system", system, "--plan", key]
                baseline = json.loads(render("zh", args + ["--json"]))
                self.assertTrue(baseline["advisory_only"])
                self.assertIn(baseline["prerequisite"], render("zh", args))
                for lang in ("ascii", "en"):
                    text = render(lang, args)
                    self.assertTrue((text if lang == "ascii" else text.replace("─", "-")).isascii(), text)
                    self.assertNotIn("\\u", text)
                    self.assertIn("backup", text)
                    self.assertEqual(json.loads(render(lang, args + ["--json"])), baseline)

    def test_version_defined_without_hardcoding(self):
        self.assertIsInstance(cli.VERSION, str)
        self.assertTrue(cli.VERSION.strip())

    def test_cli_ascii_help_includes_new_entries(self):
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", ["syst", "--lang", "ascii", "--help"]), \
                mock.patch.object(sys, "stdout", buf):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()
        self.assertEqual(ctx.exception.code, 0)
        out = buf.getvalue()
        self.assertTrue(out.isascii(), out)
        self.assertNotIn("??", out)
        self.assertIn("capabilities", out)
        self.assertIn("boot-lab", out.replace("-\n", "-"))
        self.assertIn("mount-plan", out.replace("-\n", "-"))
        self.assertNotIn("windows", out)
        self.assertNotIn("sandbox", out)
        self.assertNotIn("\\u", out)

    def test_portable_commands_use_readable_help_and_stable_json(self):
        import tempfile

        def output(lang, *args):
            buf = io.StringIO()
            with mock.patch.object(sys, "argv", ["syst", "--lang", lang, *args]), \
                    mock.patch.object(sys, "stdout", buf):
                try:
                    cli.main()
                except SystemExit as exc:
                    self.assertEqual(exc.code, 0)
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as folder:
            args = ["boot-files", folder, "--efi", folder, "--architecture", "--macos-version", "--bcd-header"]
            baseline = json.loads(output("zh", *args, "--json"))
            for lang in ("ascii", "en"):
                for command in ("boot-files", "boot-lab", "scripts"):
                    help_text = output(lang, command, "--help")
                    self.assertTrue(help_text.isascii(), help_text)
                    self.assertNotIn("\\u", help_text)
                text = output(lang, *args)
                self.assertIn("System evidence", text)
                self.assertIn("BCD header", text)
                self.assertNotIn("\\u", text)
                self.assertTrue(text.isascii())
                self.assertEqual(json.loads(output(lang, *args, "--json")), baseline)

    def test_cli_ascii_scan_simulation(self):
        fake_report = {
            "devices": [],
            "locations": [],
            "notes": ["未找到可用系统。"],
        }
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", ["syst", "--lang", "ascii", "scan"]), \
                mock.patch.object(cli, "scan", return_value=fake_report), \
                mock.patch.object(sys, "stdout", buf):
            code = cli.main()
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertTrue(out.isascii(), out)
        self.assertNotIn("??", out)
        self.assertIn("No usable system found.", out)

    def test_json_output_not_polluted_by_ascii_mode(self):
        fake_report = {
            "devices": [],
            "locations": [],
            "notes": ["未找到中文测试备注"],
        }
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", ["syst", "--lang", "ascii", "scan", "--json"]), \
                mock.patch.object(cli, "scan", return_value=fake_report), \
                mock.patch.object(sys, "stdout", buf):
            code = cli.main()
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["notes"], ["未找到中文测试备注"])
        self.assertEqual(payload["version"], cli.VERSION)
        self.assertTrue(payload["read_only"])

    def test_ascii_heading_and_start_menu_new_safe_entries(self):
        i18n.set_mode("ascii")
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            cli.heading("01  主机感知")
        out = buf.getvalue()
        self.assertTrue(out.isascii(), out)
        self.assertIn("Host Info", out)
        self.assertNotIn("??", out)

        menu_buf = io.StringIO()
        # 主菜单精简为 1/2/3/0，c/l/w/s 均不再响应；进入 3(系统设置) 后 0(退出)
        inputs = iter(["c", "l", "w", "s", "3", "0"])
        configured = []
        with mock.patch("preferences.load", return_value={}), \
                mock.patch("preferences.configure", side_effect=lambda _sel: configured.append(True) or 0), \
                mock.patch.object(cli, "_current_mode_summary", return_value="Rules mode (AI disabled)"), \
                mock.patch("builtins.input", side_effect=lambda _prompt="": next(inputs)), \
                mock.patch.object(sys, "stdout", menu_buf):
            code = cli.start_menu(None)
        self.assertEqual(code, 0)
        menu_out = menu_buf.getvalue()
        self.assertIn("[1] User Mode", menu_out)
        self.assertIn("[2] Expert Mode", menu_out)
        self.assertIn("[3] Settings", menu_out)
        self.assertNotIn("[W] Windows Client", menu_out)
        self.assertNotIn("[C] Capabilities", menu_out)
        self.assertNotIn("[S] Sandbox", menu_out)
        self.assertNotIn("[L] Language", menu_out)
        self.assertIn("[0] Exit", menu_out)
        self.assertEqual(configured, [True])

    def test_settings_includes_capabilities_and_language(self):
        import preferences as prefs
        i18n.set_mode("ascii")
        calls = []
        fake_cap = types.ModuleType("capabilities")

        def _fake_cap_main(argv):
            calls.append(argv)
            if len(calls) == 2:
                raise SystemExit(1)
            return 0

        fake_cap.main = _fake_cap_main
        seen_menus = []
        actions = iter(["capabilities", "capabilities", "language", "en", None])

        def _fake_select(title, items):
            seen_menus.append((title, [value for _, value in items]))
            return next(actions)

        with mock.patch.dict(sys.modules, {"capabilities": fake_cap}), \
                mock.patch("preferences.load", return_value=prefs.DEFAULT.copy()), \
                mock.patch("builtins.input", side_effect=AssertionError("should not prompt save")), \
                mock.patch.object(sys, "stdout", io.StringIO()):
            self.assertEqual(prefs.configure(_fake_select), 0)
        self.assertEqual(seen_menus[0], (
            "系统设置",
            ["ai", "llm", "service", "hardware", "network", "downloads", "cards", "capabilities", "language"],
        ))
        self.assertEqual(seen_menus[3], ("语言设置", ["auto", "zh", "en", "ascii"]))
        self.assertEqual(calls, [[], []])
        self.assertEqual(i18n.get_mode(), "en")

    def test_reserved_lazy_subcommands_dispatch(self):
        mapping = {
            "capabilities": "capabilities",
        }
        for subcmd, mod_name in mapping.items():
            fake_mod = types.ModuleType(mod_name)
            captured = {}

            def _fake_main(argv, _cap=captured):
                _cap["argv"] = argv
                return 42

            fake_mod.main = _fake_main
            with mock.patch.dict(sys.modules, {mod_name: fake_mod}), \
                    mock.patch.object(sys, "argv", ["syst", "--lang", "en", subcmd, "--check", "x"]):
                code = cli.main()
            self.assertEqual(code, 42)
            self.assertEqual(captured["argv"], ["--check", "x"])
            self.assertEqual(i18n.get_mode(), "en")


if __name__ == "__main__":
    unittest.main()
