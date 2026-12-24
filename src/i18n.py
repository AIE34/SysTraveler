"""终端语言选择、保守 ASCII 降级与界面文案渲染。

仅作用于终端人类可读输出，绝不修改机器 JSON、文件日志、命令、路径或确认令牌。
"""
import locale
import os
import re
import sys

from translations import EXACT, PHRASES, UNICODE_TO_ASCII

MODES = ("auto", "zh", "en", "ascii")
CONCRETE_MODES = ("zh", "en", "ascii")

# Linux 虚拟控制台或哑终端通常缺少中文字体，保守使用纯 ASCII 英文
_ASCII_TERMS = ("linux", "vt100", "vt102", "vt220", "dumb", "cons25")
_LINUX_TTY_RE = re.compile(r"^/dev/(?:tty\d+|console)$")
_NON_ASCII_ESCAPE_RE = re.compile(r"\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})")

# 仅在 terminal_io 作用域内使用的线程本地原始输出计数，避免全局污染
import builtins
import contextlib
import threading

_LOCAL = threading.local()

# 模块级状态：记录用户配置模式和实际生效模式
_CONFIGURED_MODE = "auto"
_RESOLVED_MODE = None


def parse_lang(value):
    """严格校验 --lang 参数，仅接受 auto|zh|en|ascii。"""
    text = (value or "").strip().lower()
    if text not in MODES:
        raise ValueError(f"Invalid language mode '{value}'; expected one of: auto, zh, en, ascii")
    return text


def _parse_env_lang(value):
    """解析 SYST_LANG，同时兼容常见 locale 前缀（如 zh_CN.UTF-8、en_US、C）。"""
    text = (value or "").strip().lower()
    if not text:
        return None
    if text in MODES:
        return text
    if text in ("c", "posix") or text.startswith(("c.", "posix.")):
        return "ascii"
    if text.startswith("zh"):
        return "zh"
    if text.startswith("en"):
        return "en"
    return None


def is_linux_virtual_console(env=None, stream=None, platform=None, ttyname=None):
    """判断是否为 Linux 虚拟控制台 tty 或哑终端。"""
    env = os.environ if env is None else env
    stream = sys.stdout if stream is None else stream
    platform = sys.platform if platform is None else platform
    is_tty = bool(getattr(stream, "isatty", lambda: False)())
    term = str(env.get("TERM", "")).strip().lower()
    if platform == "linux" and is_tty and (term in _ASCII_TERMS or term.startswith("linux-")):
        return True
    if is_tty and (term in ("linux", "vt100", "vt102", "vt220", "cons25") or term.startswith("linux-")):
        return True
    if platform != "linux":
        return False
    try:
        if is_tty:
            name = ttyname(stream.fileno()) if ttyname else os.ttyname(stream.fileno())
            if _LINUX_TTY_RE.match(str(name)):
                return True
    except (AttributeError, OSError, ValueError):
        pass
    return False


def encoding_supports_cjk(stream=None):
    """检查输出流编码是否能无损编码中文字符。"""
    stream = sys.stdout if stream is None else stream
    enc = getattr(stream, "encoding", None)
    if not enc:
        # 内存缓冲（如 io.StringIO）无 encoding 属性，不视为非 UTF-8 终端
        if not getattr(stream, "isatty", lambda: False)():
            return True
        enc = locale.getpreferredencoding(False)
    if not enc:
        return False
    try:
        "系统旅人".encode(enc, errors="strict")
        return True
    except (LookupError, UnicodeEncodeError):
        return False


def font_may_miss_cjk(env=None):
    """根据环境变量提示判断终端字体或 locale 是否可能缺失中文支持。"""
    env = os.environ if env is None else env
    if str(env.get("SYST_NO_CJK", "")).strip().lower() in ("1", "true", "yes", "on"):
        return True
    font_hint = str(env.get("SYST_FONT", "")).strip().lower()
    if font_hint in ("missing", "none", "ascii", "latin", "no-cjk"):
        return True
    loc = (env.get("LC_ALL") or env.get("LC_CTYPE") or env.get("LANG") or "").strip().lower()
    if not loc:
        return False
    if loc in ("c", "posix"):
        return True
    if "." in loc:
        charset = loc.split(".", 1)[1].split("@", 1)[0]
        if charset and charset not in ("utf-8", "utf8"):
            return True
    return False


def detect_mode(env=None, stream=None, platform=None, ttyname=None):
    """按环境变量和终端能力自动解析具体语言模式（zh|en|ascii）。"""
    env = os.environ if env is None else env
    stream = sys.stdout if stream is None else stream
    platform = sys.platform if platform is None else platform

    override = _parse_env_lang(env.get("SYST_LANG"))
    if override in CONCRETE_MODES:
        return override

    # Linux 控制台 tty、非 UTF-8 编码或疑似缺失字体时保守降级到纯 ASCII 英文
    if is_linux_virtual_console(env=env, stream=stream, platform=platform, ttyname=ttyname):
        return "ascii"
    if not encoding_supports_cjk(stream=stream):
        return "ascii"
    if font_may_miss_cjk(env=env):
        return "ascii"

    loc = (env.get("LC_ALL") or env.get("LC_CTYPE") or env.get("LANG") or "").strip().lower()
    if loc.startswith("en"):
        return "en"
    if loc.startswith("zh"):
        return "zh"
    return "zh"


def set_mode(mode, *, env=None, stream=None, platform=None, ttyname=None):
    """设置语言模式（auto|zh|en|ascii），并返回实际生效模式。"""
    global _CONFIGURED_MODE, _RESOLVED_MODE
    parsed = parse_lang(mode)
    _CONFIGURED_MODE = parsed
    if parsed == "auto":
        # 显式设为 auto 时，忽略可能冲突的旧 SYST_LANG，只按终端环境探测
        probe_env = dict(os.environ if env is None else env)
        if probe_env.get("SYST_LANG", "").strip().lower() in CONCRETE_MODES:
            probe_env.pop("SYST_LANG", None)
        _RESOLVED_MODE = detect_mode(env=probe_env, stream=stream, platform=platform, ttyname=ttyname)
    else:
        _RESOLVED_MODE = parsed
    return _RESOLVED_MODE


def get_mode():
    """获取当前生效的具体语言模式（zh|en|ascii）。"""
    global _RESOLVED_MODE
    if _RESOLVED_MODE is None:
        _RESOLVED_MODE = detect_mode()
    return _RESOLVED_MODE


def get_configured_mode():
    """获取当前配置的模式（auto|zh|en|ascii）。"""
    return _CONFIGURED_MODE


def reset_mode(env=None, stream=None, platform=None, ttyname=None):
    """重新根据 SYST_LANG 和终端环境解析语言模式。"""
    global _CONFIGURED_MODE, _RESOLVED_MODE
    env = os.environ if env is None else env
    override = _parse_env_lang(env.get("SYST_LANG"))
    _CONFIGURED_MODE = override if override in MODES else "auto"
    _RESOLVED_MODE = detect_mode(env=env, stream=stream, platform=platform, ttyname=ttyname)
    return _RESOLVED_MODE


def extract_lang_arg(argv):
    """从参数列表中提取 --lang（遇到 -- 停止），避免破坏子命令参数解析。"""
    lang = None
    rest = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            rest.extend(argv[i:])
            break
        if arg == "--lang":
            if i + 1 >= len(argv):
                raise ValueError("Missing value for --lang; expected one of: auto, zh, en, ascii")
            lang = parse_lang(argv[i + 1])
            i += 2
            continue
        if arg.startswith("--lang="):
            lang = parse_lang(arg.split("=", 1)[1])
            i += 1
            continue
        rest.append(arg)
        i += 1
    return lang, rest


def _replace_phrases(text):
    """按词典替换已知短语，保留路径、命令和数字等 ASCII 片段。"""
    result = text
    for src, dst in PHRASES:
        if src in result:
            result = result.replace(src, dst)
    return result


def escape_non_ascii(text):
    """将剩余非 ASCII 字符可逆转义为 \\uXXXX / \\UXXXXXXXX，ASCII 字符原样保留。"""
    raw = str(text)
    if raw.isascii():
        return raw
    out = []
    for ch in raw:
        code = ord(ch)
        if code < 128:
            out.append(ch)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


def unescape_ascii(text):
    """还原 escape_non_ascii 产生的 \\uXXXX / \\UXXXXXXXX 转义序列。"""
    def _decode(match):
        hex_val = match.group(1) or match.group(2)
        return chr(int(hex_val, 16))
    return _NON_ASCII_ESCAPE_RE.sub(_decode, str(text))


def _translate_line(raw_line):
    """按行执行精确词典匹配和短语替换，保留首尾空白与换行。"""
    if raw_line in EXACT:
        return EXACT[raw_line]
    stripped = raw_line.strip()
    if stripped in EXACT:
        lead = raw_line[: len(raw_line) - len(raw_line.lstrip())]
        trail = raw_line[len(raw_line.rstrip()) :]
        return lead + EXACT[stripped] + trail
    return _replace_phrases(raw_line)


def to_ascii(text, *, fallback=True):
    """将任意文本无损安全转换为纯 ASCII。

    已知界面文案优先译为英文；常见 Unicode 符号映射为等价 ASCII；
    仍含非 ASCII 的片段（如中文路径、动态错误或 AI 自由输出）采用可逆的
    \\uXXXX / \\UXXXXXXXX 转义，绝不输出问号替换串或丢弃路径/令牌信息。
    """
    raw = str(text)
    if raw.isascii():
        return raw
    if raw in EXACT:
        return EXACT[raw]
    stripped = raw.strip()
    if stripped in EXACT:
        lead = raw[: len(raw) - len(raw.lstrip())]
        trail = raw[len(raw.rstrip()) :]
        return lead + EXACT[stripped] + trail

    converted = _replace_phrases(raw)
    if not converted.isascii():
        out = []
        for ch in converted:
            if ord(ch) < 128:
                out.append(ch)
            elif ch in UNICODE_TO_ASCII:
                out.append(UNICODE_TO_ASCII[ch])
            else:
                out.append(ch)
        converted = "".join(out)

    if converted.isascii():
        return converted
    if not fallback:
        return "".join(ch for ch in converted if ord(ch) < 128)
    return escape_non_ascii(converted)


def tr(text, **kwargs):
    """按当前语言模式翻译界面文本，未翻译内容安全回退。"""
    mode = get_mode()
    raw = str(text)
    if mode == "zh":
        return raw.format(**kwargs) if kwargs else raw

    if raw in EXACT:
        translated = EXACT[raw]
    elif "\n" in raw:
        translated = "".join(_translate_line(part) for part in raw.splitlines(keepends=True))
    else:
        translated = _translate_line(raw)

    if kwargs:
        try:
            translated = translated.format(**kwargs)
        except (KeyError, ValueError, IndexError):
            pass

    if mode == "ascii":
        return to_ascii(translated)
    return translated


def _is_raw():
    return getattr(_LOCAL, "raw_depth", 0) > 0


@contextlib.contextmanager
def raw_output():
    """在当前线程内临时关闭终端翻译，确保 JSON/机器输出原样写出。"""
    depth = getattr(_LOCAL, "raw_depth", 0)
    _LOCAL.raw_depth = depth + 1
    try:
        yield
    finally:
        _LOCAL.raw_depth = depth


class _TranslatedWriter:
    """轻量终端输出代理：仅在 terminal_io 作用域内按当前语言翻译人类文本。"""

    def __init__(self, stream):
        self.wrapped = stream

    def write(self, data):
        if not isinstance(data, str) or _is_raw() or get_mode() == "zh" or data.isascii():
            return self.wrapped.write(data)
        return self.wrapped.write(tr(data))

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def __getattr__(self, name):
        return getattr(self.wrapped, name)


@contextlib.contextmanager
def terminal_io(*, translate_stdout=True, translate_stderr=True, translate_input=True):
    """在 CLI 入口作用域内包装标准流与 input 提示，退出时无条件恢复。

    不修改导入期全局状态，不影响机器 JSON、日志、配置文件或其它 Python 调用方。
    """
    orig_stdout = sys.stdout
    orig_stderr = sys.stderr
    orig_input = builtins.input

    wrapped_stdout = orig_stdout
    wrapped_stderr = orig_stderr
    wrapped_input = orig_input

    if translate_stdout and not isinstance(orig_stdout, _TranslatedWriter):
        wrapped_stdout = _TranslatedWriter(orig_stdout)
        sys.stdout = wrapped_stdout
    if translate_stderr and not isinstance(orig_stderr, _TranslatedWriter):
        wrapped_stderr = _TranslatedWriter(orig_stderr)
        sys.stderr = wrapped_stderr
    if translate_input and not getattr(orig_input, "_syst_i18n_wrapped", False):
        def _translated_input(prompt=""):
            if isinstance(prompt, str) and prompt and not _is_raw() and get_mode() != "zh":
                prompt = tr(prompt)
            return orig_input(prompt)

        _translated_input._syst_i18n_wrapped = True
        wrapped_input = _translated_input
        builtins.input = wrapped_input

    try:
        yield
    finally:
        if sys.stdout is wrapped_stdout:
            sys.stdout = orig_stdout
        if sys.stderr is wrapped_stderr:
            sys.stderr = orig_stderr
        if builtins.input is wrapped_input:
            builtins.input = orig_input


def format_error(error):
    """安全格式化错误/拒绝消息，保留路径、命令和关键编号。"""
    text = str(error)
    mode = get_mode()
    if mode == "zh":
        return text
    return tr(text)


def format_ai_output(text):
    """安全渲染 AI 输出文本：中文保留原文，英文优先词典回退原文，ASCII 绝不出问号。"""
    raw = str(text)
    mode = get_mode()
    if mode == "zh":
        return raw
    if mode == "en":
        return EXACT.get(raw, raw)
    return to_ascii(raw)


def rule_char(default="─"):
    return "-" if get_mode() == "ascii" else default


def sep():
    return " | " if get_mode() == "ascii" else " · "


def bullet():
    return "*" if get_mode() == "ascii" else "•"


def arrow():
    return "->" if get_mode() == "ascii" else "→"


def branch_glyph():
    return "|-> " if get_mode() == "ascii" else "↳ "


def em_dash():
    return "--" if get_mode() == "ascii" else "—"


def prompt_arrow():
    return ">" if get_mode() == "ascii" else "›"


def mode_label(mode=None):
    target = get_mode() if mode is None else mode
    labels = {
        "auto": "auto",
        "zh": "zh (中文)" if get_mode() == "zh" else "zh",
        "en": "en (English)" if get_mode() != "ascii" else "en (English)",
        "ascii": "ascii (ASCII)",
    }
    return labels.get(target, target)


def allow_color(stdout=None, env=None):
    """ASCII 模式下保守禁用 ANSI 转义色码，防止老式终端显示乱码。"""
    stdout = sys.stdout if stdout is None else stdout
    env = os.environ if env is None else env
    if get_mode() == "ascii":
        return False
    return (
        bool(getattr(stdout, "isatty", lambda: False)())
        and "NO_COLOR" not in env
        and env.get("TERM") != "dumb"
    )
