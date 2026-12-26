"""根据当前配置和目标系统线索提出修复建议，不依赖故障注入历史。"""
from dataclasses import dataclass
import codecs
import re

from targets import regular


@dataclass(frozen=True)
class Rule:
    key: str
    label: str
    path: str
    symptom: str
    explanation: str
    max_bytes: int = 65536

    def file(self, root):
        from repair import private_file
        if not regular(root, self.path):
            raise ValueError("配置文件不可用")
        file = private_file(root / self.path)
        if file.stat().st_size > self.max_bytes:
            raise ValueError("配置文件过大")
        return file


RULES = (
    Rule("boot", "启动挂载失败", "etc/fstab", "系统可能无法启动。", "使用唯一含内核或 EFI 引导文件的启动分区"),
    Rule("hostname", "主机名错误", "etc/hostname", "电脑名称格式不正确。", "优先使用本机地址对应的名称，否则规范当前名称"),
    Rule("keyboard", "键盘布局错误", "etc/default/keyboard", "键盘输入可能错位。", "使用美式键盘布局"),
    Rule("updates", "软件源错误", "etc/apt/sources.list.d/ubuntu.sources", "软件更新可能失败。", "按发行版和更新类型选用 Ubuntu 官方源"),
    Rule("clock", "时间同步异常", "etc/systemd/timesyncd.conf", "系统时间可能无法同步。", "移除无效地址，使用系统默认时间源"),
    Rule("logs", "日志轮转异常", "etc/logrotate.conf", "旧日志可能无法自动整理。", "保留最近 4 份轮转日志"),
    Rule("console", "控制台乱码", "etc/default/console-setup", "屏幕上的文字可能显示不全。", "使用 UTF-8 编码"),
    Rule("grub", "引导根分区引用失配", "boot/grub/grub.cfg", "系统找不到根分区，可能停在 initramfs。",
         "将失效的 GRUB root=UUID 恢复为当前核验的根分区 UUID", max_bytes=262144),
)
INDEX = {r.key: r for r in RULES}
CONFIG_RULES = tuple(r for r in RULES if r.key not in ("boot", "grub"))
MOUNT_KEYS = ("UUID", "PARTUUID", "LABEL", "PARTLABEL")
MOUNT_ROLES = ("root", "swap", "data", "boot", "efi")
HOST = re.compile(r"(?=.{1,63}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*", re.I)
FIELDS = {"keyboard": "XKBLAYOUT", "updates": "URIs", "clock": "NTP",
          "logs": "rotate", "console": "CHARMAP"}


def hostname(value, read):
    hosts = read("etc/hosts") or ""
    names = {p[1].split(".")[0] for line in hosts.splitlines()
             if len(p := line.split("#")[0].split()) > 1 and p[0] == "127.0.1.1"
             and HOST.fullmatch(p[1]) and not p[1].startswith("localhost")}
    if len(names) == 1:
        return names.pop()
    if names:
        return None
    fixed = re.sub("[^A-Za-z0-9-]+", "-", value).strip("-")[:63].rstrip("-")
    return fixed if HOST.fullmatch(fixed) else None


def archive(text, pos, read):
    """核对软件源和发行版线索，不能确认适用的仓库时不猜测替换地址。"""
    release = read("etc/os-release") or read("usr/lib/os-release") or ""
    values = dict(re.findall(r'^(ID|VERSION_CODENAME)=["\x27]?([a-z0-9]+)["\x27]?[ \t]*$', release, re.M))
    code = values.get("VERSION_CODENAME")
    if values.get("ID") != "ubuntu" or code not in ("noble", "jammy"):
        return None
    start = max([0] + [m.end() for m in re.finditer(r"\n[ \t]*\n", text[:pos])])
    stanza = re.split(r"\n[ \t]*\n", text[start:], maxsplit=1)[0]
    suites = re.findall(r"^Suites:[ \t]*(.+)$", stanza, re.M)
    if (len(re.findall(r"^URIs:", stanza, re.M | re.I)) != 1
            or len(re.findall(r"^Signed-By:", stanza, re.M | re.I)) != 1
            or len(suites) != 1 or not re.search(r"^Signed-By:\s*/usr/share/keyrings/ubuntu-archive-keyring\.gpg[ \t]*$", stanza, re.M)
            or re.search(r"^(?:Trusted|Allow-Insecure):|^[ \t]+\S", stanza, re.I | re.M)):
        return None
    pockets = set(suites[0].split())
    if pockets == {code + "-security"}:
        return "https://security.ubuntu.com/ubuntu/"
    if pockets and pockets <= {code, code + "-updates", code + "-backports"}:
        return "https://archive.ubuntu.com/ubuntu/"
    return None


def replacement(key, value, text, pos, read):
    """按字段和上下文判断是否需要替换，保留已有的合法配置。"""
    if key == "hostname":
        if HOST.fullmatch(value) or "?" in value or "/" in value or "=" in value:
            return False
        return hostname(value, read)
    if key == "logs":
        if re.fullmatch(r"-1|[0-9]+", value):
            return False
        if re.search(r"[{}]", text[:pos]):
            return None
        return "4"
    if key == "updates":
        if value and all(re.match(r"^[a-zA-Z][\w+.-]*:\S+", v) for v in value.split()):
            return False
        if len(value.split()) > 1 or "@" in value:
            return None
        return archive(text, pos, read)
    if key == "clock":
        if not value:
            return False
        invalid = [v for v in value.split() if v.lower().endswith(".invalid") or
                   not re.fullmatch(r"[a-z0-9_.:%-]+", v, re.I)]
        if not invalid:
            return False
        sections = re.findall(r"^\[([^\]]+)\]", text[:pos], re.M)
        if sections[-1:] != ["Time"] or "#" in value or ";" in value:
            return None
        return " ".join(v for v in value.split() if v not in invalid)
    if not value:
        return False
    if key == "keyboard":
        if re.fullmatch(r"[\w]+(?:,[\w]+)*", value, re.ASCII):
            return False
        if re.search(r"""^XKBVARIANT\s*=\s*["']?[\w]""", text, re.M):
            return None
        return "us"
    if value.lower() in ("guess", "auto", "armscii-8", "georgian-academy", "georgian-ps"):
        return False
    if len(value) > 64 or not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        return None
    try:
        codecs.lookup(value)
        return False
    except (LookupError, ValueError):
        return "UTF-8"


def propose(key, text, read):
    """仅在可以唯一定位修改位置时返回完整新配置。False 表示无须改动，None 表示无法安全判断。"""
    if not text:
        return False
    if "\x00" in text or "\ufffd" in text or len(text) > 65536 or any(
            len(line) > 2048 for line in text.splitlines()):
        return None
    if key == "hostname":
        matches = list(re.finditer(r"^[ \t]*([^#\s][^#\r\n]*?)[ \t]*$", text, re.M))
    else:
        sep = {"updates": ":", "logs": r"[ \t]+"}.get(key, "=")
        pattern = r"^[ \t]*" + FIELDS[key] + r"[ \t]*" + sep + r"""[ \t]*(["']?)([^"'\r\n#]*?)\1[ \t]*(?:#.*)?$"""
        matches = list(re.finditer(pattern, text, re.M))
    changes = []
    for m in matches:
        group = 1 if key == "hostname" else 2
        value = m[group]
        new = replacement(key, value, text, m.start(), read)
        if new is False:
            continue
        if new is None or len(matches) > 1 and key != "updates":
            return None
        a, b = m.span(group)
        if key == "clock" and not new:
            changes.append((m.start(), m.start(), "#"))
        else:
            changes.append((a, b, new))
    if len(changes) != 1:
        return None if changes else False
    a, b, new = changes[0]
    return text[:a] + new + text[b:]


def inspect(read):
    """收集异常项供初筛展示，写入前还需重新读取文件并生成方案。"""
    findings = []
    for rule in CONFIG_RULES:
        try:
            text = read(rule.path)
            if not text or propose(rule.key, text, read) is False:
                continue
        except OSError:
            continue
        findings.append(dict(key=rule.key, label=rule.label, path=rule.path, symptom=rule.symptom))
    return findings
