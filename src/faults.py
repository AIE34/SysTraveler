"""Fixed, reversible Ubuntu configuration exercises and read-only checks."""
from dataclasses import dataclass
from pathlib import Path
import re
import stat


@dataclass(frozen=True)
class Fault:
    key: str
    label: str
    path: str
    healthy: str
    replacement: str
    broken: str
    symptom: str
    remedy: str

    def detects(self, text):
        return bool(re.search(self.broken, text, re.M))

    def inject(self, data):
        text = data.decode("utf8")
        if self.detects(text) or len(re.findall(self.healthy, text, re.M)) != 1:
            raise ValueError("配置不适用")
        changed = re.sub(self.healthy, self.replacement, text, count=1, flags=re.M)
        if not self.detects(changed):
            raise ValueError("故障预检失败")
        return changed.encode("utf8")

    def file(self, root):
        from repair import private_file
        parts = Path(self.path).parts
        path = root
        for part in parts[:-1]:
            path = path / part
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise ValueError("配置目录异常")
        file = private_file(path / parts[-1])
        if file.stat().st_size > 65536:
            raise ValueError("配置文件过大")
        return file


CASES = (
    Fault("hostname", "主机名错误", "etc/hostname",
          r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$", "invalid host",
          r"^[^#\s]+[ \t]+[^#\s]+[ \t]*$", "电脑名称格式不正确。", "恢复主机名"),
    Fault("keyboard", "键盘布局错误", "etc/default/keyboard",
          r'^XKBLAYOUT="[a-z]{2,8}"$', 'XKBLAYOUT="invalid-layout"',
          r'^XKBLAYOUT=["\x27]?invalid-layout', "键盘输入可能错位。", "恢复键盘布局"),
    Fault("updates", "软件源错误", "etc/apt/sources.list.d/ubuntu.sources",
          r"^URIs:[ \t]+https?://archive\.ubuntu\.com/ubuntu/?[ \t]*$", "URIs: invalid-source",
          r"^URIs:[ \t]+[A-Za-z0-9_.-]+[ \t]*$", "软件更新可能失败。", "恢复软件源地址"),
    Fault("clock", "时间同步异常", "etc/systemd/timesyncd.conf",
          r"^#NTP=.*$", "NTP=clock.invalid",
          r"^NTP=[ \t]*[a-zA-Z0-9.-]+\.invalid[ \t]*$", "系统时间可能无法同步。", "恢复时间服务器设置"),
    Fault("logs", "日志轮转异常", "etc/logrotate.conf",
          r"^rotate[ \t]+[0-9]+[ \t]*$", "rotate invalid",
          r"^[ \t]*rotate[ \t]+[a-zA-Z]+[ \t]*$", "旧日志可能无法自动整理。", "恢复日志保留设置"),
    Fault("console", "控制台乱码", "etc/default/console-setup",
          r'^CHARMAP="UTF-8"$', 'CHARMAP="INVALID-CHARSET"',
          r'^CHARMAP=["\x27]?INVALID-CHARSET', "屏幕上的文字可能显示不全。", "恢复文字编码"),
)
BY_KEY = {case.key: case for case in CASES}


def inspect(read):
    found = []
    for case in CASES:
        try:
            text = read(case.path)
        except OSError:
            continue
        if text and case.detects(text):
            found.append(dict(key=case.key, label=case.label, path=case.path, symptom=case.symptom))
    return found
