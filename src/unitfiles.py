"""Only inspect literal dependency names, never commands or environment variables."""
import re

UNIT = re.compile(r"[A-Za-z0-9_@.][A-Za-z0-9_@.:-]{0,220}\.(service|mount|socket|timer|target|path|swap)")


def validate(name):
    if not isinstance(name, str) or not UNIT.fullmatch(name):
        raise ValueError("请指定完整的单元名，不支持路径、通配符或选项")
    return name


def static_unit(name, read, history):
    validate(name)
    result = {"unit": name, "source": None, "links": {}, "runtime": "unknown",
              "history": [item for item in history if item["device"] == name],
              "limits": "只读主文件，不解析别名、屏蔽链接、生成单元和 drop-in"}
    for base in ("etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"):
        path = base + "/" + name
        try:
            text = read(path)
        except OSError:
            result["gap"] = "无法核实高优先级单元文件"
            return result
        if text is None:
            continue
        result["source"] = path
        section = ""
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line
            key, _, values = line.partition("=")
            key = key.strip()
            if section == "[Unit]" and key in ("Requires", "Requisite", "Wants", "After", "BindsTo"):
                links = result["links"].setdefault(key, [])
                if not values.strip():
                    links.clear()
                links.extend(v for v in values.split() if UNIT.fullmatch(v))
        break
    if not result["source"]:
        result["gap"] = "常用目录未找到可读主文件，无法推断是否启用"
    return result
