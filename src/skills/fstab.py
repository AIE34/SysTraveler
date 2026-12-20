"""只用本次可见的设备清单核对挂载配置，不推测未接入磁盘的身份。"""
from .core import Finding, Skill


def inspect(text, rows, target, local):
    """按原始行号产出匹配结果，区分必需挂载、可选挂载和无法解析的引用。"""
    for number, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        item = dict(line=number, mount=parts[1] if len(parts) > 1 else "",
                    matches=[], optional=False, reference="")
        if len(parts) < 4:
            yield dict(item, reasons=["syntax"], issue="字段不完整", status="risk")
            continue
        key, _, uid = parts[0].partition("=")
        item["optional"] = bool({"nofail", "noauto"} & set(parts[3].split(",")))
        if key not in ("UUID", "PARTUUID", "LABEL", "PARTLABEL") or not uid:
            yield dict(item, reasons=["unsupported"], issue="未支持的设备引用", status="unknown")
            continue
        item["reference"] = parts[0]
        if not rows or "\\" in uid or "\ufffd" in uid:
            yield dict(item, reasons=["unsupported" if rows else "inventory"],
                       issue="缺少设备清单或引用含转义字符", status="unknown")
            continue
        normalize = str.lower if key.endswith("UUID") else str
        hits = [r for r in rows if normalize(r.get(key.lower()) or "") == normalize(uid)]
        item["matches"] = [r["path"] for r in hits]
        if not hits:
            reason, issue = "missing", "可见设备中无匹配"
        elif len(hits) > 1:
            reason, issue = "identity", "多个设备匹配"
        elif hits[0]["protected"] and not local:
            reason, issue = "protected", "指向受保护设备"
        elif parts[1] == "/" and hits[0]["path"] != target:
            reason, issue = "identity", "根设备与目标不符"
        else:
            yield dict(item, issue="", status="clear")
            continue
        yield dict(item, reasons=[reason], issue=issue, status="clue" if item["optional"] else "risk")


def detect(facts):
    """保留各行证据，并单独检查多个条目指向同一挂载点的冲突。"""
    text = facts.get("fstab")
    if text is None:
        return Finding("unknown", "无法读取 fstab", [], "核对文件和读取权限")
    checks = list(inspect(text, facts["rows"], facts["target"], facts["local"]))
    seen = {}
    for check in checks:
        path = check["mount"]
        if not path.startswith("/"):
            continue
        if path in seen:
            # 同一路径重复时仍保留原有保护或身份冲突，供上层独立解释。
            check.setdefault("reasons", []).append("duplicate")
            check["status"] = "risk"
            check["issue"] = f"挂载点与第 {seen[path]} 行重复，需核对挂载顺序"
        else:
            seen[path] = check["line"]
    if not checks:
        return Finding("unknown", "没有可核对的挂载条目", [])
    for status, summary, step in (
        ("risk", "存在挂载配置风险", "核对原机磁盘是否齐全、挂载用途和启动日志，不能据此改写 UUID"),
        ("clue", "可选挂载未匹配", "核对 nofail 或 noauto 条目的用途"),
        ("unknown", "部分挂载引用未核验", "补充原机设备清单或检查引用格式"),
    ):
        if any(c["status"] == status for c in checks):
            return Finding(status, summary, checks, step)
    return Finding("clear", "挂载引用均匹配", checks)


SKILL = Skill("fstab.references", "挂载引用", ("offline", "local_static"),
              ("etc/fstab", "lsblk"), detect)
