"""仅比较已导出报告的枚举值。规则无法指定路径、命令或表达式。"""
import hashlib
import json

from card_io import unique
from script_registry import digest, inspect_registry, read_file, trusted

FIELDS = {
    "windows": ("kernel", "loader", "system_hive", "winload_efi", "winload_exe"),
    "macos": ("version_plist", "kernel", "launchd", "kernel_file", "kernel_collection"),
}
STATES = ("present", "empty", "unconfirmed")


def decode(raw):
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("需要 JSON 对象")
    return obj


def conditions(raw):
    rule = decode(raw)
    system = rule.get("system")
    expected = rule.get("all")
    if (set(rule) != {"schema", "system", "all"} or rule["schema"] != "syst.check/1"
            or not isinstance(system, str) or system not in FIELDS
            or not isinstance(expected, dict) or not expected
            or any(k not in FIELDS[system] or v not in STATES for k, v in expected.items())):
        raise ValueError("需要 syst.check/1 规则和已知的启动文件状态")
    return system, expected


def observations(raw, system):
    report = decode(raw)
    groups = report.get("candidates")
    if (report.get("schema") != "syst.boot_files/1" or report.get("read_only") is not True
            or report.get("authorized") is not False or report.get("system") != system
            or not isinstance(groups, dict) or set(groups) != {system}):
        raise ValueError("需要同系统且归属明确的只读 boot-files 报告")
    states = groups[system]
    if (not isinstance(states, dict) or set(states) != set(FIELDS[system])
            or any(value not in STATES for value in states.values())):
        raise ValueError("启动文件状态不完整或无效")
    return states


def check(path, key, report_path, confirm=None):
    registered = inspect_registry(path)
    if not registered.get("matches"):
        raise ValueError("需要先登记并核对同一份清单")
    row = next((r for r in registered["scripts"] if r["id"] == key), None)
    if not row or not row["file"].lower().endswith(".syst"):
        raise ValueError("只能选择已登记的 .syst 声明式规则")
    # 使用重新核对过摘要的同一份字节，确认后不再打开文件。
    rule = read_file(path.absolute().parent / row["file"], 8192)
    if hashlib.sha256(rule).hexdigest() != row["sha256"]:
        raise ValueError("规则已变化")
    system, expected = conditions(rule)
    report_path = report_path.absolute()
    trusted(report_path.parent)
    raw = read_file(report_path, 128 * 1024)
    actual = observations(raw, system)
    sha = hashlib.sha256(raw).hexdigest()
    token = "check-" + digest([registered["digest"], key, sha])
    result = dict(schema="syst.check.result/1", id=key, system=system, expected=expected,
                  report_sha256=sha, evaluated=False, read_only=True, authorized=False)
    if confirm is None:
        return dict(result, confirmation=token)
    if confirm != token:
        raise ValueError("确认码不符，请重新核对规则和报告")
    selected = {k: actual[k] for k in expected}
    return dict(result, evaluated=True, actual=selected, matched=selected == expected)
