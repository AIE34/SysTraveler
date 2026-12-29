"""仅比较已导出报告的枚举值。规则无法指定路径、命令或表达式。"""
import hashlib
import json

from card_io import unique
from platform_matrix import MATRIX, normalize_distro_id

RULE_LIMIT = 8192

FIELDS = {
    "windows": ("kernel", "loader", "system_hive", "winload_efi", "winload_exe"),
    "macos": ("version_plist", "kernel", "launchd", "kernel_file", "kernel_collection"),
}
STATES = ("present", "empty", "unconfirmed")
COMPONENTS = ("package_manager", "network", "grub", "initramfs")
LINUX_FIELDS = {key: ("detected", "partial", "absent", "unknown") for key in COMPONENTS}
LINUX_FIELDS["boot_health"] = ("clear", "risk", "clue", "unknown")
LINUX_FIELDS["distro"] = tuple(MATRIX)


# 只允许询问正向历史命中，不允许以缺少日志推断故障不存在。
HISTORY_FIELDS = {code: ("observed",) for code in (
    "boot_dependency", "boot_uuid",
    "block_medium", "block_transport", "block_alloc", "unit_namespace", "unit_identity", "io_error", "reset",
    "fs_error", "apk_signature", "pacman_lock", "zypp_lock", "dpkg", "dnf",
)}


def decode(raw):
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("需要 JSON 对象")
    return obj


def conditions(raw):
    rule = decode(raw)
    system = rule.get("system")
    expected = rule.get("all")
    if not isinstance(system, str):
        raise ValueError("规则必须指定系统")
    allowed = LINUX_FIELDS if system == "linux" else {key: STATES for key in FIELDS.get(system, ())}
    if system == "linux-logs":
        allowed = HISTORY_FIELDS
    if (set(rule) != {"schema", "system", "all"} or rule["schema"] != "syst.check/1"
            or not isinstance(expected, dict) or not expected
            or any(k not in allowed or v not in allowed[k] for k, v in expected.items())):
        raise ValueError("需要 syst.check/1 规则和允许的报告状态")
    return system, expected


def linux_states(report):
    """只投影离线目录的状态和矩阵 ID。报告内的路径仅用于一致性核对。"""
    from boot_health import SCHEMA_VERSION as boot_schema, pairing_status
    from platform_matrix import SCHEMA_VERSION as platform_schema

    try:
        target = report["discovery"]["target"]
        scope = report["evidence_separation"]
        platform = report["platform"]
        boot = report["boot_health"]
        distro = platform["distro_id"]
        path = target["path"]
        if (report["schema"] != "syst.capabilities/1" or report["read_only"] is not True
                or report["authorized"] is not False or report["executed_target_programs"] is not False
                or report["discovery"]["target_error"] is not None or target["type"] != "root"
                or target["protected"] is not False or report["boot_files"] is not None
                or scope["mixed"] is not False or scope["target_scope"] != "offline_target"
                or not isinstance(path, str) or not path or path != scope["target_source"]
                or path == scope["rescue_source"] or normalize_distro_id(target["os"]) != distro
                or report["executed_host_commands"] is not False
                or platform["schema"] != platform_schema or boot["schema"] != boot_schema
                or boot["executed_host_commands"] is not False or boot["auto_execute"] is not False
                or boot["status"] != boot["pairing"]["status"]
                or boot["status"] != pairing_status(boot["pairing"], boot["gaps"])
                or any(part["source"] != path or part["evidence_scope"] != "offline_target"
                       or part["distro_id"] != distro or part["executed_target_programs"] is not False
                       for part in (platform, boot))):
            raise ValueError("需要独立且身份一致的 Linux 离线目录报告")
        result = {k: platform["components"][k]["status"] for k in COMPONENTS}
        result.update(distro=distro, boot_health=boot["status"])
    except (KeyError, TypeError) as exc:
        raise ValueError("Linux 目录报告不完整") from exc
    if any(v not in LINUX_FIELDS[k] for k, v in result.items()):
        raise ValueError("发行版或组件状态不在允许范围内")
    return result


def history_states(report):
    """只接受离线文本日志探针的完整汇总，不回读来源或返回日志内容。"""
    from collections import Counter
    from evidence import SIGNALS
    from offline import BASE_LOGS
    from symptoms import SIGNALS as PATTERNS

    invalid = "需要来源、明细和计数一致的离线历史日志报告"
    result = report.get("result")
    if (set(report) != {"probe", "mode", "result"} or report["probe"] != "probe.offline_logs"
            or report["mode"] != "offline" or not isinstance(result, dict)
            or result.get("scope") != "history" or result.get("mode") != "offline"
            or result.get("runtime") != "unknown" or result.get("truncated") is not False
            or type(result.get("copy")) is not bool or result.get("authorized", False) is not False):
        raise ValueError(invalid)
    sources, missing = result.get("sources"), result.get("missing")
    if (not isinstance(sources, list) or not sources or not isinstance(missing, list)
            or len(sources) + len(missing) != len(BASE_LOGS)
            or any(path not in BASE_LOGS for path in sources + missing)
            or set(sources + missing) != set(BASE_LOGS)):
        raise ValueError(invalid)
    signals, rows = result.get("signals"), result.get("detail")
    if (not isinstance(signals, dict) or not isinstance(rows, list)
            or any(type(n) is not int or n < 1 for n in signals.values())
            or result.get("status") != ("clue" if signals else "clear")):
        raise ValueError(invalid)
    counts, seen = Counter(), set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(invalid)
        name, source, count = row.get("signal"), row.get("source"), row.get("count")
        if (not isinstance(name, str) or name not in PATTERNS or source not in sources
                or (name, source) in seen or row.get("code") != SIGNALS[name]
                or type(count) is not int or count < 1):
            raise ValueError(invalid)
        counts[name] += count
        seen.add((name, source))
    codes = {SIGNALS[name] for name in counts}
    if dict(counts) != signals or result.get("codes") != sorted(codes):
        raise ValueError(invalid)
    return {code: "observed" if code in codes else "not_observed" for code in HISTORY_FIELDS}


def observations(raw, system):
    report = decode(raw)
    if system == "linux":
        return linux_states(report)
    if system == "linux-logs":
        return history_states(report)
    groups = report.get("candidates")
    if (report.get("schema") != "syst.boot_files/1" or report.get("read_only") is not True
            or report.get("authorized") is not False or report.get("system") != system
            or not isinstance(groups, dict) or set(groups) != {system}):
        raise ValueError("需要同系统且归属明确的只读 boot-files 报告")
    from boot_inventory import DETAILS, identify_system
    states = groups[system]
    if (not isinstance(states, dict) or set(states) != set(FIELDS[system])
            or any(value not in STATES for value in states.values())):
        raise ValueError("启动文件状态不完整或无效")
    if identify_system(groups) != system:
        raise ValueError("报告的系统标识缺少必要文件证据")
    for key, parts in DETAILS.items():
        if all(part in states for part in parts):
            combined = min((states[part] for part in parts), key=STATES.index)
            if states[key] != combined:
                raise ValueError("启动文件汇总与逐项状态不一致")
    return states


def check(path, key, report_path, confirm=None):
    from script_registry import digest, inspect_registry, read_file, trusted
    registered = inspect_registry(path)
    if not registered.get("matches"):
        raise ValueError("需要先登记并核对同一份清单")
    row = next((r for r in registered["scripts"] if r["id"] == key), None)
    if not row or not row["file"].lower().endswith(".syst"):
        raise ValueError("只能选择已登记的 .syst 声明式规则")
    # 使用重新核对过摘要的同一份字节，确认后不再打开文件。
    rule = read_file(path.absolute().parent / row["file"], RULE_LIMIT)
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
    if system == "linux-logs":
        result["scope"] = "history"
    if confirm is None:
        return dict(result, confirmation=token)
    if confirm != token:
        raise ValueError("确认码不符，请重新核对规则和报告")
    selected = {k: actual[k] for k in expected}
    return dict(result, evaluated=True, actual=selected, matched=selected == expected)
