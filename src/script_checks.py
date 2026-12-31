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
    "block_medium", "block_transport", "block_alloc", "env_missing", "unit_stdio", "unit_namespace", "unit_identity", "io_error", "reset",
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


def _check_kernel_pairs(boot):
    """只核对报告中已有的内核与镜像清单，不解析或打开任何路径。"""
    if boot["status"] not in ("clear", "clue"):
        return
    kernels, images = boot["kernels"], boot["initramfs"]
    invalid = "启动配对结论与文件清单不一致"
    if not isinstance(kernels, list) or not kernels or not isinstance(images, list):
        raise ValueError(invalid)
    from boot_health import _classify_boot_files

    inventory = {}
    for entry in kernels + images:
        name = entry["name"]
        if not isinstance(name, str) or "/" in name or name in inventory:
            raise ValueError(invalid)
        inventory[name] = entry["bytes"]
    parsed = _classify_boot_files(inventory, boot["distro_id"])
    for supplied, expected in zip((kernels, images), parsed):
        if len(supplied) != len(expected):
            raise ValueError(invalid)
        for row, ref in zip(supplied, expected):
            if any(row[k] != ref[k] for k in ("name", "path", "key", "naming")):
                raise ValueError(invalid)
    owners = {(k["key"], k["naming"]): k["name"] for k in kernels}
    if len(owners) != len(kernels):
        raise ValueError(invalid)
    orphans = []
    by_key = {}
    for image, ref in zip(images, parsed[1]):
        owner = owners.get((image["key"], image["naming"]))
        if image["matched_kernel"] != owner or image["fallback"] is not ref["fallback"]:
            raise ValueError(invalid)
        if owner is None and image["naming"] != "rescue":
            orphans.append({k: image[k] for k in ("name", "key", "fallback")})
        if type(image["bytes"]) is not int or image["bytes"] < 0:
            raise ValueError(invalid)
        by_key.setdefault((image["key"], image["naming"]), []).append(image)
    pairs = []
    for kernel in kernels:
        matches = by_key.get((kernel["key"], kernel["naming"]), [])
        names = [item["name"] for item in matches]
        if (type(kernel["bytes"]) is not int or kernel["bytes"] <= 0
                or (kernel["naming"] == "versioned" and kernel["modules_present"] is not True)
                or not matches or names != kernel["matched_initramfs"] or any(not item["bytes"] for item in matches)):
            raise ValueError(invalid)
        pairs.append(dict(kernel=kernel["name"], key=kernel["key"], initramfs=names))
    if boot["pairing"]["paired_kernels"] != pairs or boot["pairing"]["orphan_initramfs"] != orphans:
        raise ValueError(invalid)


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
        _check_kernel_pairs(boot)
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
    return _project(decode(raw), system)


def _project(report, system):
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


def report_snapshot(path):
    """Read one bounded report file, without resolving any links or embedded paths."""
    from pathlib import Path
    import os
    from platform_matrix import make_dir_accessor

    try:
        path = Path(path)
        if ".." in path.parts or not path.name:
            raise ValueError
        path = path.absolute()
        for parent in path.parents:
            if parent.is_symlink() or getattr(parent.lstat(), "st_file_attributes", 0) & 0x400:
                raise ValueError
        original = path.parent.lstat()
        raw = make_dir_accessor(path.parent)["read_evidence"](path.name)
        if not raw or not os.path.samestat(original, path.parent.lstat()):
            raise ValueError
        return raw
    except (OSError, ValueError):
        raise ValueError("需要独立的普通 JSON 报告，最大 128 KiB") from None


def classify(raw):
    report = decode(raw)
    if report.get("schema") == "syst.capabilities/1":
        system = "linux"
    elif report.get("schema") == "syst.boot_files/1" and report.get("system") in ("windows", "macos"):
        system = report["system"]
    elif report.get("probe") == "probe.offline_logs":
        system = "linux-logs"
    else:
        raise ValueError("无法确认报告类型")
    actual = _project(report, system)
    return system, actual


def derive_fields(path, keys):
    """Only enum values cross from a validated report into a rule."""
    try:
        raw = report_snapshot(path)
        system, actual = classify(raw)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("无法从该报告生成规则，请核对格式、完整性和来源") from None
    if system == "linux-logs":
        actual = {k: v for k, v in actual.items() if v == "observed"}
    if len(set(keys)) != len(keys) or not set(keys) <= actual.keys():
        raise ValueError("请从预览中选择字段，不可重复或使用未命中的历史码")
    chosen = {k: actual[k] for k in keys} if keys else actual
    if chosen:
        rule = dict(schema="syst.check/1", system=system, all=chosen)
        conditions(json.dumps(rule).encode())
    return dict(schema="syst.scripts.derive/1", system=system, fields=chosen,
                report_sha256=hashlib.sha256(raw).hexdigest(), read_only=True, authorized=False,
                enabled=False, registered=False)


def check_all(path, report_path, confirm=None):
    """Compare one immutable report snapshot with every applicable registered rule."""
    from script_registry import digest, inspect_registry, read_file, trusted

    registry = inspect_registry(path, include_rules=True)
    if not registry.get("matches"):
        raise ValueError("需要先登记并核对同一份清单")
    report_path = report_path.absolute()
    trusted(report_path.parent)
    raw = read_file(report_path, 128 * 1024)
    system, actual = classify(raw)
    rows = []
    skipped = {"native": 0, "other_system": 0}
    for entry in registry["scripts"]:
        key = entry["id"]
        rule = registry["rules"].get(key)
        if rule is None:
            skipped["native"] += 1
        elif rule["system"] != system:
            skipped["other_system"] += 1
        else:
            rows.append(dict(id=key, expected=rule["expected"]))
    if not rows:
        raise ValueError("没有适用于这份报告的已登记规则")
    sha = hashlib.sha256(raw).hexdigest()
    token = "batch-" + digest(["syst.check.batch/1", registry["digest"], sha, system, rows])
    result = dict(schema="syst.check.batch/1", system=system, rules=rows, skipped=skipped,
                  report_sha256=sha, evaluated=False, read_only=True, authorized=False)
    if system == "linux-logs":
        result["scope"] = "history"
    if confirm is None:
        return dict(result, confirmation=token)
    if confirm != token:
        raise ValueError("确认码不符，请重新核对规则和报告")
    for row in rows:
        selected = {key: actual[key] for key in row["expected"]}
        row.update(actual=selected, matched=selected == row["expected"])
    return dict(result, evaluated=True, matched_count=sum(row["matched"] for row in rows))
