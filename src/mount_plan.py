"""离线挂载引用修复规划器：在可信独立绑定证据下为根、swap、数据、boot 及 efi 生成最小 fstab 修改。"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import difflib
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Callable, Iterable, Sequence

# 允许直接运行 `python src/mount_plan.py` 进行只读离线预演。
if __package__ in (None, ""):
    _SRC_DIR = str(Path(__file__).resolve().parent)
    if _SRC_DIR not in sys.path:
        sys.path.insert(0, _SRC_DIR)

from repair import (
    atomic,
    audit,
    candidate_rows,
    diagnose,
    digest,
    efi_candidates,
    plan as repair_plan_boot,
    plan_efi as repair_plan_efi,
    private_file,
    sync_directory,
)
from skills.fstab import detect

SCHEMA = "syst.mount_plan/1"
SUPPORTED_KEYS = ("UUID", "PARTUUID", "LABEL", "PARTLABEL")
SUPPORTED_ROLES = ("root", "swap", "data", "boot", "efi")

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_VFAT_UUID_RE = re.compile(r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}")
_MBR_PARTUUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{2}")
_DISK_SUFFIX_P = re.compile(r"^((?:nvme\d+n\d+|loop\d+|mmcblk\d+|nbd\d+))p\d+$")
_DISK_SUFFIX_NUM = re.compile(r"^([a-zA-Z]+)\d+$")
_MAX_FSTAB_BYTES = 65536


@dataclass(frozen=True)
class BindingEvidence:
    """独立绑定证据：必须显式标记 trusted=True 并绑定当前目标身份。"""
    source: str
    target_uuid: str
    target_partuuid: str
    fstab: str
    trusted: bool = False
    target_path: str = ""
    sha256: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "BindingEvidence":
        if not isinstance(data, dict):
            raise ValueError("证据对象必须为字典")
        return cls(
            source=str(data.get("source") or "historical_snapshot"),
            target_uuid=str(data.get("target_uuid") or ""),
            target_partuuid=str(data.get("target_partuuid") or ""),
            fstab=data.get("fstab") if isinstance(data.get("fstab"), str) else "",
            trusted=data.get("trusted") is True,
            target_path=str(data.get("target_path") or ""),
            sha256=str(data.get("sha256") or ""),
        )


@dataclass(frozen=True)
class MountChange:
    """单条 fstab 挂载引用最小修改。"""
    line: int
    mount: str
    role: str
    key: str
    old_reference: str
    new_reference: str
    candidate_path: str
    evidence_source: str
    media_verified: bool | None = None

    def to_dict(self) -> dict:
        return {
            "line": self.line,
            "mount": self.mount,
            "role": self.role,
            "key": self.key,
            "old_reference": self.old_reference,
            "new_reference": self.new_reference,
            "candidate_path": self.candidate_path,
            "evidence_source": self.evidence_source,
            "media_verified": self.media_verified,
        }


@dataclass(frozen=True)
class MountPlan:
    """完整的离线分析与最小修改方案。"""
    status: str
    summary: str
    target: tuple[str, str, str]
    fstab_status: str
    before: bytes
    after: bytes | None
    entries: tuple[dict, ...]
    changes: tuple[MountChange, ...]
    refused: tuple[dict, ...]

    def to_dict(self) -> dict:
        diff_lines: list[str] = []
        if self.after is not None and self.after != self.before:
            diff_lines = list(
                difflib.unified_diff(
                    self.before.decode("utf-8", errors="replace").splitlines(),
                    self.after.decode("utf-8", errors="replace").splitlines(),
                    fromfile="etc/fstab",
                    tofile="etc/fstab",
                    lineterm="",
                )
            )
        return {
            "schema": SCHEMA,
            "read_only": True,
            "status": self.status,
            "summary": self.summary,
            "target": {
                "uuid": self.target[0],
                "partuuid": self.target[1],
                "path": self.target[2],
            },
            "fstab_status": self.fstab_status,
            "entries": list(self.entries),
            "proposals": [c.to_dict() for c in self.changes],
            "refused": list(self.refused),
            "diff": diff_lines,
            "before_sha256": digest(self.before),
            "after_sha256": digest(self.after) if self.after is not None else None,
        }


def target_identity(root: dict) -> tuple[str, str, str]:
    """返回目标根分区的身份三元组，用于审批重算和防漂移校验。"""
    return (
        str(root.get("uuid") or ""),
        str(root.get("partuuid") or ""),
        str(root.get("path") or ""),
    )


def classify_role(mount: str, fstype: str) -> str:
    """将 fstab 挂载条目归类为 root、efi、boot、swap、data 或 other。"""
    if mount == "/":
        return "root"
    if mount == "/boot/efi":
        return "efi"
    if mount == "/boot":
        return "boot"
    if fstype == "swap" and mount in ("none", "swap", ""):
        return "swap"
    if mount.startswith("/"):
        return "data"
    return "other"


def disk_group(row: dict) -> str | None:
    """推断分区所属的物理整盘标识；无法确定时返回 None。"""
    for field in ("disk", "parent", "pkname"):
        value = row.get(field)
        if value:
            return str(value).strip()
    name = Path(str(row.get("path") or "")).name
    if not name:
        return None
    m = _DISK_SUFFIX_P.fullmatch(name)
    if m:
        return m.group(1)
    m = _DISK_SUFFIX_NUM.fullmatch(name)
    if m:
        return m.group(1)
    return None


def same_disk(row: dict, root: dict) -> bool:
    """仅当候选分区与目标根分区可确认为同一物理盘时返回 True。"""
    row_disk = disk_group(row)
    root_disk = disk_group(root)
    return bool(row_disk and root_disk and row_disk == root_disk)


def _norm_fs(value: str | None) -> str:
    return (value or "").strip().lower()


def _valid_ref_value(key: str, value: str, fstype: str = "") -> bool:
    if not value or "\\" in value or "\ufffd" in value or any(ch.isspace() or not ch.isprintable() for ch in value):
        return False
    if key == "UUID":
        if _norm_fs(fstype) == "vfat":
            return bool(_VFAT_UUID_RE.fullmatch(value))
        return bool(_UUID_RE.fullmatch(value))
    if key == "PARTUUID":
        return bool(_UUID_RE.fullmatch(value) or _MBR_PARTUUID_RE.fullmatch(value))
    if key in ("LABEL", "PARTLABEL"):
        return True
    return False


def _match_rows(rows: Sequence[dict], key: str, value: str) -> list[dict]:
    normalize = str.lower if key.endswith("UUID") else str
    target = normalize(value)
    return [r for r in rows if normalize(str(r.get(key.lower()) or "")) == target]


def _entry_fstype(line_text: str) -> str:
    parts = line_text.split()
    return parts[2] if len(parts) >= 3 else ""


def _parse_evidence(evidence: Iterable[BindingEvidence | dict] | None) -> tuple[list[BindingEvidence], list[str]]:
    items: list[BindingEvidence] = []
    notes: list[str] = []
    for raw in evidence or ():
        if isinstance(raw, BindingEvidence):
            items.append(raw)
        elif isinstance(raw, dict):
            try:
                items.append(BindingEvidence.from_dict(raw))
            except ValueError:
                notes.append("invalid_evidence")
        else:
            notes.append("invalid_evidence")
    return items, notes


def _validate_evidence_item(ev: BindingEvidence, root: dict) -> tuple[bool, str, str]:
    """核对单条证据是否可信、摘要一致且严格绑定当前目标身份。"""
    if not ev.trusted:
        return False, "untrusted_evidence", "证据未标记为可信快照"
    if not ev.fstab or len(ev.fstab.encode("utf-8")) > _MAX_FSTAB_BYTES:
        return False, "untrusted_evidence", "历史快照内容缺失或过大"
    if ev.sha256:
        actual = hashlib.sha256(ev.fstab.encode("utf-8")).hexdigest()
        if actual.lower() != ev.sha256.lower():
            return False, "evidence_digest_mismatch", "历史快照摘要校验失败"
    root_uuid = str(root.get("uuid") or "")
    root_partuuid = str(root.get("partuuid") or "")
    root_path = str(root.get("path") or "")
    if not ev.target_uuid or not root_uuid or ev.target_uuid.lower() != root_uuid.lower():
        return False, "evidence_target_mismatch", "证据绑定的根分区 UUID 与当前目标不符"
    if root_partuuid:
        if not ev.target_partuuid or ev.target_partuuid.lower() != root_partuuid.lower():
            return False, "evidence_target_mismatch", "证据绑定的根分区 PARTUUID 与当前目标不符"
    elif ev.target_partuuid:
        return False, "evidence_target_mismatch", "当前目标缺少 PARTUUID，无法核对证据身份"
    if ev.target_path and ev.target_path != root_path:
        return False, "evidence_target_mismatch", "证据绑定的目标路径与当前目标不符"
    return True, "", ""


def _resolve_from_evidence(
    entry: dict,
    role: str,
    fstype: str,
    rows: Sequence[dict],
    root: dict,
    evidences: Sequence[BindingEvidence],
) -> tuple[dict | None, str, str, str, str]:
    """仅从有效独立绑定证据中查找唯一物理分区。

    返回 (candidate_row, preferred_key, evidence_source, reason_code, reason_text)。
    """
    if not evidences:
        return None, "", "", "no_evidence", "缺少匹配目标身份的独立绑定证据，禁止按相似度、相同文件系统或唯一空闲盘猜测"

    valid_hits: list[tuple[dict, str, str]] = []
    first_error: tuple[str, str] | None = None
    target_key = entry["mount"]

    for ev in evidences:
        ok, code, msg = _validate_evidence_item(ev, root)
        if not ok:
            first_error = first_error or (code, msg)
            continue
        snap_report = detect(dict(fstab=ev.fstab, rows=list(rows), target=root.get("path", ""), local=False))
        snap_lines = ev.fstab.splitlines()
        matched_entries = []
        for item in snap_report.evidence:
            snap_fs = _entry_fstype(snap_lines[item["line"] - 1]) if 0 < item["line"] <= len(snap_lines) else ""
            snap_role = classify_role(item["mount"], snap_fs)
            if role == "swap":
                if snap_role == "swap" and item["mount"] == target_key:
                    matched_entries.append((item, snap_fs))
            elif item["mount"] == target_key:
                matched_entries.append((item, snap_fs))
        if len(matched_entries) != 1:
            first_error = first_error or ("evidence_unresolved", "可信历史快照中未找到唯一对应的挂载条目")
            continue
        snap_entry, snap_fs = matched_entries[0]
        snap_reasons = snap_entry.get("reasons") or []
        if any(r in ("duplicate", "syntax", "unsupported") for r in snap_reasons):
            first_error = first_error or ("evidence_unresolved", "可信历史快照中的对应条目存在冲突或格式异常")
            continue
        ref = snap_entry.get("reference") or ""
        ev_key, _, ev_val = ref.partition("=")
        if ev_key not in SUPPORTED_KEYS or not ev_val:
            first_error = first_error or ("evidence_unresolved", "可信历史快照缺少有效的设备引用")
            continue
        if _norm_fs(snap_fs) and _norm_fs(fstype) and _norm_fs(snap_fs) != _norm_fs(fstype):
            first_error = first_error or ("fs_mismatch", "历史快照文件系统类型与当前配置不一致")
            continue
        hits = _match_rows(rows, ev_key, ev_val)
        if len(hits) != 1:
            first_error = first_error or ("evidence_unresolved", "历史快照引用在当前可见分区中无法唯一匹配")
            continue
        valid_hits.append((hits[0], ev_key, ev.source))

    if not valid_hits:
        code, msg = first_error or ("no_evidence", "缺少匹配目标身份的独立绑定证据")
        return None, "", "", code, msg

    unique_paths = {h[0].get("path") for h in valid_hits}
    if len(unique_paths) > 1:
        return None, "", "", "evidence_conflict", "多份可信证据指向不同物理分区，拒绝自动修复"

    cand, ev_key, ev_source = valid_hits[0]
    return cand, ev_key, ev_source, "", ""


def _choose_replacement_ref(
    current_key: str,
    evidence_key: str,
    candidate: dict,
    fstype: str,
    rows: Sequence[dict],
    is_conflict: bool,
) -> tuple[str | None, str | None, str]:
    """选择最小且唯一可解析的新引用。"""
    order: list[str] = []
    if not is_conflict and current_key in SUPPORTED_KEYS:
        order.append(current_key)
    for k in (evidence_key, "UUID", "PARTUUID", "LABEL", "PARTLABEL"):
        if k in SUPPORTED_KEYS and k not in order:
            order.append(k)
    for k in order:
        raw_val = candidate.get(k.lower())
        val = str(raw_val) if raw_val is not None else ""
        if not _valid_ref_value(k, val, fstype):
            continue
        if len(_match_rows(rows, k, val)) == 1:
            return k, f"{k}={val}", ""
    return None, None, "候选分区缺少唯一且格式有效的设备引用标识"


def _replace_reference_on_line(line: str, old_ref: str, new_ref: str) -> str:
    """只替换指定行的第一个设备引用字段，保留缩进、注释与行尾换行。"""
    return line.replace(old_ref, new_ref, 1)


def _refuse(entry: dict, role: str, fstype: str, code: str, reason: str) -> dict:
    key, _, value = (entry.get("reference") or "").partition("=")
    return {
        "line": entry["line"],
        "mount": entry["mount"],
        "role": role,
        "fstype": fstype,
        "reference": entry.get("reference", ""),
        "key": key if key in SUPPORTED_KEYS else "",
        "value": value if key in SUPPORTED_KEYS else "",
        "optional": bool(entry.get("optional")),
        "status": entry["status"],
        "action": "refused",
        "reason_code": code,
        "reason": reason,
        "matches": list(entry.get("matches") or []),
        "candidate": None,
        "proposed_reference": None,
        "evidence_source": None,
    }


def _check_media(role: str, candidate: dict, media_check: Callable[[dict], bool] | None) -> tuple[bool | None, str]:
    if role not in ("boot", "efi") or media_check is None:
        return None, ""
    try:
        ok = bool(media_check(candidate))
    except (OSError, ValueError, RuntimeError):
        return False, "无法读取候选启动分区进行引导文件核验"
    if not ok:
        if role == "efi":
            return False, "候选 /boot/efi 分区缺少有效的 .efi 引导文件"
        return False, "候选 /boot 分区缺少有效的内核文件"
    return True, ""


def plan_mounts(
    data: bytes | str,
    rows: Sequence[dict],
    root: dict,
    *,
    evidence: Iterable[BindingEvidence | dict] | None = None,
    media_check: Callable[[dict], bool] | None = None,
    local: bool = False,
) -> MountPlan:
    """分析整份 fstab，仅在同盘唯一分区且有可信独立绑定证据时生成最小修改方案。"""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    text = raw.decode("utf-8")
    target = target_identity(root)
    if "\x00" in text or "\ufffd" in text or len(raw) > _MAX_FSTAB_BYTES:
        return MountPlan(
            status="refused",
            summary="fstab 含异常字符或超出大小限制，拒绝自动规划",
            target=target,
            fstab_status="unknown",
            before=raw,
            after=None,
            entries=(),
            changes=(),
            refused=({"line": 0, "mount": "", "reason_code": "syntax_error", "reason": "fstab 格式异常或过大"},),
        )

    evidences, _ev_notes = _parse_evidence(evidence)
    report = diagnose(raw, list(rows), root) if not local else detect(
        dict(fstab=text, rows=list(rows), target=root.get("path", ""), local=True)
    )
    lines = text.splitlines(keepends=True)

    # 记录当前已被其他条目明确引用的分区路径，避免多个挂载点误绑定到同一分区。
    claimed_paths: dict[str, set[int]] = {}
    mount_counts: dict[str, int] = {}
    for item in report.evidence:
        if item["mount"].startswith("/"):
            mount_counts[item["mount"]] = mount_counts.get(item["mount"], 0) + 1
        if item["status"] == "clear" and len(item.get("matches") or []) == 1:
            claimed_paths.setdefault(item["matches"][0], set()).add(item["line"])

    entries_out: list[dict] = []
    refused_out: list[dict] = []
    changes_out: list[MountChange] = []
    updated_lines = list(lines)

    for item in report.evidence:
        line_no = item["line"]
        line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
        fstype = _entry_fstype(line_text)
        role = classify_role(item["mount"], fstype)
        reasons = list(item.get("reasons") or [])
        ref = item.get("reference") or ""
        key, _, val = ref.partition("=")

        if item["status"] == "clear":
            entries_out.append({
                "line": line_no,
                "mount": item["mount"],
                "role": role,
                "fstype": fstype,
                "reference": ref,
                "key": key,
                "value": val,
                "optional": bool(item.get("optional")),
                "status": "clear",
                "action": "none",
                "reason_code": "clear",
                "reason": "挂载引用已唯一匹配",
                "matches": list(item.get("matches") or []),
                "candidate": None,
                "proposed_reference": None,
                "evidence_source": None,
            })
            continue

        if item.get("optional") and item["status"] == "clue":
            entries_out.append({
                "line": line_no,
                "mount": item["mount"],
                "role": role,
                "fstype": fstype,
                "reference": ref,
                "key": key if key in SUPPORTED_KEYS else "",
                "value": val if key in SUPPORTED_KEYS else "",
                "optional": True,
                "status": "clue",
                "action": "skip",
                "reason_code": "optional_skipped",
                "reason": "可选挂载（nofail/noauto），不自动改写",
                "matches": list(item.get("matches") or []),
                "candidate": None,
                "proposed_reference": None,
                "evidence_source": None,
            })
            continue

        if "syntax" in reasons:
            r = _refuse(item, role, fstype, "syntax_error", "fstab 行字段不完整，无法安全解析")
            entries_out.append(r)
            refused_out.append(r)
            continue

        if "duplicate" in reasons or mount_counts.get(item["mount"], 0) > 1:
            r = _refuse(item, role, fstype, "duplicate_mount", item.get("issue") or "挂载点重复，存在顺序冲突")
            entries_out.append(r)
            refused_out.append(r)
            continue

        if "unsupported" in reasons or "inventory" in reasons or key not in SUPPORTED_KEYS or not val:
            r = _refuse(item, role, fstype, "unsupported_key", item.get("issue") or "未支持的设备引用或缺少设备清单")
            entries_out.append(r)
            refused_out.append(r)
            continue

        if "protected" in reasons:
            r = _refuse(item, role, fstype, "protected_target", "条目指向受保护设备，拒绝自动修改")
            entries_out.append(r)
            refused_out.append(r)
            continue

        if role not in SUPPORTED_ROLES:
            r = _refuse(item, role, fstype, "unsupported_role", "当前挂载角色不在受控修复范围内")
            entries_out.append(r)
            refused_out.append(r)
            continue

        # 必须具备匹配本次目标身份的独立绑定证据。
        candidate, ev_key, ev_source, err_code, err_msg = _resolve_from_evidence(
            item, role, fstype, rows, root, evidences
        )
        if candidate is None:
            if not evidences and "identity" in reasons and len(item.get("matches") or []) > 1:
                err_code, err_msg = "identity_conflict", "多个设备匹配同一引用且缺少独立绑定证据，拒绝猜测"
            elif not evidences and item["mount"] == "/" and item.get("matches"):
                err_code, err_msg = "root_mismatch", "根设备与目标不符且缺少独立绑定证据，拒绝猜测"
            r = _refuse(item, role, fstype, err_code, err_msg)
            entries_out.append(r)
            refused_out.append(r)
            continue

        if candidate.get("protected"):
            r = _refuse(item, role, fstype, "protected_target", "证据指向的物理分区受保护，拒绝写入")
            entries_out.append(r)
            refused_out.append(r)
            continue

        if not same_disk(candidate, root):
            r = _refuse(item, role, fstype, "cross_disk", "候选分区与目标根分区不在同一磁盘，拒绝跨盘绑定")
            entries_out.append(r)
            refused_out.append(r)
            continue

        if _norm_fs(candidate.get("fs")) != _norm_fs(fstype):
            r = _refuse(item, role, fstype, "fs_mismatch", "候选分区文件系统与 fstab 条目类型不一致")
            entries_out.append(r)
            refused_out.append(r)
            continue

        cand_path = str(candidate.get("path") or "")
        if role == "root" and cand_path != str(root.get("path") or ""):
            r = _refuse(item, role, fstype, "root_mismatch", "根挂载候选分区与锁定目标根设备不符")
            entries_out.append(r)
            refused_out.append(r)
            continue

        other_claims = claimed_paths.get(cand_path, set()) - {line_no}
        if other_claims:
            r = _refuse(item, role, fstype, "already_referenced", "候选分区已被其他挂载条目引用")
            entries_out.append(r)
            refused_out.append(r)
            continue

        is_conflict = len(item.get("matches") or []) > 1
        new_key, new_ref, ref_err = _choose_replacement_ref(key, ev_key, candidate, fstype, rows, is_conflict)
        if not new_key or not new_ref or new_ref == ref:
            r = _refuse(item, role, fstype, "invalid_target_value", ref_err or "无法构造新的唯一引用")
            entries_out.append(r)
            refused_out.append(r)
            continue

        media_ok, media_err = _check_media(role, candidate, media_check)
        if media_ok is False:
            r = _refuse(item, role, fstype, "missing_boot_media", media_err)
            entries_out.append(r)
            refused_out.append(r)
            continue

        updated_lines[line_no - 1] = _replace_reference_on_line(line_text, ref, new_ref)
        claimed_paths.setdefault(cand_path, set()).add(line_no)
        change = MountChange(
            line=line_no,
            mount=item["mount"],
            role=role,
            key=new_key,
            old_reference=ref,
            new_reference=new_ref,
            candidate_path=cand_path,
            evidence_source=ev_source,
            media_verified=media_ok,
        )
        changes_out.append(change)
        entries_out.append({
            "line": line_no,
            "mount": item["mount"],
            "role": role,
            "fstype": fstype,
            "reference": ref,
            "key": key,
            "value": val,
            "optional": False,
            "status": item["status"],
            "action": "propose",
            "reason_code": "verified_evidence",
            "reason": f"已由同盘唯一分区与可信证据（{ev_source}）确认最小修改",
            "matches": list(item.get("matches") or []),
            "candidate": cand_path,
            "proposed_reference": new_ref,
            "evidence_source": ev_source,
            "media_verified": media_ok,
        })

    if not changes_out:
        if refused_out:
            return MountPlan(
                status="refused",
                summary=f"发现 {len(refused_out)} 项异常，因缺少可信证据或存在冲突，暂不生成修改方案",
                target=target,
                fstab_status=report.status,
                before=raw,
                after=None,
                entries=tuple(entries_out),
                changes=(),
                refused=tuple(refused_out),
            )
        return MountPlan(
            status="clear",
            summary="挂载引用均已核实，无需修改",
            target=target,
            fstab_status=report.status,
            before=raw,
            after=None,
            entries=tuple(entries_out),
            changes=(),
            refused=(),
        )

    after_bytes = "".join(updated_lines).encode("utf-8")
    post_report = diagnose(after_bytes, list(rows), root) if not local else detect(
        dict(fstab=after_bytes.decode("utf-8"), rows=list(rows), target=root.get("path", ""), local=True)
    )
    post_by_line = {e["line"]: e for e in post_report.evidence}
    if any(post_by_line.get(c.line, {}).get("status") != "clear" for c in changes_out):
        r = {
            "line": 0,
            "mount": "",
            "reason_code": "post_check_failed",
            "reason": "最小修改后复核仍存在未清除风险，拒绝生成方案",
        }
        return MountPlan(
            status="refused",
            summary=r["reason"],
            target=target,
            fstab_status=report.status,
            before=raw,
            after=None,
            entries=tuple(entries_out),
            changes=(),
            refused=tuple(refused_out + [r]),
        )

    summary = f"已生成 {len(changes_out)} 项最小挂载引用修改"
    if refused_out:
        summary += f"（另有 {len(refused_out)} 项因证据不足或冲突已拒绝）"
    return MountPlan(
        status="plan",
        summary=summary,
        target=target,
        fstab_status=report.status,
        before=raw,
        after=after_bytes,
        entries=tuple(entries_out),
        changes=tuple(changes_out),
        refused=tuple(refused_out),
    )


def plan_single_mount(
    data: bytes | str,
    rows: Sequence[dict],
    root: dict,
    *,
    evidence: Iterable[BindingEvidence | dict] | None = None,
    media_check: Callable[[dict], bool] | None = None,
) -> tuple[bytes | None, MountPlan]:
    """仅当整份 fstab 生成唯一最小修改且修改后全量复核 clear 时返回新字节。"""
    mp = plan_mounts(data, rows, root, evidence=evidence, media_check=media_check)
    if mp.status != "plan" or not mp.after or len(mp.changes) != 1 or mp.refused:
        return None, mp
    if diagnose(mp.after, list(rows), root).status != "clear":
        return None, mp
    return mp.after, mp


def boot_legacy_candidates(data: bytes, rows: Sequence[dict], root: dict) -> dict:
    """复用 repair 既有 /boot 与 /boot/efi 唯一性检查，供调用方核对旧规则。"""
    return {
        "boot": list(candidate_rows(data, list(rows), root)),
        "efi": list(efi_candidates(data, list(rows), root)),
        "plan_boot": repair_plan_boot,
        "plan_efi": repair_plan_efi,
    }


def apply_mount_plan(
    folder: Path,
    before: bytes,
    after: bytes,
    rows: Sequence[dict],
    root: dict,
    access,
    approve: Callable[[object], bool],
    recheck: Callable[[], None],
    *,
    evidence: Iterable[BindingEvidence | dict] | None = None,
    media_check: Callable[[dict], bool] | None = None,
    skill: str = "repair.boot",
) -> bool:
    """复用 treatment 与 repair 的审批、重算比对、备份、原子替换、回退和审计机制执行修改。"""
    from treatment import Proposal, persist

    target = target_identity(root)
    item = Proposal(key="boot", before=before, after=after, target=target)
    if not approve(item):
        audit(folder, "repair-cancelled", before, before, skill=skill, target=target)
        return False
    recheck()
    with access(False) as path:
        fstab_file = private_file(path / "etc/fstab")
        current = fstab_file.read_bytes()
        recomputed, _ = plan_single_mount(current, rows, root, evidence=evidence, media_check=media_check)
        if current != before or recomputed != after:
            raise ValueError("证据已变化，请重新检测")
    backup = persist(folder, item)
    details = dict(skill=skill, target=target, backup=backup.name)
    audit(folder, "repair-begin", before, after, **details)
    with access(True) as path:
        atomic(private_file(path / "etc/fstab"), before, after)
    try:
        with access(False) as path:
            verified = private_file(path / "etc/fstab").read_bytes()
            if verified != after or diagnose(verified, list(rows), root).status != "clear":
                raise ValueError("复查未通过")
    except Exception:
        recheck()
        with access(True) as path:
            atomic(private_file(path / "etc/fstab"), after, before)
        with access(False) as path:
            if private_file(path / "etc/fstab").read_bytes() != before:
                raise ValueError("恢复校验失败，请人工检查")
        audit(folder, "repair-restored", after, before, **details)
        raise ValueError("复查失败，已恢复修复前配置")
    audit(folder, "repair-verified", before, after, **details)
    return True


def _demo_payload() -> dict:
    """内置只读离线预演样例：演示有独立可信证据与无证据拒绝两种结果。"""
    root_uuid = "11111111-1111-4111-8111-111111111111"
    root_part = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    data_uuid = "22222222-2222-4222-8222-222222222222"
    data_part = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    swap_uuid = "33333333-3333-4333-8333-333333333333"
    swap_part = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    fstab = (
        f"UUID={root_uuid} / ext4 defaults 0 1\n"
        "UUID=99999999-9999-4999-8999-999999999999 /data ext4 defaults 0 2\n"
        "UUID=88888888-8888-4888-8888-888888888888 none swap sw 0 0\n"
    )
    snapshot = (
        f"UUID={root_uuid} / ext4 defaults 0 1\n"
        f"PARTUUID={data_part} /data ext4 defaults 0 2\n"
    )
    return {
        "fstab": fstab,
        "local": False,
        "root": {
            "path": "sda2",
            "fs": "ext4",
            "uuid": root_uuid,
            "partuuid": root_part,
            "label": "root",
            "partlabel": "ROOT",
            "protected": False,
        },
        "rows": [
            {
                "path": "sda2",
                "fs": "ext4",
                "uuid": root_uuid,
                "partuuid": root_part,
                "label": "root",
                "partlabel": "ROOT",
                "protected": False,
            },
            {
                "path": "sda3",
                "fs": "ext4",
                "uuid": data_uuid,
                "partuuid": data_part,
                "label": "data",
                "partlabel": "DATA",
                "protected": False,
            },
            {
                "path": "sda4",
                "fs": "swap",
                "uuid": swap_uuid,
                "partuuid": swap_part,
                "label": "swap",
                "partlabel": "SWAP",
                "protected": False,
            },
        ],
        "evidence": [
            {
                "source": "demo_trusted_snapshot",
                "trusted": True,
                "target_uuid": root_uuid,
                "target_partuuid": root_part,
                "target_path": "sda2",
                "fstab": snapshot,
                "sha256": hashlib.sha256(snapshot.encode("utf-8")).hexdigest(),
            }
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    """只读离线预演入口：输出 JSON 规划结果，不执行任何写入或目标程序。"""
    parser = argparse.ArgumentParser(description="SysTraveler 挂载引用离线预演（只读 JSON）")
    parser.add_argument("--input", help="输入 JSON 文件路径（省略时运行内置只读演示样例）")
    args = parser.parse_args(argv)
    if args.input:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    else:
        payload = _demo_payload()
    result = plan_mounts(
        payload["fstab"],
        payload["rows"],
        payload["root"],
        evidence=payload.get("evidence"),
        local=bool(payload.get("local", False)),
    )
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
