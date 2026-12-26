#!/usr/bin/env python3
"""SysTraveler 本地可复现构建与验收脚本（纯标准库）。

职责边界：
1. 仅收录 src/ 下项目常规 .py 源码，拒绝符号链接、重解析点与特殊文件。
2. 生成固定时间戳的 zipapp（含 Linux shebang）、清单 manifest.json、
   说明文件 README-LOCAL.txt 以及便于分发的固定时间戳 zip 包。
3. --build 必须新建独立的 dist/<version>-local（或带 --suffix 的新子目录），
   绝不写入旧 dist/syst、不覆盖已有目录、不接触真实磁盘、不输出个人资料。
4. --verify 先验证清单、zipapp 整包字节与本地源码重建完全一致且无额外项、
   以及分发 zip 一致性；仅在整包可信校验通过后，
   才以 -B -I -X utf8 运行其 CLI（--version、--lang ascii --help、
   mount-plan JSON），避免验证过程运行不可信包；
   默认校验 README.md 与 doc/ 下所有 Markdown 文档的相对路径。
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from typing import Iterable, Sequence
from urllib.parse import unquote
import zipfile

SCHEMA = "syst.local_package/1"
PRODUCT_NAME = "SysTraveler"
CHANNEL = "local"
SHEBANG = "#!/usr/bin/env python3"
PYTHON_MIN = "3.11"
# 固定 ZIP 时间戳（2026-01-01 00:00:00 UTC），确保跨时间/跨机器可复现。
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)
FIXED_TIMESTAMP_STR = "2026-01-01T00:00:00Z"
ZIP_FILE_MODE = (stat.S_IFREG | 0o644) << 16
ZIP_EXEC_MODE = (stat.S_IFREG | 0o755) << 16

APP_NAME = "syst"
README_NAME = "README-LOCAL.txt"
MANIFEST_NAME = "manifest.json"
DEFAULT_DOC_REL = "doc/usage.md"

_VERSION_RE = re.compile(r'^VERSION\s*=\s*["\']([0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)?)["\']\s*$', re.MULTILINE)
_SUFFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_SKIP_DIR_NAMES = frozenset({"__pycache__"})
# 仅匹配行内 Markdown 链接与图片 [text](target) / ![alt](target)
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^)\s]+))(?:\s+\"[^\"]*\")?\s*\)")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")


class PackageError(ValueError):
    """构建或参数校验失败时抛出的可操作错误。"""


@dataclass(frozen=True)
class SourceEntry:
    """单个收录的常规 .py 源码文件元数据。"""
    rel_path: str
    full_path: Path
    size: int
    sha256: str


@dataclass(frozen=True)
class CheckResult:
    """单项验收检查结果。"""
    name: str
    ok: bool
    detail: str
    action: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "ok": self.ok,
            "detail": self.detail,
            "action": self.action,
        }


def repo_root() -> Path:
    """返回仓库根目录路径（本脚本位于 scripts/ 下）。"""
    return Path(__file__).resolve().parent.parent


def _is_reparse_point(st: os.stat_result) -> bool:
    """在 Windows 上识别符号链接、目录联接（junction）等重解析点。"""
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def _check_safe_node(path: Path, *, expect_dir: bool) -> os.stat_result:
    """使用 lstat 校验节点不为符号链接、重解析点或特殊文件。"""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PackageError(f"无法读取路径元数据：{path.name}（{exc.strerror or exc}）。请检查路径是否存在及权限。") from exc
    if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st):
        raise PackageError(
            f"拒绝链接或重解析点：{path.name}。"
            "请移除 src/ 下的符号链接/目录联接后再执行构建。"
        )
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise PackageError(f"预期为普通目录，但实际不是：{path.name}。")
    else:
        if not stat.S_ISREG(st.st_mode):
            raise PackageError(
                f"拒绝非普通文件（可能为 FIFO/套接字/设备等特殊文件）：{path.name}。"
                "src/ 仅允许收录常规 .py 文件。"
            )
    return st


def _validate_rel_posix(rel_path: str) -> str:
    """确保相对路径为安全的 POSIX 规范形式。"""
    pure = PurePosixPath(rel_path)
    if pure.is_absolute() or ".." in pure.parts or "" in pure.parts:
        raise PackageError(f"检测到非法相对路径：{rel_path}。")
    return pure.as_posix()


def sha256_bytes(data: bytes) -> str:
    """计算字节序列的 SHA-256 十六进制摘要。"""
    return hashlib.sha256(data).hexdigest()


def parse_version(src_dir: Path) -> str:
    """从 src/__main__.py 解析 VERSION 常量。"""
    main_file = src_dir / "__main__.py"
    _check_safe_node(main_file, expect_dir=False)
    text = main_file.read_text(encoding="utf-8")
    match = _VERSION_RE.search(text)
    if not match:
        raise PackageError(
            "未能在 src/__main__.py 中解析 VERSION 常量。"
            "请确认 VERSION = \"x.y.z\" 定义存在且格式正确。"
        )
    return match.group(1)


def collect_sources(src_dir: Path) -> list[SourceEntry]:
    """递归扫描 src/ 下所有常规 .py 文件，拒绝链接和特殊文件。

    跳过 __pycache__ 目录及非 .py 的文档/缓存文件；但若遇到任何目录链接、
    重解析点、非普通 .py 文件或特殊文件（FIFO/socket/设备），一律拒绝。
    """
    _check_safe_node(src_dir, expect_dir=True)
    entries: list[SourceEntry] = []

    def walk(current: Path, rel_prefix: str) -> None:
        try:
            children = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise PackageError(f"无法遍历目录：{current.name}（{exc.strerror or exc}）。") from exc
        for child in children:
            name = child.name
            if name in _SKIP_DIR_NAMES:
                continue
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            st = os.lstat(child)
            if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st):
                raise PackageError(
                    f"拒绝链接或重解析点：{rel}。"
                    "请移除或替换为常规文件/目录后再打包。"
                )
            if stat.S_ISDIR(st.st_mode):
                walk(child, rel)
            elif stat.S_ISREG(st.st_mode):
                if child.suffix == ".py":
                    rel_posix = _validate_rel_posix(rel)
                    data = child.read_bytes()
                    entries.append(
                        SourceEntry(
                            rel_path=rel_posix,
                            full_path=child,
                            size=len(data),
                            sha256=sha256_bytes(data),
                        )
                    )
            else:
                raise PackageError(
                    f"拒绝特殊文件：{rel}（仅允许常规 .py 文件）。"
                    "请移除 src/ 下的非普通文件后重试。"
                )

    walk(src_dir, "")
    entries.sort(key=lambda item: item.rel_path)
    if not any(item.rel_path == "__main__.py" for item in entries):
        raise PackageError("src/ 下缺少 __main__.py 入口文件，无法构建可执行 zipapp。")
    return entries


def compute_source_tree_sha256(sources: Sequence[dict[str, object] | SourceEntry]) -> str:
    """基于有序的 (path, sha256) 列表计算源码树总摘要。"""
    h = hashlib.sha256()
    for item in sources:
        if isinstance(item, SourceEntry):
            path, digest = item.rel_path, item.sha256
        else:
            path, digest = str(item["path"]), str(item["sha256"])
        h.update(f"{path}:{digest}\n".encode("utf-8"))
    return h.hexdigest()


def _make_zip_info(arcname: str, *, executable: bool = False) -> zipfile.ZipInfo:
    """构造带固定时间戳、固定权限与压缩参数的 ZipInfo。"""
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix，保证跨平台字节可复现
    info.external_attr = ZIP_EXEC_MODE if executable else ZIP_FILE_MODE
    return info


def build_zipapp_bytes(sources: Sequence[SourceEntry], *, shebang: str = SHEBANG) -> bytes:
    """生成带 Linux shebang 的可复现 zipapp 字节内容。"""
    buf = io.BytesIO()
    prefix = (shebang.rstrip("\r\n") + "\n").encode("utf-8")
    buf.write(prefix)
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for entry in sorted(sources, key=lambda item: item.rel_path):
            # 构建前再次按路径读取，确保字节与校验摘要一致
            data = entry.full_path.read_bytes()
            if len(data) != entry.size or sha256_bytes(data) != entry.sha256:
                raise PackageError(f"源码在构建期间发生变化：{entry.rel_path}。请重新运行 --build。")
            zf.writestr(_make_zip_info(entry.rel_path), data)
    return buf.getvalue()


def build_readme(version: str, dist_zip_name: str) -> bytes:
    """生成不含个人路径与环境变量的本地产物说明文本。"""
    text = f"""SysTraveler v{version} 构建产物说明
================================================

本目录为可复现构建产物，默认只读。
需要 Python {PYTHON_MIN}+。自检与知识卡可在 Windows、macOS 和 Linux 使用。
完整救援需另外准备 Linux 工具。当前不支持 Windows 和 macOS 目标修复。

包含文件
--------
- {APP_NAME}                  含 Linux shebang 的纯标准库 zipapp 程序包
- {MANIFEST_NAME}         源码与产物 SHA-256 清单（schema: {SCHEMA}）
- {README_NAME}      本说明文件
- {dist_zip_name}  便于分发的打包归档（含上述 3 个文件）

常用命令
--------
Windows：
  py -3 -I -X utf8 {APP_NAME} capabilities
  py -3 -I -X utf8 {APP_NAME} cards template my-card.json
Linux / macOS：
  python3 -I -X utf8 {APP_NAME} capabilities
  python3 -I -X utf8 {APP_NAME} cards template my-card.json
  python3 -I -X utf8 {APP_NAME} --version
  python3 -I -X utf8 {APP_NAME} --lang ascii --help
  python3 -I -X utf8 {APP_NAME} mount-plan

验收说明
--------
使用仓库内 scripts/package_local.py --verify <产物目录> 校验清单、
源码逐字节一致性、CLI 基础输出、mount-plan JSON 与文档相对路径。
"""
    return text.encode("utf-8")


def build_manifest(
    *,
    version: str,
    sources: Sequence[SourceEntry],
    artifacts: dict[str, bytes],
) -> dict[str, object]:
    """生成确定性的 manifest.json 数据结构（不包含任何个人资料）。"""
    source_rows = [
        {"path": s.rel_path, "size": s.size, "sha256": s.sha256}
        for s in sorted(sources, key=lambda item: item.rel_path)
    ]
    artifact_rows = {
        name: {"size": len(data), "sha256": sha256_bytes(data)}
        for name, data in sorted(artifacts.items())
    }
    return {
        "schema": SCHEMA,
        "name": PRODUCT_NAME,
        "version": version,
        "channel": CHANNEL,
        "fixed_timestamp": FIXED_TIMESTAMP_STR,
        "shebang": SHEBANG,
        "python_min": PYTHON_MIN,
        "source_count": len(source_rows),
        "source_tree_sha256": compute_source_tree_sha256(source_rows),
        "sources": source_rows,
        "artifacts": artifact_rows,
    }


def build_dist_zip_bytes(files: dict[str, bytes]) -> bytes:
    """将构建产物按固定顺序与固定时间戳打入便于分发的 zip 文件。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in sorted(files):
            zf.writestr(_make_zip_info(name, executable=(name == APP_NAME)), files[name])
    return buf.getvalue()


def validate_suffix(suffix: str | None) -> str:
    """校验可选的新目录后缀，防止路径穿越。"""
    if suffix is None:
        return ""
    cleaned = suffix.strip()
    if not cleaned or not _SUFFIX_RE.fullmatch(cleaned):
        raise PackageError(
            f"非法后缀：{suffix!r}。"
            "后缀仅允许 1-32 位字母、数字、点、下划线或连字符，且须以字母或数字开头。"
        )
    return cleaned


def resolve_build_dir(
    *,
    root: Path,
    version: str,
    suffix: str | None = None,
    output_dir: Path | None = None,
) -> tuple[Path, str]:
    """解析独立构建输出目录，拒绝旧 dist/syst 与已存在目录。"""
    safe_suffix = validate_suffix(suffix)
    if output_dir is not None:
        target = output_dir.resolve()
        dist_zip_name = (
            f"{PRODUCT_NAME}-{version}-{CHANNEL}-{safe_suffix}.zip"
            if safe_suffix
            else f"{PRODUCT_NAME}-{version}-{CHANNEL}.zip"
        )
    else:
        base_name = f"{version}-{CHANNEL}" + (f"-{safe_suffix}" if safe_suffix else "")
        target = (root / "dist" / base_name).resolve()
        dist_zip_name = f"{PRODUCT_NAME}-{base_name}.zip"

    old_syst = (root / "dist" / "syst").resolve()
    if target == old_syst or old_syst in target.parents:
        raise PackageError(
            "拒绝写入旧产物路径 dist/syst。"
            "请使用默认 dist/<version>-local 或通过 --suffix 指定新的独立子目录。"
        )
    if target.exists():
        raise PackageError(
            f"目标构建目录已存在：{target.name}。为防止覆盖既有产物，"
            "请通过 --suffix <新后缀> 指定全新目录。"
        )
    return target, dist_zip_name


def build_package(
    *,
    src_dir: Path,
    out_dir: Path,
    dist_zip_name: str,
) -> dict[str, object]:
    """执行完整构建并写入全新独立目录。"""
    if out_dir.exists():
        raise PackageError(
            f"目标构建目录已存在：{out_dir.name}。请改用新的 --suffix 或新的输出目录。"
        )
    version = parse_version(src_dir)
    sources = collect_sources(src_dir)

    zipapp_bytes = build_zipapp_bytes(sources)
    readme_bytes = build_readme(version, dist_zip_name)

    core_artifacts = {
        APP_NAME: zipapp_bytes,
        README_NAME: readme_bytes,
    }
    manifest = build_manifest(version=version, sources=sources, artifacts=core_artifacts)
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")

    zip_payloads = dict(core_artifacts)
    zip_payloads[MANIFEST_NAME] = manifest_bytes
    dist_zip_bytes = build_dist_zip_bytes(zip_payloads)

    out_dir.mkdir(parents=True, exist_ok=False)
    app_path = out_dir / APP_NAME
    app_path.write_bytes(zipapp_bytes)
    try:
        os.chmod(app_path, 0o755)
    except OSError:
        pass
    (out_dir / README_NAME).write_bytes(readme_bytes)
    (out_dir / MANIFEST_NAME).write_bytes(manifest_bytes)
    (out_dir / dist_zip_name).write_bytes(dist_zip_bytes)

    return {
        "ok": True,
        "version": version,
        "output_dir": out_dir.name,
        "dist_zip": dist_zip_name,
        "source_count": len(sources),
        "source_tree_sha256": manifest["source_tree_sha256"],
        "zipapp_sha256": sha256_bytes(zipapp_bytes),
        "dist_zip_sha256": sha256_bytes(dist_zip_bytes),
    }


def _strip_fenced_code(text: str) -> list[tuple[int, str]]:
    """剔除 Markdown 围栏代码块内容，仅保留正文中 (行号, 文本) 对。"""
    result: list[tuple[int, str]] = []
    in_fence = False
    fence_marker = ""
    for lineno, line in enumerate(text.splitlines(), 1):
        match = _FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_marker = marker[0] * len(marker)
            elif marker.startswith(fence_marker[0]) and len(marker) >= len(fence_marker):
                in_fence = False
                fence_marker = ""
            continue
        if not in_fence:
            result.append((lineno, line))
    return result


def collect_default_doc_paths(root: Path) -> list[Path]:
    """默认收集仓库根 README.md 及 doc/ 下全部常规 Markdown 文档。"""
    resolved_root = root.resolve()
    docs: list[Path] = []
    readme = resolved_root / "README.md"
    if readme.exists():
        docs.append(readme)
    doc_dir = resolved_root / "doc"
    if doc_dir.is_dir():
        md_files: list[Path] = []
        for path in doc_dir.rglob("*.md"):
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st) or not stat.S_ISREG(st.st_mode):
                continue
            md_files.append(path)
        md_files.sort(key=lambda p: p.relative_to(resolved_root).as_posix())
        docs.extend(md_files)
    return docs


def _format_doc_label(doc_path: Path, resolved_root: Path) -> str:
    """将文档路径格式化为相对仓库根的简洁标签。"""
    try:
        return doc_path.resolve().relative_to(resolved_root).as_posix()
    except ValueError:
        return doc_path.name


def check_markdown_links(doc_paths: Sequence[Path], root: Path) -> CheckResult:
    """校验文档中的所有本地 Markdown 相对路径有效且未越出仓库根。"""
    resolved_root = root.resolve()
    broken: list[str] = []
    checked = 0

    for doc_path in doc_paths:
        label = _format_doc_label(doc_path, resolved_root)
        if not doc_path.exists() or not doc_path.is_file():
            broken.append(f"{label}: 文档不存在")
            continue
        text = doc_path.read_text(encoding="utf-8")
        for lineno, line in _strip_fenced_code(text):
            for match in _MD_LINK_RE.finditer(line):
                raw_target = (match.group(1) or match.group(2) or "").strip()
                if not raw_target:
                    continue
                lower = raw_target.lower()
                if lower.startswith(("http://", "https://", "mailto:", "ftp://", "#")):
                    continue
                # 剥离锚点与查询参数，并解码 URL 编码（如空格或中文文件名）
                rel_part = unquote(raw_target.split("#", 1)[0].split("?", 1)[0].strip())
                if not rel_part:
                    continue
                if rel_part.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", rel_part):
                    broken.append(f"{label}:{lineno} 禁止使用绝对路径链接: {raw_target}")
                    continue
                checked += 1
                target = (doc_path.parent / rel_part).resolve()
                if resolved_root not in target.parents and target != resolved_root:
                    broken.append(f"{label}:{lineno} 相对路径越出仓库根: {raw_target}")
                    continue
                if not target.exists():
                    broken.append(f"{label}:{lineno} 目标不存在: {raw_target}")

    if broken:
        return CheckResult(
            name="doc_links",
            ok=False,
            detail=f"发现 {len(broken)} 处无效 Markdown 相对路径: " + "; ".join(broken),
            action="请修正对应文档中的相对路径，或确认目标文件已创建且未越出仓库根目录。",
        )
    return CheckResult(
        name="doc_links",
        ok=True,
        detail=f"已校验 {len(doc_paths)} 份文档、{checked} 条本地相对路径，全部有效。",
    )


def _run_zipapp(app_path: Path, args: Sequence[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    """在隔离模式下运行本地 zipapp，显式传递 -X utf8 支持中文路径与 UTF-8 输出。"""
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-B", "-I", "-X", "utf8", str(app_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
        check=False,
    )


def _verify_manifest(out_dir: Path, src_version: str) -> tuple[CheckResult, dict[str, object] | None]:
    manifest_path = out_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail=f"缺少 {MANIFEST_NAME}。",
                action="请重新执行 --build 生成完整产物与清单。",
            ),
            None,
        )
    try:
        _check_safe_node(manifest_path, expect_dir=False)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, PackageError, json.JSONDecodeError) as exc:
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail=f"{MANIFEST_NAME} 解析失败：{exc}",
                action="请重新执行 --build 生成合法 JSON 清单。",
            ),
            None,
        )
    if manifest.get("schema") != SCHEMA:
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail=f"清单 schema 不匹配：{manifest.get('schema')!r}，预期 {SCHEMA!r}。",
                action="请使用当前版本脚本重新构建。",
            ),
            manifest,
        )
    if manifest.get("version") != src_version:
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail=f"清单版本 {manifest.get('version')!r} 与源码版本 {src_version!r} 不一致。",
                action="请同步源码 VERSION 后重新构建。",
            ),
            manifest,
        )
    sources = manifest.get("sources")
    if not isinstance(sources, list) or manifest.get("source_count") != len(sources):
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail="清单 source_count 与 sources 列表长度不一致。",
                action="请重新执行 --build 生成清单。",
            ),
            manifest,
        )
    actual_tree = compute_source_tree_sha256(sources)
    if manifest.get("source_tree_sha256") != actual_tree:
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail="清单 source_tree_sha256 校验失败（可能已被篡改）。",
                action="请检查产物来源并重新执行 --build。",
            ),
            manifest,
        )
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail="清单缺少 artifacts 字段。",
                action="请重新执行 --build。",
            ),
            manifest,
        )
    expected_artifact_names = {APP_NAME, README_NAME}
    actual_artifact_names = set(artifacts.keys())
    if actual_artifact_names != expected_artifact_names:
        return (
            CheckResult(
                name="manifest",
                ok=False,
                detail=f"清单 artifacts 键集合不匹配：实际 {sorted(actual_artifact_names)}，预期 {sorted(expected_artifact_names)}。",
                action="请重新执行 --build 生成标准清单。",
            ),
            manifest,
        )
    for name, meta in artifacts.items():
        path = out_dir / name
        if not path.is_file():
            return (
                CheckResult(
                    name="manifest",
                    ok=False,
                    detail=f"产物文件缺失：{name}。",
                    action="请补全产物或重新执行 --build。",
                ),
                manifest,
            )
        try:
            _check_safe_node(path, expect_dir=False)
        except PackageError as exc:
            return (
                CheckResult(
                    name="manifest",
                    ok=False,
                    detail=f"产物节点不安全：{name}（{exc}）。",
                    action="请移除链接或特殊文件后重新执行 --build。",
                ),
                manifest,
            )
        data = path.read_bytes()
        if len(data) != meta.get("size") or sha256_bytes(data) != meta.get("sha256"):
            return (
                CheckResult(
                    name="manifest",
                    ok=False,
                    detail=f"产物摘要校验失败：{name}（预期 {meta.get('sha256')}，实际 {sha256_bytes(data)}）。",
                    action="产物可能损坏或被修改，请重新执行 --build。",
                ),
                manifest,
            )
    return (
        CheckResult(
            name="manifest",
            ok=True,
            detail=f"清单 schema={SCHEMA}、版本 v{src_version}、{len(artifacts)} 项产物 SHA-256 校验通过。",
        ),
        manifest,
    )


def _verify_source_match(out_dir: Path, src_dir: Path, manifest: dict[str, object] | None) -> CheckResult:
    """在运行 zipapp CLI 之前，严格验证整个 zipapp 字节与本地源码重建完全一致且无额外项。"""
    app_path = out_dir / APP_NAME
    if not app_path.is_file():
        return CheckResult(
            name="source_match",
            ok=False,
            detail=f"缺少 zipapp 文件：{APP_NAME}。",
            action="请重新执行 --build。",
        )
    try:
        _check_safe_node(app_path, expect_dir=False)
    except PackageError as exc:
        return CheckResult(
            name="source_match",
            ok=False,
            detail=f"{APP_NAME} 不是安全的常规文件：{exc}",
            action="请移除符号链接/特殊文件并重新执行 --build。",
        )
    raw = app_path.read_bytes()
    expected_prefix = (SHEBANG + "\n").encode("utf-8")
    if not raw.startswith(expected_prefix):
        return CheckResult(
            name="source_match",
            ok=False,
            detail=f"{APP_NAME} 缺少预期 Linux shebang（{SHEBANG}）。",
            action="请使用本脚本 --build 生成含 shebang 的 zipapp。",
        )
    try:
        src_entries = collect_sources(src_dir)
        expected_zipapp = build_zipapp_bytes(src_entries)
    except PackageError as exc:
        return CheckResult(
            name="source_match",
            ok=False,
            detail=f"源码目录扫描或本地重建失败：{exc}",
            action="请清理 src/ 中的链接或特殊文件后重新验证。",
        )
    src_map = {e.rel_path: e.full_path.read_bytes() for e in src_entries}
    manifest_map = {}
    if manifest and isinstance(manifest.get("sources"), list):
        manifest_paths = [str(s["path"]) for s in manifest["sources"]]
        if len(manifest_paths) != len(set(manifest_paths)):
            return CheckResult(
                name="source_match",
                ok=False,
                detail="清单 sources 存在重复路径记录。",
                action="请重新执行 --build 同步清单。",
            )
        manifest_map = {str(s["path"]): s for s in manifest["sources"]}

    try:
        with zipfile.ZipFile(io.BytesIO(raw), mode="r") as zf:
            names = zf.namelist()
            if len(names) != len(set(names)):
                return CheckResult(
                    name="source_match",
                    ok=False,
                    detail=f"{APP_NAME} 内存在重复成员路径。",
                    action="请重新执行 --build。",
                )
            pkg_set = set(names)
            src_set = set(src_map)
            extra = sorted(pkg_set - src_set)
            missing = sorted(src_set - pkg_set)
            if extra or missing:
                parts = []
                if extra:
                    parts.append(f"多余 {extra[:5]}")
                if missing:
                    parts.append(f"缺失 {missing[:5]}")
                return CheckResult(
                    name="source_match",
                    ok=False,
                    detail=f"{APP_NAME} 与 src/ 文件集合不一致：{'，'.join(parts)}。",
                    action="源码已变更或包内存在额外项，请使用新 --suffix 重新执行 --build。",
                )
            for name in sorted(src_map):
                pkg_bytes = zf.read(name)
                if pkg_bytes != src_map[name]:
                    return CheckResult(
                        name="source_match",
                        ok=False,
                        detail=f"程序包内文件与源码逐字节不一致：{name}。",
                        action="请重新执行 --build 生成与当前源码一致的产物。",
                    )
                if manifest_map:
                    meta = manifest_map.get(name)
                    if not meta or meta.get("sha256") != sha256_bytes(pkg_bytes) or meta.get("size") != len(pkg_bytes):
                        return CheckResult(
                            name="source_match",
                            ok=False,
                            detail=f"清单记录与程序包内容不一致：{name}。",
                            action="请重新执行 --build 同步清单。",
                        )
    except zipfile.BadZipFile as exc:
        return CheckResult(
            name="source_match",
            ok=False,
            detail=f"{APP_NAME} 不是有效的 zipapp 归档：{exc}",
            action="请重新执行 --build。",
        )

    # 整包字节级严格比对，杜绝 ZIP 尾随/前置夹带数据、注释或头信息篡改
    if raw != expected_zipapp:
        return CheckResult(
            name="source_match",
            ok=False,
            detail=(
                f"{APP_NAME} 整包字节与本地源码重建结果不一致"
                f"（实际 {len(raw)} B / {sha256_bytes(raw)[:12]}，"
                f"重建 {len(expected_zipapp)} B / {sha256_bytes(expected_zipapp)[:12]}）。"
            ),
            action="疑似存在夹带数据、元数据差异或旧版本包，已拒绝运行，请重新执行 --build。",
        )

    return CheckResult(
        name="source_match",
        ok=True,
        detail=f"shebang 正确，{len(src_map)} 个 .py 文件无额外项，整包字节与本地源码重建完全一致。",
    )


def _verify_dist_zip(out_dir: Path, version: str) -> CheckResult:
    candidates = sorted(out_dir.glob(f"{PRODUCT_NAME}-{version}-{CHANNEL}*.zip"))
    if len(candidates) != 1:
        return CheckResult(
            name="dist_zip",
            ok=False,
            detail=f"预期存在 1 个分发 zip（{PRODUCT_NAME}-{version}-{CHANNEL}*.zip），实际找到 {len(candidates)} 个。",
            action="请重新执行 --build 生成唯一分发 zip。",
        )
    zip_path = candidates[0]
    expected_members = {APP_NAME, README_NAME, MANIFEST_NAME}
    try:
        _check_safe_node(zip_path, expect_dir=False)
        raw_zip = zip_path.read_bytes()
        with zipfile.ZipFile(io.BytesIO(raw_zip), mode="r") as zf:
            name_list = zf.namelist()
            if len(name_list) != len(set(name_list)):
                return CheckResult(
                    name="dist_zip",
                    ok=False,
                    detail=f"分发 zip 存在重复成员路径：{zip_path.name}。",
                    action="请重新执行 --build。",
                )
            names = set(name_list)
            if names != expected_members:
                return CheckResult(
                    name="dist_zip",
                    ok=False,
                    detail=f"分发 zip 成员不匹配：实际 {sorted(names)}，预期 {sorted(expected_members)}。",
                    action="请重新执行 --build。",
                )
            dir_payloads: dict[str, bytes] = {}
            for name in sorted(expected_members):
                disk_bytes = (out_dir / name).read_bytes()
                if zf.read(name) != disk_bytes:
                    return CheckResult(
                        name="dist_zip",
                        ok=False,
                        detail=f"分发 zip 内成员与目录文件不一致：{name}。",
                        action="请重新执行 --build。",
                    )
                dir_payloads[name] = disk_bytes
        expected_zip_bytes = build_dist_zip_bytes(dir_payloads)
        if raw_zip != expected_zip_bytes:
            return CheckResult(
                name="dist_zip",
                ok=False,
                detail=f"分发 zip（{zip_path.name}）整包字节与固定时间戳重建结果不一致。",
                action="请重新执行 --build 生成可复现的分发 zip。",
            )
    except (PackageError, zipfile.BadZipFile) as exc:
        return CheckResult(
            name="dist_zip",
            ok=False,
            detail=f"分发 zip 校验失败：{exc}",
            action="请重新执行 --build。",
        )
    return CheckResult(
        name="dist_zip",
        ok=True,
        detail=f"分发 zip（{zip_path.name}）与目录内 3 项文件及可复现重建字节完全一致。",
    )


def _verify_cli_version(app_path: Path, expected_version: str) -> CheckResult:
    proc = _run_zipapp(app_path, ["--version"])
    out = (proc.stdout + proc.stderr).strip()
    expected = f"{PRODUCT_NAME} {expected_version}"
    if proc.returncode != 0 or expected not in out:
        return CheckResult(
            name="cli_version",
            ok=False,
            detail=f"--version 校验失败（rc={proc.returncode}，输出={out!r}，预期包含 {expected!r}）。",
            action="请检查 src/__main__.py 中的 VERSION 与 argparse --version 配置。",
        )
    return CheckResult(name="cli_version", ok=True, detail=f"输出匹配 {expected}。")


def _verify_cli_ascii_help(app_path: Path) -> CheckResult:
    proc = _run_zipapp(app_path, ["--lang", "ascii", "--help"])
    if proc.returncode != 0 or not proc.stdout.strip():
        return CheckResult(
            name="cli_ascii_help",
            ok=False,
            detail=f"--lang ascii --help 执行失败（rc={proc.returncode}，stderr={proc.stderr.strip()!r}）。",
            action="请检查 i18n 模块纯 ASCII 降级与 --help 输出。",
        )
    non_ascii = [ch for ch in proc.stdout if ord(ch) > 127]
    if non_ascii:
        sample = "".join(sorted(set(non_ascii))[:8])
        return CheckResult(
            name="cli_ascii_help",
            ok=False,
            detail=f"--lang ascii --help 输出包含非 ASCII 字符：{sample!r}。",
            action="请排查 src/translations.py 与 src/i18n.py，确保 ascii 模式下无非 ASCII 字符。",
        )
    return CheckResult(name="cli_ascii_help", ok=True, detail="--lang ascii --help 返回 0 且全部为纯 ASCII 字符。")


def _verify_cli_mount_plan(app_path: Path) -> CheckResult:
    proc = _run_zipapp(app_path, ["mount-plan"])
    if proc.returncode != 0:
        return CheckResult(
            name="cli_mount_plan",
            ok=False,
            detail=f"mount-plan 执行失败（rc={proc.returncode}，stderr={proc.stderr.strip()!r}）。",
            action="请检查 src/mount_plan.py 默认只读预演入口。",
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return CheckResult(
            name="cli_mount_plan",
            ok=False,
            detail=f"mount-plan 输出不是合法 JSON：{exc}",
            action="请确保 mount-plan 仅向 stdout 输出纯 JSON。",
        )
    if payload.get("schema") != "syst.mount_plan/1" or payload.get("read_only") is not True:
        return CheckResult(
            name="cli_mount_plan",
            ok=False,
            detail=f"mount-plan JSON 契约不符合预期（schema={payload.get('schema')!r}，read_only={payload.get('read_only')!r}）。",
            action="请核对 src/mount_plan.py 输出 schema='syst.mount_plan/1' 且 read_only=true。",
        )
    for key in ("status", "proposals", "refused"):
        if key not in payload:
            return CheckResult(
                name="cli_mount_plan",
                ok=False,
                detail=f"mount-plan JSON 缺少字段：{key}。",
                action="请核对 src/mount_plan.py 的 MountPlan.to_dict()。",
            )
    return CheckResult(
        name="cli_mount_plan",
        ok=True,
        detail=f"mount-plan JSON 校验通过（status={payload.get('status')!r}）。",
    )


def verify_package(
    *,
    out_dir: Path,
    src_dir: Path,
    doc_paths: Sequence[Path],
    root: Path,
) -> dict[str, object]:
    """执行全部验收检查并返回结构化结果。"""
    results: list[CheckResult] = []
    if not out_dir.is_dir():
        results.append(
            CheckResult(
                name="output_dir",
                ok=False,
                detail=f"产物目录不存在：{out_dir.name}。",
                action="请先执行 --build 或检查 --verify 传入的目录路径。",
            )
        )
        return {"ok": False, "checks": [r.to_dict() for r in results]}

    try:
        src_version = parse_version(src_dir)
    except PackageError as exc:
        results.append(
            CheckResult(
                name="source_version",
                ok=False,
                detail=str(exc),
                action="请确认 --src 指向有效的 SysTraveler 源码目录。",
            )
        )
        return {"ok": False, "checks": [r.to_dict() for r in results]}

    manifest_res, manifest = _verify_manifest(out_dir, src_version)
    source_res = _verify_source_match(out_dir, src_dir, manifest)
    dist_zip_res = _verify_dist_zip(out_dir, src_version)
    results.extend((manifest_res, source_res, dist_zip_res))

    app_path = out_dir / APP_NAME
    cli_names = ("cli_version", "cli_ascii_help", "cli_mount_plan")
    # 必须先确认 manifest 与 zipapp 整包字节和本地源码重建完全一致，才能执行 CLI，防止运行不可信包
    if manifest_res.ok and source_res.ok and app_path.is_file():
        results.append(_verify_cli_version(app_path, src_version))
        results.append(_verify_cli_ascii_help(app_path))
        results.append(_verify_cli_mount_plan(app_path))
    else:
        reason = (
            f"缺少 {APP_NAME}"
            if not app_path.is_file()
            else "zipapp 尚未通过清单或整包字节一致性校验，已阻止运行不可信包"
        )
        for name in cli_names:
            results.append(
                CheckResult(
                    name=name,
                    ok=False,
                    detail=f"跳过运行校验：{reason}。",
                    action="请先修复 manifest/source_match 校验或重新执行 --build。",
                )
            )

    results.append(check_markdown_links(doc_paths, root))
    all_ok = all(r.ok for r in results)
    return {
        "ok": all_ok,
        "version": src_version,
        "target_dir": out_dir.name,
        "checks": [r.to_dict() for r in results],
    }


def _print_report(title: str, report: dict[str, object], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return
    print(f"[{title}] ok={report['ok']}")
    if "output_dir" in report:
        print(f"  目录: {report['output_dir']}")
        print(f"  分发包: {report['dist_zip']}")
        print(f"  源码文件数: {report['source_count']}")
        print(f"  源码树 SHA-256: {report['source_tree_sha256']}")
        print(f"  zipapp SHA-256: {report['zipapp_sha256']}")
        print(f"  分发包 SHA-256: {report['dist_zip_sha256']}")
    for item in report.get("checks", []):
        mark = "PASS" if item["ok"] else "FAIL"
        print(f"  [{mark}] {item['name']}: {item['detail']}")
        if not item["ok"] and item.get("action"):
            print(f"         建议: {item['action']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="package_local.py",
        description="SysTraveler 纯标准库本地可复现构建与验收脚本（不覆盖旧 dist/syst）。",
    )
    parser.add_argument("--build", action="store_true", help="构建独立本地产物目录（默认 dist/<version>-local）")
    parser.add_argument(
        "--verify",
        nargs="?",
        const="__AUTO__",
        metavar="DIR",
        help="验收指定产物目录；与 --build 同用时可省略 DIR 自动验收新构建目录",
    )
    parser.add_argument("--suffix", help="为新建构建目录附加安全后缀，防止覆盖既有目录")
    parser.add_argument("--output-dir", type=Path, help="显式指定全新的独立输出目录（适用于临时目录验收）")
    parser.add_argument("--src", type=Path, help="源码目录（默认仓库 src/）")
    parser.add_argument("--doc", type=Path, action="append", help="待校验 Markdown 相对路径的文档（可重复）")
    parser.add_argument("--root", type=Path, help="仓库根目录（默认自动定位）")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出构建/验收结果")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.build and args.verify is None:
        parser.error("请至少指定 --build 或 --verify [DIR]。")

    root = (args.root or repo_root()).resolve()
    src_dir = (args.src or (root / "src")).resolve()
    doc_paths = [p.resolve() for p in args.doc] if args.doc else collect_default_doc_paths(root)

    built_dir: Path | None = None
    try:
        if args.build:
            version = parse_version(src_dir)
            built_dir, dist_zip_name = resolve_build_dir(
                root=root,
                version=version,
                suffix=args.suffix,
                output_dir=args.output_dir,
            )
            build_report = build_package(
                src_dir=src_dir,
                out_dir=built_dir,
                dist_zip_name=dist_zip_name,
            )
            if args.verify is None:
                _print_report("BUILD", build_report, as_json=args.json)
                return 0
            if not args.json:
                _print_report("BUILD", build_report, as_json=False)
    except PackageError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        else:
            print(f"[BUILD FAILED] {exc}", file=sys.stderr)
        return 1

    if args.verify is not None:
        if args.verify == "__AUTO__":
            if built_dir is not None:
                target_dir = built_dir
            elif args.output_dir is not None:
                target_dir = args.output_dir.resolve()
            else:
                parser.error("单独使用 --verify 时请提供产物目录，或配合 --output-dir。")
        else:
            target_dir = Path(args.verify).resolve()
        verify_report = verify_package(
            out_dir=target_dir,
            src_dir=src_dir,
            doc_paths=doc_paths,
            root=root,
        )
        _print_report("VERIFY", verify_report, as_json=args.json)
        return 0 if verify_report["ok"] else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
