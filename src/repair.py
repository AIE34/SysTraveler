"""管理可信 GPT 副本的布局、挂载、配置修改、回滚和启动验证。"""
import argparse
import base64
from contextlib import contextmanager
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from skills.fstab import detect

CASES = Path("/var/lib/syst/cases")


def private_file(path):
    """拒绝符号链接、多重硬链接和非管理员可改写的副本文件。"""
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
            or info.st_mode & 0o022):
        raise ValueError("副本文件权限或类型异常")
    return path


def case_path(name):
    """校验副本名与父目录链均为 root 私有真实目录，防止符号链接穿越或非授权篡改。"""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,40}", name):
        raise ValueError("实验名无效")
    directory = CASES / name
    for parent in (CASES.parent, CASES, directory):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise ValueError("实验目录不可信")
    if directory.stat().st_mode & 0o077:
        raise ValueError("实验目录必须私有")
    return directory


def layout(directory):
    """从分区表计算字节范围，排除越界与重叠，再按保存的 UUID 选出唯一 ext4 根分区。"""
    disk = private_file(directory / "disk.raw")
    root_id = private_file(directory / "root.uuid").read_text().strip()
    table = json.loads(subprocess.check_output(["sfdisk", "-J", disk]))["partitiontable"]
    if table["label"] != "gpt" or table["unit"] != "sectors":
        raise ValueError("只支持 GPT 副本")
    rows = []
    for part in table["partitions"]:
        offset, size = [part[k] * table["sectorsize"] for k in ("start", "size")]
        if (min(offset, size) <= 0 or offset + size > disk.stat().st_size or
                any(offset < r["offset"] + r["size"] and r["offset"] < offset + size
                    for r in rows)):
            raise ValueError("分区范围异常")
        result = subprocess.run(["blkid", "-p", "-O", str(offset), "-S", str(size),
                                 "-o", "export", disk], capture_output=True, text=True)
        if result.returncode not in (0, 2):
            raise ValueError("无法确认分区签名")
        sig = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        rows.append(dict(path=Path(part["node"]).name, offset=offset, size=size,
                         fs=sig.get("TYPE"), label=sig.get("LABEL"), uuid=sig.get("UUID"),
                         partuuid=part["uuid"], partlabel=part.get("name"), protected=False))
    root, = [r for r in rows if r["uuid"] == root_id and r["fs"] == "ext4"]
    return disk, rows, root


@contextmanager
def mounted(disk, row, write=False):
    """在临时目录挂载指定分区。只读模式禁用 ext4 日志回放；vfat 仅允许只读检查。"""
    fs = row.get("fs") or "ext4"
    if fs == "vfat":
        if write:
            raise ValueError("vfat 分区仅允许只读检查")
        mode = "ro"
    elif fs == "ext4":
        mode = "rw" if write else "ro,noload"
    else:
        raise ValueError("不支持的分区文件系统")
    opts = f"loop,offset={row['offset']},sizelimit={row['size']},nodev,nosuid,noexec,{mode}"
    path = Path(tempfile.mkdtemp(dir=disk.parent))
    try:
        # 只读 loop 解绑后可能被 mount 短暂复用。
        for attempt in range(6):
            subprocess.run(["mount", "-t", fs, "-o", opts, disk, path], check=True)
            try:
                readonly = bool(os.statvfs(path).f_flag & os.ST_RDONLY)
                if readonly == (not write):
                    yield path
                    return
                if not write:
                    raise ValueError("未能只读挂载")
            finally:
                subprocess.run(["umount", path], check=True)
            time.sleep(0.1 * (attempt + 1))
        raise ValueError("副本仍为只读，请稍后重试")
    finally:
        path.rmdir()


def config(path):
    """定位挂载根下的 /etc/fstab，拒绝符号链接、非普通文件及超限（>64 KiB）配置。"""
    if not stat.S_ISDIR((path / "etc").lstat().st_mode):
        raise ValueError("etc 非目录")
    file = private_file(path / "etc/fstab")
    if file.stat().st_size > 65536:
        raise ValueError("fstab 过大")
    return file


def boot(disk, expected, quiet=False):
    """通过临时写层启动副本。仅同时看到登录提示和预期启动分区的挂载证据才判定通过。"""
    from simulation import layer, machine, accelerator, Monitor
    from uefi_lab import classify_boot_log, serial_window
    with disk.open("rb") as stream, layer(disk.stat().st_size) as overlay, \
            machine(stream.fileno(), overlay, accelerator(), False) as proc:
        monitor = Monitor(proc)
        log = b""
        for _ in range(180):
            data = monitor.query("ringbuf-read", device="boot", size=65536, format="base64")
            log = serial_window(log, base64.b64decode(data))
            clean = re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]", b"", log)
            evidence = classify_boot_log(clean, expected_boot_uuid=expected)
            if evidence.emergency_seen:
                if quiet:
                    return False
                print("传统 BIOS 启动失败", [line[:170] for line in clean.splitlines()
                                if any(s in line for s in (b"/boot", b"emergency mode",
                                                          b"Timed out", b"FAILED", b"by-uuid"))][-10:])
                return False
            if evidence.passed:
                if not quiet:
                    print("传统 BIOS 测试已验证串口登录提示及实际挂载 /boot", expected, "ext4")
                return True
            time.sleep(2)
        raise RuntimeError("未取得完整串口证据，无法确认启动结果")


def diagnose(data, rows, root):
    """以离线模式调用 fstab 引用检测器，返回不含本机设备猜测的评估报告。"""
    return detect(dict(fstab=data.decode(), rows=rows, target=root["path"], local=False))


def boot_ref(report):
    """提取唯一且非可选的 /boot 挂载条目；缺失、重复或带 nofail/noauto 时拒绝自动修复。"""
    entries = [r for r in report.evidence if r["mount"] == "/boot"]
    if len(entries) != 1 or entries[0]["optional"]:
        raise ValueError("需要唯一且必需的 /boot 挂载")
    return entries[0]


def efi_ref(report):
    """提取唯一且非可选的 /boot/efi 挂载条目；存在歧义或非必需挂载时抛错拦截。"""
    entries = [r for r in report.evidence if r["mount"] == "/boot/efi"]
    if len(entries) != 1 or entries[0]["optional"]:
        raise ValueError("需要唯一且必需的 /boot/efi 挂载")
    return entries[0]


def _boot_candidate_safe(root, candidate):
    """块设备须能核实同盘。单个 GPT 副本的行由 layout 统一验证偏移范围。"""
    if candidate.get("path") == root.get("path"):
        return False
    if any(row.get("protected") or row.get("conflict") or row.get("mounts")
           for row in (root, candidate)):
        return False
    if any("device" in row or "disk" in row for row in (root, candidate)):
        if not root.get("disk") or root["disk"] != candidate.get("disk"):
            return False
        if root.get("device") and root["device"] == candidate.get("device"):
            return False
    return True


def plan_efi(data, rows, root, uid):
    """限定为一次 /boot/efi 的 vfat 8 位 UUID 引用修改，并复核整份配置无剩余风险。"""
    report = diagnose(data, rows, root)
    entry = efi_ref(report)
    if (entry["status"] != "risk" or entry["matches"] or
            not re.fullmatch(r"UUID=[0-9a-fA-F]{4}-[0-9a-fA-F]{4}", entry["reference"]) or
            not any(r["mount"] == "/" and r["status"] == "clear" for r in report.evidence)):
        raise ValueError("只允许修复已失配的 /boot/efi vfat UUID，根分区必须匹配")
    candidates = [r for r in rows if (r.get("uuid") or "").lower() == (uid or "").lower()]
    if (len(candidates) != 1 or candidates[0] == root or candidates[0]["fs"] != "vfat"
            or not _boot_candidate_safe(root, candidates[0])
            or not re.fullmatch(r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}", candidates[0].get("uuid") or "")
            or any(candidates[0]["path"] in r["matches"] for r in report.evidence)):
        raise ValueError("需选择同盘唯一、未被引用的 vfat EFI 分区")
    lines = data.decode().splitlines(keepends=True)
    i = entry["line"] - 1
    if lines[i].split()[2] != "vfat":
        raise ValueError("仅支持 vfat EFI 分区")
    lines[i] = lines[i].replace(entry["reference"], "UUID=" + candidates[0]["uuid"], 1)
    result = "".join(lines).encode()
    if diagnose(result, rows, root).status != "clear":
        raise ValueError("修改后仍有未核实条目，拒绝写入")
    return result, candidates[0]


def efi_candidates(data, rows, root):
    """缩小未被引用的同盘 vfat EFI 候选，最终仍需只读确认含 .efi 引导文件。"""
    options = []
    for row in rows:
        if row.get("fs") == "vfat" and row.get("uuid"):
            try:
                plan_efi(data, rows, root, row["uuid"])
            except ValueError:
                continue
            options.append(row)
    return options


def plan(data, rows, root, uid):
    """限定为一次启动引用修改，先在内存中检查整份新配置，再交给写入流程。"""
    report = diagnose(data, rows, root)
    entry = boot_ref(report)
    if (entry["status"] != "risk" or entry["matches"] or
            not re.fullmatch(r"UUID=[0-9a-fA-F-]{36}", entry["reference"]) or
            not any(r["mount"] == "/" and r["status"] == "clear" for r in report.evidence)):
        raise ValueError("只允许修复已失配的 /boot UUID，根分区必须匹配")
    candidates = [r for r in rows if (r.get("uuid") or "").lower() == (uid or "").lower()]
    if (len(candidates) != 1 or candidates[0]["uuid"] != uid or candidates[0]["fs"] != "ext4"
            or not _boot_candidate_safe(root, candidates[0])
            or any(candidates[0]["path"] in r["matches"] for r in report.evidence)):
        raise ValueError("需选择副本中唯一、未被引用的 ext4 启动分区")
    lines = data.decode().splitlines(keepends=True)
    i = entry["line"] - 1
    if lines[i].split()[2] != "ext4":
        raise ValueError("仅支持 ext4")
    lines[i] = lines[i].replace(entry["reference"], "UUID=" + uid, 1)
    result = "".join(lines).encode()
    if diagnose(result, rows, root).status != "clear":
        raise ValueError("修改后仍有未核实条目，拒绝写入")
    return result, candidates[0]


_UUID36_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_GRUB_MAX_BYTES = 262144


def _grub_has_separate_boot(mount_root, rows, root):
    """只有可信 fstab 能排除根分区内的 GRUB 配置被其他挂载遮挡。"""
    from targets import regular
    if not regular(mount_root, "etc/fstab"):
        raise ValueError("fstab 不可读或路径不可信")
    with config(mount_root).open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536 or b"\x00" in raw:
        raise ValueError("fstab 超限或含空字节")
    for line in raw.decode("utf-8").splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) < 4 or "\\" in parts[1] or ".." in parts[1].split("/"):
            raise ValueError("无法确认挂载点")
        target = parts[1]
        if target.startswith("/"):
            normalized = "/" + "/".join(c for c in target.split("/") if c not in ("", "."))
            if normalized in ("/boot", "/boot/grub", "/boot/grub/grub.cfg"):
                return True
            if normalized != target:
                raise ValueError("挂载点不规范")
    roots = [r for r in diagnose(raw, rows, root).evidence if r["mount"] == "/"]
    if len(roots) != 1 or roots[0]["optional"] or roots[0]["status"] != "clear":
        raise ValueError("根挂载引用不明确")
    return False


def _grub_kernel_present(mount_root, kernel_arg):
    """核验 linux 行引用的内核文件确为目标根分区内的非空普通文件。"""
    from targets import regular
    match = re.fullmatch(r"/(?:boot/)?([A-Za-z0-9_+.-]+)", kernel_arg)
    if not match:
        return False
    rel = kernel_arg.lstrip("/")
    if not regular(mount_root, rel):
        return False
    try:
        return (mount_root / rel).stat().st_size > 0
    except OSError:
        return False


def inspect_grub(data, mount_root, rows, root, *, _verify=True):
    """检查并最小化修复根分区 /boot/grub/grub.cfg 中单一失效的 root=UUID= 引用。

    返回 (status, detail, new_bytes | None)。
    约束：不碰其他真实分区 UUID（如双系统），拒绝独立 /boot、多个不同未知 UUID 或异常 search --fs-uuid。
    """
    root_uuid = (root.get("uuid") or "").strip()
    if root.get("protected") or not _UUID36_RE.fullmatch(root_uuid):
        return "invalid_root", "根分区受保护或 UUID 无效", None
    if not isinstance(data, (bytes, bytearray)) or len(data) > _GRUB_MAX_BYTES:
        return "read_error", "grub.cfg 体积超限或不可读", None
    raw = bytes(data)
    if b"\x00" in raw:
        return "read_error", "grub.cfg 含非法空字节", None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "read_error", "grub.cfg 不是合法 UTF-8", None
    if "\ufffd" in text:
        return "read_error", "grub.cfg 含损坏字符", None
    try:
        if _grub_has_separate_boot(mount_root, rows, root):
            return "separate_boot", "其他挂载会遮挡根分区中的 grub.cfg，跳过修改", None
    except (OSError, ValueError):
        return "read_error", "无法通过 fstab 确认根分区和引导配置归属，跳过修改", None

    known_uuids = {(r.get("uuid") or "").lower() for r in rows if r.get("uuid")}
    known_uuids.add(root_uuid.lower())

    lines = text.splitlines(keepends=True)
    mismatches = []
    matched_count = 0
    unresolved = 0
    bad_search_uuids = set()

    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split()
        cmd = tokens[0]
        if cmd == "search":
            # 若 search --fs-uuid 也指向未知 UUID，说明不只是 root= 失配，拒绝盲目只改 linux 行。
            active = []
            for tok in tokens[1:]:
                if tok.startswith("#"):
                    break
                active.append(tok)
            if any(t in ("--fs-uuid", "-u") for t in active):
                for tok in reversed(active):
                    if _UUID36_RE.fullmatch(tok) and tok.lower() not in known_uuids:
                        bad_search_uuids.add(tok.lower())
                        break
            continue
        if cmd not in ("linux", "linuxefi", "linux16"):
            continue
        if len(tokens) < 2:
            unresolved += 1
            continue
        kernel_arg = tokens[1]
        # 写入预览只接受可原位定位的简单字面量。引号、命令拼接和变量可能隐藏额外根参数。
        root_tokens = []
        for tok in tokens[2:]:
            if tok.startswith("#"):
                break
            if tok == "--" or any(c in tok for c in '\'"\\;`') or ("$" in tok and not tok.startswith("root=")):
                return "ambiguous", "启动参数含引号、转义或动态表达式，请人工核对", None
            if tok.startswith("root="):
                root_tokens.append(tok)
        if not root_tokens:
            continue
        if len(root_tokens) > 1:
            return "ambiguous", "同一启动项存在多个 root= 参数", None
        root_tok = root_tokens[0]
        rhs = root_tok[5:]
        if "$" in rhs:
            unresolved += 1
            continue
        key, sep, val = rhs.partition("=")
        if key != "UUID" or not sep or not _UUID36_RE.fullmatch(val):
            unresolved += 1
            continue
        if val.lower() == root_uuid.lower():
            matched_count += 1
            continue
        if val.lower() in known_uuids:
            # 属于其他真实可见分区（如双系统菜单项），保持原样。
            continue
        if not _grub_kernel_present(mount_root, kernel_arg):
            return "missing_kernel", f"启动项内核不存在或不可读：{kernel_arg}", None
        mismatches.append((idx, val))

    if not mismatches:
        if matched_count > 0 or not unresolved:
            return "clear", "未发现失效的 GRUB root=UUID 引用", None
        return "no_root_uuid", "未发现可核对的字面 root=UUID 启动项", None
    if unresolved:
        return "ambiguous", "同时存在未核实的根引用，拒绝自动替换", None
    if bad_search_uuids:
        return "ambiguous", "GRUB search --fs-uuid 同样指向未知 UUID，请人工核对", None
    distinct_bad = {val.lower() for _, val in mismatches}
    if len(distinct_bad) != 1:
        return "ambiguous", "存在多个不同的未知 root=UUID，拒绝猜测", None

    new_lines = list(lines)
    for idx, bad_val in mismatches:
        pattern = re.compile(r"(?<!\S)root=UUID=" + re.escape(bad_val) + r"(?=\s|$)")
        replaced, count = pattern.subn("root=UUID=" + root_uuid, new_lines[idx], count=1)
        if count != 1:
            return "ambiguous", f"无法唯一定位第 {idx + 1} 行 root=UUID 参数", None
        new_lines[idx] = replaced

    result = "".join(new_lines).encode("utf-8")
    if result == raw or len(result) > _GRUB_MAX_BYTES:
        return "invalid_root", "修改结果异常，拒绝写入", None
    if _verify:
        post_status, _, _ = inspect_grub(result, mount_root, rows, root, _verify=False)
        if post_status != "clear":
            return "ambiguous", "复查仍存在未核实的 GRUB root=UUID 异常", None
    return "fix", f"将 {len(mismatches)} 处失效 root=UUID 恢复为 {root_uuid}", result


def plan_grub(data, mount_root, rows, root):
    """返回最小修复后的 grub.cfg 字节，不适用或有歧义时抛出 ValueError。"""
    status, detail, result = inspect_grub(data, mount_root, rows, root)
    if status != "fix" or result is None:
        raise ValueError(detail)
    return result


def digest(data):
    """计算字节内容的 SHA-256 十六进制摘要，用于备份命名与写前写后一致性核验。"""
    return hashlib.sha256(data).hexdigest()


def sync_directory(path):
    """对目录描述符执行 fsync，确保原子替换或新建备份的目录项在断电后可持久化。"""
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _snapshot(file, expected, previous=None):
    """在独占挂载内复核文件身份、元数据及有界内容，避免替换期间覆盖已发生的更改。"""
    info = file.lstat()

    def matches(current):
        return (stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                and current.st_size == len(expected) and os.path.samestat(info, current)
                and current.st_mtime_ns == info.st_mtime_ns and current.st_ctime_ns == info.st_ctime_ns
                and current.st_mode == info.st_mode and current.st_uid == info.st_uid
                and current.st_gid == info.st_gid)

    if not matches(info) or (previous is not None and not matches(previous)):
        raise ValueError("配置已变化，请重新检查")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(file, flags), "rb") as stream:
        if (not matches(os.fstat(stream.fileno())) or stream.read(len(expected) + 1) != expected
                or not matches(file.lstat())):
            raise ValueError("配置已变化，请重新检查")
    return info


def atomic(file, before, after):
    """同目录暂存并在提交前再次复核。调用方仍须独占目标并保留备份。"""
    info = _snapshot(file, before)
    fd, name = tempfile.mkstemp(dir=file.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(after)
            out.flush()
            os.fchown(out.fileno(), info.st_uid, info.st_gid)
            shutil.copystat(file, name)
            os.fsync(out.fileno())
            staged = os.fstat(out.fileno())
        _snapshot(Path(name), after, staged)
        _snapshot(file, before, info)
        os.replace(name, file)
        sync_directory(file.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def read_config(disk, root):
    """以只读禁回放方式临时挂载目标根分区并读取 /etc/fstab 原始字节。"""
    with mounted(disk, root) as path:
        return config(path).read_bytes()


def _case_append(path):
    """案例已在私有目录中。拒绝链接、特殊文件及校验后被替换的锁或审计文件。"""
    def check(info):
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (hasattr(os, "geteuid") and (info.st_uid != os.geteuid() or info.st_mode & 0o022))):
            raise ValueError("案例记录权限或类型异常")

    flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        original = path.lstat()
    except FileNotFoundError:
        original = None
        flags |= os.O_CREAT | os.O_EXCL
    else:
        check(original)
    fd = os.open(path, flags, 0o600)
    try:
        actual = os.fstat(fd)
        check(actual)
        if ((original is not None and not os.path.samestat(original, actual))
                or not os.path.samestat(path.lstat(), actual)):
            raise ValueError("案例记录已变化")
        stream = os.fdopen(fd, "a", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise
    return stream


def audit(directory, action, before, after, **details):
    """记录前后摘要和操作结果，报告生成失败时仍保留审计日志。"""
    with _case_append(directory / "audit.jsonl") as out:
        print(json.dumps(dict(time=time.time(), action=action, user=os.getenv("SUDO_UID", "0"),
                              before=digest(before), after=digest(after), **details)), file=out)
        out.flush()
        os.fsync(out.fileno())
    if not action.endswith("-begin"):
        from reports import export
        try:
            export(directory)
        except (OSError, ValueError):
            print("  记录已保存，报告稍后可重新生成。", file=sys.stderr)


def backup(directory, before, after):
    """按写入后摘要保存写入前原文件并 fsync 落盘；同名备份内容冲突时立即中止。"""
    path = directory / (digest(after) + ".bak")
    if path.exists():
        if private_file(path).read_bytes() != before:
            raise ValueError("备份内容冲突")
    else:
        with path.open("xb") as out:
            out.write(before)
            out.flush()
            os.fsync(out.fileno())
    sync_directory(directory)
    return path


def check_kernel(disk, candidate):
    """与直接修复共用同一项只读内核检查。"""
    from treatment import has_kernel
    with mounted(disk, candidate) as path:
        if not has_kernel(path):
            raise ValueError("所选分区缺少非空内核文件")


def check_efi(disk, candidate):
    """只读挂载 vfat EFI 分区并复用统一校验，核对 EFI 应用的 PE 头。"""
    from treatment import has_efi
    with mounted(disk, candidate) as path:
        if not has_efi(path):
            raise ValueError("所选 EFI 分区未找到可核对的 .efi 应用文件头")


def check_boot_media(disk, candidate):
    """按分区文件系统选择核验项：vfat 核查 .efi，ext4 核查 vmlinuz 内核。"""
    fs = candidate.get("fs") or "ext4"
    if fs == "vfat":
        return check_efi(disk, candidate)
    if fs == "ext4":
        return check_kernel(disk, candidate)
    raise ValueError("不支持的启动分区文件系统")


def candidate_rows(data, rows, root):
    """根据分区布局和已有挂载引用缩小候选集，最终选择仍需核对内核文件。"""
    options = []
    for row in rows:
        if row["uuid"]:
            try:
                plan(data, rows, root, row["uuid"])
            except ValueError:
                continue
            options.append(row)
    return options


def probe_case(disk, rows, root, report, options):
    """交互展示实验副本的内核、fstab 挂载引用及分区清单（全程只读）。"""
    print("\n  深入探测   /   实验副本")
    print("  [1] 启动分区与引导文件   [2] 挂载引用   [3] 分区清单   [0] 返回")
    key = input("  traveler > ").strip()
    print()
    if key == "1":
        # 已匹配的分区与当前修复候选都可只读核验，不要求存在独立 /boot。
        targets = {}
        for mount, fs in (("/boot", "ext4"), ("/boot/efi", "vfat")):
            refs = [r for r in report.evidence if r["mount"] == mount]
            if len(refs) != 1 or refs[0]["optional"]:
                continue
            matches = refs[0]["matches"]
            for row in rows:
                if row.get("fs") != fs or not _boot_candidate_safe(root, row):
                    continue
                if row in options or matches == [row["path"]]:
                    targets[row["path"]] = row
        if not targets:
            print("  未找到可唯一核对的启动分区。")
        for row in targets.values():
            label = "EFI 引导文件" if row["fs"] == "vfat" else "启动内核"
            try:
                check_boot_media(disk, row)
                print("  找到" + label, row["path"], row["uuid"])
            except (ValueError, OSError, subprocess.SubprocessError):
                print("  未能核实" + label, row["path"])
    elif key == "2":
        for item in report.evidence:
            print(f"  fstab L{item['line']}", repr(item["mount"]), repr(item["reference"]),
                  item["issue"] or item["matches"])
    elif key == "3":
        for row in rows:
            print(" ", row["path"], row["fs"] or "未知", repr(row["label"]), row["uuid"] or "—")


def repair_options(disk, rows, root, data):
    """收集唯一可安全核验的 /boot 或 /boot/efi 候选；多候选或缺少引导文件时不推荐自动写入。"""
    report = diagnose(data, rows, root)
    boot_risk = any(r["mount"] == "/boot" and r["status"] == "risk" for r in report.evidence)
    efi_risk = any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in report.evidence)
    if boot_risk and efi_risk:
        return [], None
    if boot_risk:
        candidates = candidate_rows(data, rows, root)
    elif efi_risk:
        candidates = efi_candidates(data, rows, root)
        if len(candidates) != 1:
            return [], None
    else:
        return [], None
    if len(candidates) == 1:
        try:
            check_boot_media(disk, candidates[0])
        except (ValueError, OSError, subprocess.SubprocessError):
            return [], None
        return candidates, candidates[0]
    return candidates, None


def execute_repair(request, directory, expected):
    """Both interfaces approve a plan before or inside run, then verify it here."""
    simple = getattr(request, "simple", False)
    run(request, directory, expected=expected)
    disk, rows, root = layout(directory)
    updated = read_config(disk, root)
    report = diagnose(updated, rows, root)
    if (disk, rows, root) != expected[:3] or report.status != "clear":
        raise ValueError("复诊未通过")
    # 按修复前的实际异常挂载点复核，避免有独立 /boot 时把 EFI 修复误判为 SeaBIOS 验证。
    before_report = diagnose(expected[3], expected[1], expected[2])
    boot_risk = any(r["mount"] == "/boot" and r["status"] == "risk" for r in before_report.evidence)
    efi_risk = any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in before_report.evidence)
    if efi_risk and not boot_risk:
        if efi_ref(report)["reference"].lower() != ("UUID=" + request.uuid).lower():
            raise ValueError("复诊与已选方案不一致")
        # 当前隔离启动仅覆盖 SeaBIOS /boot ext4，EFI 仅完成写入与回读复查。
        audit(directory, "verification-incomplete", updated, updated)
        return "配置已写入并回读复查通过；尚未进行 UEFI 启动验证。"
    if not boot_risk or efi_risk:
        raise ValueError("复诊与已选方案不一致")
    if boot_ref(report)["reference"] != "UUID=" + request.uuid:
        raise ValueError("复诊与已选方案不一致")
    print("  启动设置已修复，正在测试传统 BIOS 启动。" if simple else
          "  配置正常，正在测试传统 BIOS 启动…", flush=True)
    try:
        ok = boot(disk, request.uuid, quiet=simple)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        audit(directory, "verification-incomplete", updated, updated)
        return "暂时无法确认传统 BIOS 启动结果。未验证 UEFI 启动。"
    audit(directory, "verified" if ok else "boot-failed", updated, updated, firmware="bios")
    result = "传统 BIOS 测试系统已能正常启动。" if ok else "传统 BIOS 启动测试未通过。"
    return result + "未验证 UEFI 启动。"


def case_menu(args, directory):
    """已授权实验副本的交互菜单；每轮重算布局与配置，并校验来源 UUID/PARTUUID。"""
    if args.demo and directory.name != "demo":
        raise ValueError("故障注入仅限 demo")
    verification = None
    first_action = getattr(args, "entry", None)
    source_part = getattr(args, "source_partuuid", None)
    demo = args.demo
    while True:
        disk, rows, root = layout(directory)
        if not args.demo and args.source_uuid != root["uuid"]:
            raise ValueError("副本与所选系统的根 UUID 不一致，停止操作")
        if source_part and source_part.lower() != root["partuuid"].lower():
            raise ValueError("根分区身份不符，拒绝操作")
        before = read_config(disk, root)
        report = diagnose(before, rows, root)
        print("\n  实验副本", directory.name, "· 原盘不变")
        print("  初步诊断 ·", report.summary)
        for item in report.evidence:
            if item["issue"]:
                print(f"  fstab 第 {item['line']} 行", repr(item["mount"]),
                      repr(item["reference"]), item["issue"])
        options, recommended = repair_options(disk, rows, root, before)
        if options:
            target_mount = "/boot/efi" if any(r.get("fs") == "vfat" for r in options) else "/boot"
            print(f"  {target_mount} 异常，可能无法启动。")
            if recommended:
                media = "EFI 引导文件" if recommended.get("fs") == "vfat" else "内核"
                print(f"  推荐修正 {target_mount} 引用 · 唯一匹配且已找到{media}", recommended["path"])
            else:
                print("  多个分区可选，无法唯一推荐。请先探测。")
        elif report.status != "clear":
            boot_risk = any(r["mount"] == "/boot" and r["status"] == "risk" for r in report.evidence)
            efi_risk = any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in report.evidence)
            if efi_risk and not boot_risk:
                efi_cands = efi_candidates(before, rows, root)
                if len(efi_cands) > 1:
                    print("  发现多个 /boot/efi vfat 候选，存在歧义，已拒绝修复；请人工核对。")
                elif len(efi_cands) == 1:
                    print("  唯一 /boot/efi vfat 候选缺少有效 .efi 引导文件或无法读取，已锁定修复；请人工核对。")
                else:
                    print("  无符合条件的 /boot/efi 修复方案，请人工核对。")
            else:
                print("  无符合条件的修复方案，请人工核对。")
        elif not verification:
            print("  配置正常。按 4 测试传统 BIOS 启动。")
        if verification:
            print("  上次启动验证 ·", verification)
        print("  [1] 复查   [2] 详细检查   " +
              ("[3] 选择方案" if options else "[3] 修复锁定") + "   [4] 测试传统 BIOS 启动")
        if demo:
            print("  [5] 故障注入   ·   /boot 挂载失败")
        print("  [6] 保存快照   [7] 回滚快照")
        if first_action in ("5", "6", "7"):
            key, first_action = first_action, None
        else:
            key = input("  [0] 返回   [Q] 退出\n  traveler > ").strip().lower()
            print()
        if key in ("0", "q"):
            return 10 if key == "q" else 0
        request = argparse.Namespace(case=args.case, apply=True, verify=False, uuid=None,
                                     rollback=False, inject=False)
        try:
            if key in ("6", "7"):
                from snapshots import manage
                if key == "7":
                    verification = None
                manage(directory, root, key)
                continue
            if key == "2":
                probe_case(disk, rows, root, report, options)
                continue
            if key == "3" and options:
                target_mount = "/boot/efi" if any(r.get("fs") == "vfat" for r in options) else "/boot"
                for i, row in enumerate(options, 1):
                    print(f"  [{i}] 修正 {target_mount} 引用 →", row["path"], repr(row["label"]),
                          row["uuid"], "（推荐）" if row == recommended else "")
                print("  [0] 暂不修复")
                if target_mount == "/boot/efi":
                    print("  仅复查挂载配置，不验证 UEFI 启动。")
                else:
                    print("  写入后复查配置，再尝试隔离的传统 BIOS 启动。")
                index = input(f"  选择 {target_mount} 分区编号，回车取消 > ").strip()
                if index not in [str(i) for i in range(1, len(options) + 1)]:
                    continue
                request.uuid = options[int(index) - 1]["uuid"]
            elif key == "4":
                print("  正在测试传统 BIOS 启动…", flush=True)
                request.verify = True
            elif key == "5" and demo:
                if report.status != "clear" or not (directory / (digest(before) + ".bak")).exists():
                    print("  需要已修复且保留故障备份的 demo 副本。")
                    continue
                print("  将使 demo 的 /boot 无法挂载。只修改副本，可用 [3] 修复。")
                request.rollback = request.inject = True
            else:
                continue
            verification = None
            if request.uuid:
                verification = execute_repair(request, directory, (disk, rows, root, before))
                continue
            status = run(request, directory, expected=(disk, rows, root, before))
            if request.verify:
                verification = "传统 BIOS 未通过" if status else "传统 BIOS 通过，登录提示与 /boot 挂载匹配，未验证 UEFI"
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
            print("  操作未完成", repr(str(error)))
        print("  正在复查…")


def _show_copy_change(directory, candidate, *, rollback=False, simple=False):
    """在选择与确认之间展示即将写入的副本、挂载点和恢复边界。"""
    mount = "/boot/efi" if candidate["fs"] == "vfat" else "/boot"
    print("  实验副本", repr(directory.name))
    print("  只修改副本 /etc/fstab，原盘不变。")
    if rollback:
        print("  将恢复备份中的", mount, "引用，原故障会再次出现。")
    else:
        print("  挂载点", mount)
        if simple:
            print("  目标分区", repr(candidate["path"]))
        else:
            print("  新 UUID", candidate["uuid"])
        print("  写入前保留原配置备份。")
        if mount == "/boot/efi":
            print("  不改固件，不验证 UEFI 启动。")


def simple_case(directory):
    """用户模式下的副本简化修复流程：仅在存在唯一安全推荐时请求确认并执行复查。"""
    disk, rows, root = layout(directory)
    data = read_config(disk, root)
    report = diagnose(data, rows, root)
    if report.status == "clear":
        print("  本次检查   ·   启动设置未发现异常")
        return 0
    _, recommended = repair_options(disk, rows, root, data)
    if not recommended:
        print("  测试系统的启动设置可能有问题。暂时无法自动修复。")
        return 0
    print("  启动设置异常，测试系统可能无法启动。")
    _show_copy_change(directory, recommended, simple=True)
    print("  要修复这个副本吗？")
    print("  [1] 修复   [2] 不修复", flush=True)
    if input().strip() != "1":
        audit(directory, "repair-cancelled", data, data)
        print("  未做更改。")
        return 0
    request = argparse.Namespace(uuid=recommended["uuid"], rollback=False, verify=False,
                                 apply=True, case=directory.name, simple=True)
    try:
        print("  " + execute_repair(request, directory, (disk, rows, root, data)))
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        print("  未能确认修复成功。")
    return 0


def _verify_efi_rollback(directory, original, current, rows, root):
    """仅回退有完成记录且能从原文件逐字节重建的 EFI 修复，不开放 EFI 注入。"""
    candidates = efi_candidates(original, rows, root)
    if len(candidates) != 1:
        raise ValueError("EFI 候选不唯一或不可用，拒绝回滚")
    restored, candidate = plan_efi(original, rows, root, candidates[0]["uuid"])
    if restored != current:
        raise ValueError("备份或当前内容不符")
    _verify_repair_audit(directory, original, current)
    return candidate


def _verify_repair_audit(directory, original, current):
    """仅凭重建结果无法识别旧 UUID 被替换，须核对完成记录中的两份摘要。"""
    old_hash, new_hash = digest(original), digest(current)
    try:
        with private_file(directory / "audit.jsonl").open("rb") as stream:
            for line in stream:
                record = json.loads(line)
                if (isinstance(record, dict) and record.get("action") == "repair"
                        and record.get("before") == old_hash and record.get("after") == new_hash):
                    return
    except (FileNotFoundError, ValueError, RecursionError) as exc:
        raise ValueError("修复审计文件缺失或无效，拒绝回滚") from exc
    raise ValueError("未找到与备份和当前配置匹配的修复审计记录")


def run(args, directory, expected=None):
    """执行副本的验证、修复、回滚或注入。写入前二次复核设备 stat/布局，写后只读回读并审计。"""
    disk, rows, root = layout(directory)
    image = disk.stat()
    before = read_config(disk, root)
    report = diagnose(before, rows, root)
    if expected is not None and expected != (disk, rows, root, before):
        raise ValueError("副本内容已变化，需重新选择")
    if expected is None:
        print("实验副本", directory.name, "·", report.summary)
        for row in rows:
            if row["fs"]:
                print(row["path"], row["fs"], row["uuid"], repr(row["label"]))
        for item in report.evidence:
            print(item["line"], repr(item["mount"]), repr(item["reference"]),
                  item["issue"] or item["matches"])
    if args.verify:
        entry = boot_ref(report)
        if (report.status != "clear" and expected is None) or not entry["reference"].startswith("UUID="):
            raise ValueError("静态复核未通过或缺少启动 UUID")
        try:
            ok = boot(disk, entry["reference"][5:]) and report.status == "clear"
        except (RuntimeError, OSError, subprocess.SubprocessError, KeyboardInterrupt):
            audit(directory, "verification-incomplete", before, before)
            raise
        audit(directory, "verified" if ok else "boot-failed", before, before, firmware="bios")
        return 0 if ok else 1
    if args.rollback:
        backup_file = private_file(directory / (digest(before) + ".bak"))
        if backup_file.stat().st_size > 65536:
            raise ValueError("fstab 备份过大")
        after = backup_file.read_bytes()
        original = diagnose(after, rows, root)
        inject = getattr(args, "inject", False)
        if any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in original.evidence):
            if inject:
                raise ValueError("不支持注入 EFI 故障")
            candidate = _verify_efi_rollback(directory, after, before, rows, root)
        else:
            uid = boot_ref(report)["reference"].removeprefix("UUID=")
            restored, candidate = plan(after, rows, root, uid)
            if restored != before:
                raise ValueError("备份或当前内容不符")
            _verify_repair_audit(directory, after, before)
        action = "rollback"
        if inject:
            check_kernel(disk, candidate)
            action = "inject"
    elif args.uuid:
        boot_risk = any(r["mount"] == "/boot" and r["status"] == "risk" for r in report.evidence)
        efi_risk = any(r["mount"] == "/boot/efi" and r["status"] == "risk" for r in report.evidence)
        if efi_risk and not boot_risk:
            if len(efi_candidates(before, rows, root)) > 1:
                raise ValueError("存在多个 /boot/efi vfat 候选，无法唯一确认，拒绝写入")
            after, candidate = plan_efi(before, rows, root, args.uuid)
        else:
            after, candidate = plan(before, rows, root, args.uuid)
        check_boot_media(disk, candidate)
        action = "repair"
    else:
        return 0 if report.status == "clear" else 1
    simple = getattr(args, "simple", False)
    if simple and (expected is None or action != "repair" or not args.apply):
        raise ValueError("缺少修复确认")
    if not simple:
        _show_copy_change(directory, candidate, rollback=args.rollback)
        diff = difflib.unified_diff(before.decode().splitlines(), after.decode().splitlines(),
                                    "etc/fstab", "etc/fstab", lineterm="")
        for line in diff:
            print("".join(c if c.isprintable() or c == "\t" else "?" for c in line))
        if not args.apply:
            print("仅预览。加 --apply 后确认写入副本。")
            return 0
        if expected is not None:
            label = "注入故障" if action == "inject" else "修复"
            confirmed = input(f"  {args.case}   [1] 确认{label}   [0] 取消 > ").strip() == "1"
        else:
            confirmed = input("输入实验名确认写入副本 " + args.case + " > ") == args.case
        if not confirmed:
            audit(directory, action + "-cancelled", before, after)
            raise ValueError("取消写入")
    if not os.path.samestat(image, disk.stat()) or layout(directory) != (disk, rows, root):
        raise ValueError("分区已变化")
    if not args.rollback or action == "inject":
        saved = backup(directory, before, after)
        if not simple:
            print("备份", saved)
    audit(directory, action + "-begin", before, after)
    try:
        with mounted(disk, root, True) as path:
            atomic(config(path), before, after)
        if read_config(disk, root) != after:
            raise RuntimeError("写后回读不一致，请保留现场")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt):
        audit(directory, action + "-incomplete", before, after)
        raise
    audit(directory, action, before, after)
    if not simple:
        print("写后回读一致 ·", diagnose(after, rows, root).summary)
    return 0


def choose_case(source, part=None, injection=False):
    """枚举满足 root 私有权限与来源 UUID/PARTUUID 匹配的实验副本供用户选择。"""
    choices = []
    if CASES.is_dir():
        for item in sorted(CASES.iterdir()):
            try:
                if injection and item.name != "demo":
                    continue
                directory = case_path(item.name)
                size = private_file(directory / "disk.raw").stat().st_size
                root = private_file(directory / "root.uuid").read_text().strip()
                if root and (source is None or source == root):
                    if part and layout(directory)[2]["partuuid"].lower() != part.lower():
                        continue
                    choices.append((directory.name, root, size))
            except (ValueError, OSError, subprocess.SubprocessError):
                continue
    if not choices:
        print("  没有与所选系统匹配的副本。" if source else "  没有可用的实验副本。")
        return None
    print("\n  选择副本 · 原盘不变")
    for i, (name, _, size) in enumerate(choices, 1):
        print(f"  [{i}]  {name}   ·   {size / 1024**3:.1f} GiB")
    while True:
        key = input("  [0]  返回\n  traveler > ").strip()
        print()
        if key in ("", "0"):
            return None
        if key in {str(i) for i in range(1, len(choices) + 1)}:
            name, root, _ = choices[int(key) - 1]
            return name, root


def main(argv):
    """syst repair CLI 入口：校验互斥参数、必要时 sudo 提权并在独占挂载命名空间内执行。"""
    parser = argparse.ArgumentParser(prog="syst repair", description="诊断和修复受信实验副本")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--case", help="实验副本名")
    target.add_argument("--choose", action="store_true", help="编号选择已准备的实验副本")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--blind", action="store_true", help="仅根据当前副本诊断，配合 --apply 交互修复")
    action.add_argument("--simple", action="store_true", help=argparse.SUPPRESS)
    action.add_argument("--demo", action="store_true", help="专业模式 · 进入 demo 副本交互演示")
    action.add_argument("--source-uuid", help="核对来源根分区后进入副本交互")
    action.add_argument("--uuid", help="手动指定 /boot 或 /boot/efi 文件系统 UUID")
    action.add_argument("--rollback", action="store_true", help="恢复故障配置")
    action.add_argument("--verify", action="store_true", help="在带串口探针的实验副本上测试传统 BIOS 启动，不验证 UEFI")
    from remedies import INDEX
    parser.add_argument("--skill", choices=["repair." + k for k in INDEX], help="只检查指定的修复项")
    parser.add_argument("--apply", action="store_true", help="确认后写入副本")
    parser.add_argument("--source-partuuid", help=argparse.SUPPRESS)
    parser.add_argument("--entry", choices=["4", "5", "6", "7"], help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.skill and not args.blind:
        parser.error("--skill 仅用于 --blind")
    if (args.entry or args.source_partuuid) and not (args.choose and args.source_uuid and args.source_partuuid):
        parser.error("缺少所选系统的分区身份")
    if args.choose and (args.blind or args.demo or args.simple or args.uuid or args.rollback or args.verify or args.apply):
        parser.error("--choose 仅用于查看副本列表")
    if args.apply and not (args.blind or args.uuid or args.rollback):
        parser.error("--apply 需要 --blind、--uuid 或 --rollback")
    if sys.platform != "linux":
        parser.error("仅支持 Linux 实验环境")
    if os.geteuid():
        command = ["sudo", "--", "/usr/local/bin/syst", "repair", *argv]
        if args.simple:
            return subprocess.call(command, stderr=subprocess.DEVNULL)
        return subprocess.call(command)
    os.umask(0o077)
    if args.choose:
        choice = choose_case(args.source_uuid, args.source_partuuid, args.entry == "5")
        if not choice:
            return 0
        args.case, args.source_uuid = choice
    directory = case_path(args.case)
    with locked_case(directory):
        if args.blind:
            from treatment import on_copy
            on_copy(directory, *layout(directory), preview=not args.apply, selected=args.skill)
            return 0
        if args.simple:
            return simple_case(directory)
        if args.demo or args.source_uuid:
            return case_menu(args, directory)
        return run(args, directory)


@contextmanager
def locked_case(directory):
    """非阻塞地独占副本，并在私有挂载命名空间内操作，避免传播挂载变更。"""
    import fcntl
    import ctypes
    with _case_append(directory / ".case.lock") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("另一个会话正在使用此目标，请先退出该会话。") from exc
        if ctypes.CDLL(None).unshare(0x00020000):  # CLONE_NEWNS
            raise RuntimeError("无法隔离挂载空间")
        subprocess.run(["mount", "--make-rprivate", "/"], check=True)
        yield
