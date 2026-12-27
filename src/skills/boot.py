"""静态核对 GRUB 中的内核、初始内存盘及根分区引用。"""

import re

from boot_args import boot_args, root_reference
from .core import Finding, Skill


def inspect(facts):
    """仅检查可解析的字面路径。动态变量或不完整条目保留为未知，不能据此认定文件丢失。"""
    data = facts.get("artifacts")
    if not data:
        return Finding("unknown", facts.get("gap", "缺少启动文件"), [], "核对固件、独立启动分区和引导器")
    refs, problems, gaps = [], [], []
    for line, raw in enumerate(data["text"].splitlines(), 1):
        parts = boot_args(raw)
        if not parts or parts[0] not in ("linux", "linuxefi", "linux16", "initrd", "initrdefi", "initrd16"):
            continue
        kernel = parts[0].startswith("linux")
        if len(parts) < 2:
            gaps.append(line)
            continue
        # 内核路径后面是启动参数，initrd 后面则可能依次列出多个镜像。
        for arg in (parts[1:2] if kernel else parts[1:]):
            if arg.startswith("#"):
                break
            match = re.fullmatch(r"/(?:boot/)?([a-zA-Z0-9_+.-]+)", arg)
            if not match:
                gaps.append(line)
                continue
            name = match[1]
            ref = dict(line=line, kind="kernel" if kernel else "initrd", name=name,
                       bytes=data["files"].get(name))
            if not ref["bytes"]:
                problems.append(f"L{line} {name} 未见普通文件或文件为空")
            if kernel:
                root = root_reference(parts[2:], data["root"])
                if not root:
                    gaps.append(line)
                else:
                    ref["root_match"] = root["match"]
                    if not ref["root_match"]:
                        problems.append(f"L{line} root 引用与目标根分区不同")
            refs.append(ref)
        if len(refs) >= 64:
            gaps.append(line)
            break
    evidence = [dict(source=data["source"], config=data["config"], entries=refs, unresolved=gaps)]
    if problems:
        return Finding("risk", "、".join(problems[:3]), evidence, "核对实际默认项、符号链接和多系统条目")
    if gaps or {r["kind"] for r in refs} != {"kernel", "initrd"}:
        return Finding("unknown", "启动引用仅部分可核对", evidence, "核对动态变量、BLS 条目及根设备")
    return Finding("clear", f"{data['source']} · {len(refs)} 条内核及 initrd 引用匹配",
                   evidence, "文件存在不保证可启动，需独立启动验证")


BOOT = Skill("boot.grub", "引导引用", ("offline_boot",), ("GRUB", "boot directory", "lsblk"), inspect)
