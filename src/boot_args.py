"""共享只读启动参数解析。仅比较唯一静态根标识，不解释脚本。"""


def boot_args(line):
    """仅接受完整包裹单个参数的引号。不展开变量或执行脚本。"""
    args = []
    for token in line.split():
        if token.startswith("#"):
            break
        if len(token) >= 2 and token[0] in ("'", '"') and token[-1] == token[0]:
            token = token[1:-1]
        args.append(token)
    return args


def root_reference(args, root_info):
    """只比较唯一、可核实的静态根标识。None 表示未提供，空字典表示无法核实。"""
    refs = [arg[5:] for arg in args if arg.startswith("root=")]
    # 不执行变量替换、续行或脚本。复杂引号、转义及参数拼接可能隐藏第二个 root。
    if "--" in args or any(any(c in arg for c in '\'"\\;$`') or not arg.isprintable() for arg in args):
        return {}
    if not refs:
        return None
    if len(refs) != 1:
        return {}
    key, _, value = refs[0].partition("=")
    if key not in ("UUID", "PARTUUID", "LABEL", "PARTLABEL") or not value:
        return {}
    if key == "PARTUUID" and "/" in value:
        return {}
    expected = (root_info or {}).get(key.lower())
    if not expected:
        return {}
    same = expected.lower() == value.lower() if key.endswith("UUID") else expected == value
    return {"match": same, "reference": refs[0], "expected": f"{key}={expected}"}
