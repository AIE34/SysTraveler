"""将当前所选系统的维护操作与独立副本管理分开，避免跨目标写入。"""
import os
import subprocess
import sys
from datetime import datetime

import installer
import migrate
import reports
from repair import CASES, private_file, case_path, locked_case, layout


def choices(folder, marker):
    """仅列出名称、目录和标识文件均通过检查的副本或迁移包。"""
    if not folder.exists():
        return []
    migrate.check_dir(folder)
    options = []
    for child in sorted(folder.iterdir()):
        try:
            name = migrate.safe_name(child.name)
            migrate.check_dir(child)
            private_file(child / marker)
            options.append((name, name))
        except (ValueError, OSError):
            continue
    return options


def source(select):
    menu = [("模拟工作区", ["--simulation"]), ("已登记的测试盘", ["--lab"])]
    menu += [("副本 · " + label, ["--case", name]) for label, name in choices(CASES, "disk.raw")]
    return select("选择来源", menu)


def run(select, action, token=None):
    if action in ("export", "report"):
        if token:
            import labdisk
            from maintenance import inspect
            inspect(labdisk.registration(), token)
            origin = ["--lab"]
        else:
            origin = source(select)
        if not origin:
            return
        if action == "report":
            return reports.main(origin)
        name = datetime.now().strftime("transfer-%Y%m%d-%H%M%S")
        return migrate.main(["export", name, *origin])
    if action in ("verify", "restore"):
        bundle = select("选择迁移包", choices(migrate.STORE, "index.json"))
        if not bundle:
            return
        if action == "verify":
            return migrate.main(["verify", bundle])
        case = select("恢复到独立副本", choices(CASES, "disk.raw"))
        if case:
            return migrate.main(["restore", bundle, "--case", case])
    if action == "boot":
        from guest import sample
        case = select("试启动独立副本", choices(CASES, "disk.raw"))
        if case:
            folder = case_path(case)
            with locked_case(folder):
                disk, _, root = layout(folder)
                return sample(disk, root)
    if action == "check":
        return installer.main(["--check"])
    if action == "install":
        name = input("  新副本名称（回车返回）> ").strip()
        if name:
            return installer.main(["--case", migrate.safe_name(name)])


def main(select, section="all", token=None):
    """按入口保留选盘令牌，提权后仍须在维护流程内重新核实目标。"""
    if section not in ("all", "transfer", "install", "report") or (
            (section != "all") != bool(token)):
        raise ValueError("请重新选择系统")
    if sys.platform != "linux":
        raise ValueError("请在 Linux 救援机运行")
    if os.geteuid():
        args = [section] if section != "all" else []
        if token:
            args.append(token)
        return subprocess.call(["sudo", "--", "/usr/local/bin/syst", "copies", *args])
    os.umask(0o077)
    if section in ("transfer", "install"):
        from maintenance import selected
        return selected(select, section, token)
    transfer = [("导出数据", "export"), ("导入到独立副本", "restore"), ("校验迁移包", "verify")]
    install = [("检查安装镜像", "check"), ("新建系统副本", "install"),
               ("试启动独立副本", "boot")]
    menu = [("查看救援报告", "report"), *transfer, *install]
    while True:
        action = "report" if section == "report" else select("资料与独立副本", menu)
        if not action:
            return 0
        try:
            run(select, action, token)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print("  未完成 ·", str(exc) if str(exc).isprintable() else ascii(exc))
            if section == "report":
                return 1
        if section == "report":
            return 0
