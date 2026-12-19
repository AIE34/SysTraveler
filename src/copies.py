"""Local professional menu. Only explicit, named copies can be replaced."""
import os
import subprocess
import sys
from datetime import datetime

import installer
import migrate
import reports
from repair import CASES, private_file, case_path, locked_case, layout


def choices(folder, marker):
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


def run(select, action):
    if action in ("export", "report"):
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
        from simulation import sample
        case = select("试启动独立副本", choices(CASES, "disk.raw"))
        if case:
            folder = case_path(case)
            with locked_case(folder):
                disk, _, _ = layout(folder)
                return sample(disk=disk)
    if action == "check":
        return installer.main(["--check"])
    if action == "install":
        name = input("  新副本名称（回车返回）> ").strip()
        if name:
            return installer.main(["--case", migrate.safe_name(name)])
    if action == "replace":
        case = select("重装独立副本 · 保留旧盘", choices(CASES, "disk.raw"))
        if case:
            return installer.main(["--case", case, "--replace"])


def main(select):
    if sys.platform != "linux":
        raise ValueError("请在 Linux 救援机运行")
    if os.geteuid():
        return subprocess.call(["sudo", "--", "/usr/local/bin/syst", "copies"])
    os.umask(0o077)
    while True:
        action = select("资料与独立副本", [
            ("查看救援报告", "report"), ("导出资料", "export"),
            ("校验迁移包", "verify"), ("恢复到副本", "restore"),
            ("检查安装镜像", "check"), ("新建系统副本", "install"),
            ("重装独立副本", "replace"), ("试启动独立副本", "boot")])
        if not action:
            return 0
        try:
            run(select, action)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print("  未完成 ·", str(exc) if str(exc).isprintable() else ascii(exc))
