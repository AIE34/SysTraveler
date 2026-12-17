"""SysTraveler terminal and JSON front ends."""
import argparse
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
import unicodedata

from host import sense, windows_graphics
from storage import recheck
from service import ACTIONS, client_devices, control, serve
from targets import extras, path_row

VERSION = "1.1.0"
COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb"


def clean(value):
    return "".join(c if unicodedata.category(c)[0] != "C" else "?" for c in str(value))


def paint(value, color="36"):
    value = clean(value)
    return f"\033[1;{color}m{value}\033[0m" if COLOR else value


def gib(value):
    if not value:
        return "—"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if value < 1024 or unit == "PiB":
            return f"{value:.1f} {unit}"
        value /= 1024


def heading(title):
    print("\n" + paint("  SYS / TRAVELER  ", "36"), paint("  系统旅人   v" + VERSION),
          paint("   READ ONLY", "32"))
    print(paint("  ──  " + title + "  " + "─" * 37, "34"))


def field(key, value):
    print("  " + paint(key) + "   " + clean(value or "未知"))


def show_host(host):
    heading("01  主机感知")
    field("系统", (host["os"] or {}).get("name"))
    field("内核", host["kernel"] + "  /  " + host["architecture"])
    field("主板", host["board"])
    field("机型", host["product"])
    field("固件", host["firmware"])
    field("核心", f"{host['cpu']}  ·  {host['threads']} 逻辑核")
    field("指令", " / ".join(host["features"]) or "未检测到 AVX 系列")
    mem = host["memory"]
    field("内存", gib(mem.get("MemAvailable")) + " 可用  /  " + gib(mem.get("MemTotal")) + " 总计")
    for gpu in host["gpu"]:
        name = gpu["name"] or f"{gpu['vendor']} {gpu['device']}"
        field("显卡", f"{name}  ·  {gpu['driver'] or '未绑定驱动'}")
    if any(gpu["vendor"] == "VMware" for gpu in host["gpu"]):
        field("范围", "仅列出客机可见设备，虚拟显示驱动不能证明 CUDA 可用")
    if not host["gpu"]:
        field("显卡", "未发现 PCI 显示设备")
    net = host["network"]
    field("网卡", ", ".join(net["up"]) or "没有活动接口")
    field("路由", ", ".join(net["default_routes"]) or "未发现默认路由")
    field("联网", "未主动访问外网")
    if "tls" in net:
        field("连通", net["tls"])


def scan(search=None):
    devices = client_devices()
    files, notes = extras(devices, search)
    for n, row in enumerate(devices + files, 1):
        row["number"] = n
    return {"devices": devices, "locations": files, "notes": notes}


def system_label(system):
    return (system["os"] or {}).get("name") or "OS 未知"


def show_disks(report):
    heading("02  目标系统定位")
    rows = report["devices"] + report["locations"]
    previous = None
    for row in rows:
        group = "块设备" if "device" in row else {
            "root": "系统目录", "vm": "虚拟机配置", "image": "虚拟磁盘文件（含快照，非系统数量）"
        }[row["type"]]
        if group != previous:
            print("\n  " + paint(group))
            previous = group
        color = "32" if row["selectable"] else ("33" if row["protected"] else "37")
        if row.get("systems"):
            current = row["disk_role"] == "current"
            badge = paint("[" + row["status"] + "]", "33" if current else "32")
            names = " / ".join(system_label(s) for s in row["systems"])
            print(f"\n  [{row['number']}]", badge, paint(names, "33" if current else "32"),
                  clean(row["path"]), gib(row["size"]))
            continue
        if row.get("type") == "root":
            badge = paint("[当前系统卷 · 保护]" if row["protected"] else "[系统目录]",
                          "33" if row["protected"] else "32")
            print(f"  [{row['number']}]", badge, paint(row["name"], color), clean(row["path"]))
            continue
        if "device" in row:
            indent = "  " * row["depth"]
            branch = "↳ " if row["depth"] else ""
            print("  " + indent + paint(f"[{row['number']}]", color),
                  branch + clean(row["path"]), gib(row["size"]), clean(row["fs"]),
                  clean(" ".join(row["mounts"])), paint(row["status"], color),
                  clean((row["os"] or {}).get("name", "")))
            continue
        branch = "  " * row.get("depth", 0) + ("↳ " if row.get("depth") else "")
        label = row.get("fs") or row.get("model") or ""
        print("  " + paint(f"[{row['number']}]", color), branch + paint(row["path"], color),
              gib(row["size"]), clean(label), clean(" ".join(row.get("mounts", []))))
        print("      " + "  " * row.get("depth", 0) + paint(row["status"], color),
              clean(row.get("name") or (row["os"] or {}).get("name", "")))
    for note in report["notes"]:
        print(paint("  " + note, "33"))
    if not any(r["selectable"] for r in rows):
        print("\n  暂无可确认的系统或虚拟机。编号仍可查看详情。")
    if os.name != "nt":
        print("  只扫描本机可见设备和目录。虚拟机内看不到未映射的宿主盘。")
    return rows


def show_target(row):
    heading("03  目标详情")
    field("状态", row["status"])
    field("路径", row["path"])
    if "device" not in row:
        field("名称", row["name"])
        field("类型", row["type"])
    else:
        field("设备", row["disk"] + "  /  " + row["type"] + "  /  " + gib(row["size"]))
        field("挂载", ", ".join(row["mounts"]) or "未挂载")
        field("标识", "UUID=" + (row["uuid"] or "—") + "  PARTUUID=" + (row["partuuid"] or "—"))
        for system in row.get("systems", []):
            field("系统", system_label(system) + "  ·  " + system["root"])
        if row["os"] and not row.get("systems"):
            field("系统", row["os"]["name"])
        if row.get("disk_role") == "target" and not row["selectable"]:
            field("选择", "请输入对应根分区的编号或路径")
    if row["selectable"]:
        field("启动", "未知 · 仅定位，不执行修复")


def choose(value, report):
    value = value.strip().strip('"')
    if not value:
        raise ValueError("请输入编号或路径")
    rows = report["devices"] + report["locations"]
    found = [r for r in rows if value in (str(r["number"]), r["path"])]
    if len(found) == 1:
        return found[0]
    if value.isdecimal() or found:
        raise ValueError("编号或设备不明确，请刷新后重选")
    path = str(Path(value).expanduser().resolve(strict=True))
    if path.startswith("/dev/"):
        found = [r for r in report["devices"] if r["path"] == path]
        if len(found) != 1:
            raise ValueError("设备不在当前清单中")
        return found[0]
    return path_row(path, report["devices"])


def confirm(row):
    if not row["selectable"]:
        raise ValueError(row["status"])
    devices = client_devices()
    if "device" in row:
        return recheck(row, devices)
    current = path_row(row["path"], devices)
    if current != {k: v for k, v in row.items() if k != "number"}:
        raise ValueError("目标文件或目录发生变化，请重新选择")
    return current


def show_host_page(info):
    if os.name == "nt":
        heading("01  Windows 宿主机")
        field("系统", info["os"]["name"])
        field("架构", info["architecture"])
        field("核心", f"{info['threads']} 逻辑核")
        for gpu in info["gpu"]:
            field("显示", f"{gpu['name']}  ·  {gpu['driver'] or '驱动未知'}")
        if not info["gpu"]:
            field("显示", info.get("gpu_error", "未发现显示适配器"))
    else:
        show_host(info)


def local_host():
    if os.name == "nt":
        info = {"os": {"id": "windows", "name": platform.platform()},
                "architecture": platform.machine(), "threads": os.cpu_count(), "gpu": []}
        try:
            info["gpu"] = windows_graphics()
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            info["gpu_error"] = "Windows 显示适配器查询失败"
        return info
    return sense()


def interactive(search):
    while True:
        show_host_page(local_host())
        report = scan(search)
        show_disks(report)
        while True:
            print("\n  [编号] 详情 / 选择   [M] 手选路径   [S] 搜索目录   [R] 刷新   [Q] 退出")
            key = input("  traveler > ").strip()
            if key.lower() == "q":
                return 0
            if key.lower() == "r":
                break
            if key.lower() == "s":
                directory = input("  搜索目录（留空恢复默认）› ").strip().strip('"')
                search = [directory] if directory else None
                break
            if key.lower() == "m":
                key = input("  设备 / 系统根目录 / 虚拟机配置 / 镜像文件 > ").strip()
                if not key:
                    continue
            try:
                row = choose(key, report)
                show_target(row)
                if not row["selectable"]:
                    continue
                if input("  确认定位此目标？[y/N] ").strip().lower() != "y":
                    continue
                current = confirm(row)
            except (OSError, ValueError, RuntimeError) as exc:
                print(paint("  " + str(exc), "33"))
                continue
            print(paint("  已定位 " + current["path"] + " · " + current["status"], "32"))
            return 0


def main():
    parser = argparse.ArgumentParser(prog="syst", description="只读主机感知与系统定位")
    parser.add_argument("--version", action="version", version="SysTraveler " + VERSION)
    parser.add_argument("page", nargs="?", choices=["host", "scan", "all", *ACTIONS], help="主机 / 目标 / 全部 / 服务管理")
    parser.add_argument("--json", action="store_true", help="输出 JSON，不进入交互界面")
    parser.add_argument("--check-tls", metavar="HOST", help="显式测试指定主机的 TLS 443 连通性")
    parser.add_argument("--search", metavar="DIR", action="append", help="指定虚拟机搜索目录，可重复")
    parser.add_argument("--target", metavar="PATH", help="直接定位系统根目录、设备或虚拟机文件")
    parser.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.serve:
        return serve()
    if args.page in ACTIONS:
        if args.search or args.target or args.json or args.check_tls:
            parser.error("服务管理命令不接受扫描选项")
        return control(args.page)
    if args.check_tls and (args.page != "host" or os.name == "nt"):
        parser.error("--check-tls 仅用于 Linux host 页面")
    if args.page == "host" and (args.target or args.search):
        parser.error("host 不接受目标参数")
    if not args.page and not args.json and not args.target and sys.stdin.isatty():
        return interactive(args.search)
    result = {"version": VERSION, "read_only": True}
    if args.target:
        if args.target.isdecimal():
            parser.error("--target 需要路径，编号仅在本次交互有效")
        report = scan([])
        result["target"] = confirm(choose(args.target, report))
    else:
        if args.page != "scan":
            result["host"] = local_host()
            if args.check_tls:
                from host import check_tls
                result["host"]["network"]["tls"] = check_tls(args.check_tls)
        if args.page != "host":
            result.update(scan(args.search))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if "host" in result:
            show_host_page(result["host"])
        if "devices" in result:
            show_disks(result)
        if "target" in result:
            show_target(result["target"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\n已退出。")
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("操作失败：" + clean(error), file=sys.stderr)
        sys.exit(1)
