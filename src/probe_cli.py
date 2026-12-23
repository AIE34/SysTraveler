"""手动查看或运行已注册的只读补查；不接入联合诊断或服务端提权。"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from kb.model import probe_links
from skills import REGISTRY


def main(argv):
    parser = argparse.ArgumentParser(prog="syst probes", description="查看卡片关联，或显式运行一项只读探针")
    parser.add_argument("probe", nargs="?", help="只读探针编号；省略时查看目录")
    parser.add_argument("--run", action="store_true", help="手动运行指定探针；默认只查看资料")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--root", type=Path, help="已可读的离线 Linux 根目录，不挂载设备")
    target.add_argument("--local-static", action="store_true", help="只读检查当前 Linux 根目录内的静态文件")
    target.add_argument("--simulation-report", type=Path, help="读取已保存的模拟证据 JSON，不启动虚拟机")
    params = parser.add_mutually_exclusive_group()
    params.add_argument("--unit", help="需要单元名的探针参数")
    params.add_argument("--pid", type=int, help="需要进程号的本机探针参数")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    catalog = probe_links()
    if args.probe is not None and args.probe not in catalog:
        parser.error("没有这个只读探针")
    values = {k: getattr(args, k) for k in ("unit", "pid") if getattr(args, k) is not None}
    if not args.run:
        if values or args.root is not None or args.local_static or args.simulation_report is not None:
            parser.error("目标和参数只用于 --run")
        options = [catalog[args.probe]] if args.probe else list(catalog.values())
        if args.json:
            print(json.dumps(options, ensure_ascii=False, indent=2))
        else:
            for item in options:
                print(f"{item['id']} · {item['name']} · {' / '.join(item['modes'])}")
                print(f"  {item['purpose']}")
                if item["parameters"]:
                    print("  必需参数：" + "、".join("--" + p for p in item["parameters"]))
                if args.probe:
                    print("  关联卡片：" + ("、".join(item["cards"]) or "无"))
                else:
                    print(f"  关联卡片：{len(item['cards'])} 张")
        return 0
    if not args.probe:
        parser.error("--run 需要指定探针编号")
    item = catalog[args.probe]
    mode = ("offline" if args.root is not None else "local_static" if args.local_static else
            "simulation" if args.simulation_report is not None else "host")
    if mode not in item["modes"] or values.keys() != set(item["parameters"]):
        parser.error("探针不适用于该目标或参数不完整，请先查看探针目录")
    try:
        context = None
        if mode in ("offline", "local_static"):
            from offline import directory_text
            from skills.probe_ops import StaticTarget
            from targets import path_row
            from unitfiles import static_unit

            if mode == "offline":
                row = path_row(args.root, [])
                if not row["selectable"] or row["type"] != "root" or row["os"]["id"] == "windows":
                    raise ValueError("需要已确认的离线 Linux 根目录")
                root = Path(row["path"])
            else:
                if sys.platform != "linux":
                    parser.error("本机静态探针仅支持 Linux")
                row, root = None, Path("/")

            # 手工目录入口没有块设备清单；不能据此判定缺盘或 UUID 失配。
            def read(name):
                if row is not None and path_row(root, []) != row:
                    raise ValueError("目标身份已变化，请重新选择")
                return directory_text(root, name)

            reader = (lambda unit: static_unit(unit, read, [])) if args.probe == "probe.offline_unit" else read
            context = StaticTarget(reader, mode=mode, target=str(root))
        elif mode == "simulation":
            from skills.probe_ops import SimulationTarget

            path = args.simulation_report
            if path.is_symlink() or not path.is_file():
                raise ValueError("需要普通模拟报告文件")
            with path.open("rb") as stream:
                data = stream.read(1048577)
            if len(data) > 1048576:
                raise ValueError("模拟报告超过 1 MiB")
            context = SimulationTarget(json.loads(data))
        elif sys.platform != "linux":
            parser.error("本机探针仅支持 Linux")
        result = REGISTRY.invoke(args.probe, mode, context=context, **values)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"只读补查未完成：{exc}\n")
    print(json.dumps(dict(probe=args.probe, mode=mode, result=result), ensure_ascii=False, indent=2))
    return 0
