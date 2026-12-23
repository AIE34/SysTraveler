"""syst 的命令行、交互菜单和 JSON 输出共用同一套目标识别与诊断入口。"""
import argparse
import json
import os
import platform
import shutil
from pathlib import Path
import subprocess
import sys
import unicodedata

# 延迟导入时 zipimport 会重新打开程序包。通过文件描述符保留旧版本，
# 避免升级替换路径后，同一任务混用两个版本的模块。
_archive = getattr(globals().get("__loader__"), "archive", None)
if (sys.platform == "linux" and _archive and sys.path[0] == _archive
        and os.path.isdir("/proc/self/fd")):
    _running_package = open(_archive, "rb")
    sys.path[0] = f"/proc/self/fd/{_running_package.fileno()}"

from host import sense, windows_graphics
from observe import INTERVAL, WINDOW, RollingSampler
from check import check
from skills import REGISTRY
from storage import EXT, recheck
from service import ACTIONS, client_devices, control, serve
from targets import extras, path_row

import profiles

VERSION = "2.2.1"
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
          paint("   默认只读", "32"))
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
    """只给本轮扫描结果编号，后续操作还需重新确认设备身份。"""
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
            if row.get("install_candidate"):
                print(f"  [{row['number']}]", paint("[待验空盘]", "36"), clean(row["path"]),
                      gib(row["size"]), clean(row["model"]), "· 选择后检查")
                continue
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
    if not any(r["selectable"] or is_current(r) or r.get("install_candidate") for r in rows):
        print("\n  未找到可用系统。")
    if os.name != "nt":
        print("  仅显示本机可见的设备。")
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
        if len(row.get("systems", [])) > 1:
            field("选择", "请选择系统分区")
    if row["selectable"]:
        field("启动", "未检查")


def choose(value, report):
    """在当前清单中解析编号或路径。设备路径不能绕过清单检查。"""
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


def live(duration, interval, machine=False):
    from observe import observe
    if not machine:
        heading("当前运行系统 · " + platform.node())
        print(f"  观察 {duration} 秒，每 {interval} 秒采样，不代表离线目标。", flush=True)

    def progress(r):
        print(f"  {r['time'][11:19]}   CPU {r['cpu_pct']:5.1f}%   内存 {r['memory_pct']:5.1f}%"
              f"   可用 {r['available_mib']:.0f} MiB", flush=True)

    from knowledge import enrich
    result = observe(duration, interval, None if machine else progress)
    if sys.platform == "linux":
        result["check"] = check()
    result = enrich(result)
    if machine:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        show_summary(result)
        show_knowledge(result["knowledge"], False)


def show_findings(result):
    labels = {"clear": "已核对", "clue": "线索", "risk": "风险", "unknown": "证据不足"}
    for finding in result.get("skills", []):
        field(finding["name"], labels[finding["status"]] + " · " + finding["summary"])
        if finding["next_check"]:
            field("下一步", finding["next_check"])


def show_summary(result):
    print("  指标                 最低      平均      最高    首末差")
    for name, stats in result["summary"].items():
        print(f"  {name:<17} {stats['min']:9.2f} {stats['mean']:9.2f}"
              f" {stats['max']:9.2f} {stats['delta']:+9.2f}")
    for signal in result["signals"]:
        field(signal["kind"], f"{signal['metric']} ≥ {signal['threshold_pct']}% · 最长约 {signal['longest_s']} 秒")
    show_findings(result)
    if "check" in result:
        show_check(result["check"])


def show_check(report):
    field("本机初筛", report["checked"])
    labels = {"rx_errors": "网卡接收错误增加", "tx_errors": "网卡发送错误增加",
              "deleted_open": "有进程仍持有已删除文件", "zombies": "多个僵尸进程",
              "fd_global": "系统文件表接近上限", "swap_churn": "双向换页频繁",
              "steal": "虚拟机处理器等待偏高", "dhcp_timeout": "动态地址分配超时",
              "mtu_path": "网络路径报文过大", "vermagic": "内核模块版本线索"}
    for extra in report.get("extra_checks", []):
        field("补充线索", labels.get(extra["code"], "请核对详情"))
    show_findings(report)
    for error in sorted(set(report["gaps"].values())):
        keys = [k for k, value in report["gaps"].items() if value == error]
        field("采集缺口", ", ".join(keys) + " · " + error)


def read_offline(row, unit=None):
    from offline import assess
    if unit is not None:
        from unitfiles import validate
        validate(unit)
    return client_devices(row, unit=unit) if "device" in row else assess(row, [], unit)


def show_overview(knowledge, brief=False):
    summary = knowledge.get("overview")
    if not summary:
        field("证据汇总", "本轮未能生成汇总")
        return
    counts = summary["counts"]
    field("证据汇总", f"风险 {counts.get('risk', 0)} · 线索 {counts.get('clue', 0)} · 缺口 {len(summary['gaps'])}")
    for item in summary["hypotheses"][:2 if brief else None]:
        field("待核实关联", item["hypothesis"])
        if not brief:
            field("依据", item["scope"] + " · " + " + ".join(item["refs"]))
            field("补查", item["next_check"])
    if brief:
        return
    labels = {"threads":"逻辑处理器", "ram_bytes":"内存字节数", "gpu_count":"显示设备数",
              "active_interfaces":"活动网卡", "kernel":"内核", "firmware":"固件",
              "cpu_pct":"CPU 占用 %", "memory_pct":"内存占用 %", "iowait_pct":"I/O 等待 %",
              "steal_pct":"虚拟 CPU 等待 %", "load1":"一分钟负载", "available_mib":"可用内存 MiB",
              "failed_units":"失败单元", "inode_pct":"inode 占用 %", "used_pct":"分区占用 %",
              "free_blocks_pct":"可用块 %", "free_inodes_pct":"可用 inode %"}
    for name, value in summary["hardware"].items():
        field(labels.get(name, name), str(value))
    stats = {"snapshot":"快照", "latest":"最新", "peak":"峰值", "samples":"样本数",
             "max_partition":"分区最大值", "count":"数量"}
    for name, values in summary["metrics"].items():
        field(labels.get(name, name), "  ".join(f"{stats.get(k,k)} {v}" for k, v in values.items()))
    for item in summary["conflicts"]:
        field("注意", item["note"] + " · " + " / ".join(item["refs"]))
    from evidence import SIGNALS
    codes = {v:k for k,v in SIGNALS.items()}
    codes.update({"space":"空间不足", "inode":"文件数量接近上限", "cpu":"CPU 偏高",
                  "memory":"内存偏高", "missing":"分区引用无匹配", "host.units":"服务失败",
                  "identity":"分区标识冲突", "logs":"日志轮转异常", "iowait":"读写等待偏高"})
    scopes = {"check":"本机", "local_static":"本机配置", "live":"采样", "history":"历史",
              "offline":"离线", "simulation":"模拟"}
    for events, label in ((summary["timeline"], "观测时间线 · UTC"), (summary["undated"], "时间不完整")):
        if events:
            print("  " + label)
        for e in events[-20:]:
            signal = "、".join(codes.get(k,k) for k in e["codes"]) or e["source"]
            field(e["at"] or "未排序", scopes.get(e["scope"], e["scope"]) + " · " + signal + " · " + e["ref"])
        if len(events) > 20:
            field("省略", f"另有 {len(events)-20} 条，完整记录见 JSON")


def show_hints(option):
    from kb.model import hint_lines
    for label, text in hint_lines(option):
        field(label, text)


def show_options(result, brief=False, *, hints=False):
    if result.get("library_error"):
        field("个人卡片", "读取失败，当前仅显示内置卡")
    if result.get("backend") == "bm25-fallback":
        field("检索", "在线向量不可用，已使用本地全文检索")
    elif result.get("backend", "").startswith("bm25+"):
        field("检索", "在线向量 + 本地全文")
    for i, option in enumerate(result.get("options", [])[:2 if brief else 5], 1):
        field(f"候选 {i}", option["title"] + " · 置信度 " + option["confidence"])
        if not brief:
            field("排除条件", option["counter"])
            field("下一步", option["check"])
            if hints:
                show_hints(option)
            field("案例", option["id"] + "  " + " ".join(option["refs"][:4]))
            if option.get("source", "").startswith("https://"):
                field("参考", option["source"])


def show_knowledge(knowledge, brief):
    show_overview(knowledge, True)
    if knowledge["status"] == "no_match":
        field("故障候选", "暂无匹配证据")
    if knowledge["status"] == "unavailable":
        field("本地案例", "检索不可用，已保留原始诊断")
    for case in knowledge["cases"][:1 if brief else None]:
        lines = "、".join(map(str, case["lines"]))
        field("可能原因", " 或 ".join(case["causes"]))
        field("建议核对", case["check"])
        if not brief:
            field("依据", "fstab.references" + (" 第 " + lines + " 行" if lines else ""))
            field("本地案例", case["case"])
            for event in case["history"]:
                field("历史线索", event["signal"] + " · " + event["check"])
    show_options(knowledge, brief)


def offline_report(result, machine=False, brief=False, baseline=False, online=None):
    if not baseline and "knowledge" not in result:
        from knowledge import enrich
        result = enrich(result, online)
    if machine:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    current = result["mode"] == "local_static"
    heading(("当前系统 · 静态证据 · " if current else "离线证据 · ") + result["os"])
    field("目标", result["target"])
    if brief:
        initial(result, False)
        if not baseline:
            show_knowledge(result["knowledge"], True)
        return
    field("检查时间", result["checked"])
    field("判断", result["assessment"])
    field("范围", "只读当前系统配置和日志，不读取裸设备" if current else
          "启动能力未知，无法读取离线系统的实时 CPU 和内存")
    for key, value in result["filesystem"].items():
        field(key, str(value))
    show_findings(result)
    if not baseline:
        show_knowledge(result["knowledge"], False)
    for check in result["mount_checks"]:
        label = "未核验" if check.get("status") == "unknown" else "未匹配"
        field(f"fstab L{check['line']}", f"{check['mount']}  {check.get('reference', '')} → "
              + (", ".join(check["matches"]) or label))
    field("已读", ", ".join(result["sources"]) or "无可读文本")
    for risk in result["risks"]:
        field("风险", risk)
    for item in result["history"]:
        field("历史", f"{item['signal']} {item['device']} · {item['source']} ×{item['count']} · {item['last']}")
    for gap in result["gaps"]:
        field("缺口", gap)


def show_diagnosis(report):
    heading("本机专项诊断 · " + report["checked"])
    for key, gap in report["gaps"].items():
        field("缺口", key + " · " + gap)
    if "process" in report:
        proc = report["process"]
        field("进程", f"{proc['name']} · PID {proc['pid']} · PPID {proc['ppid']} · {proc['state']}")
        field("占用", f"CPU {proc['cpu_pct']}%（单核） · RSS {proc['rss_mib']} MiB"
              f" · {proc['seconds']} 秒变化 {proc['rss_delta_mib']:+.2f} MiB")
        field("线程 / 文件描述符", f"{proc.get('threads', '未知')} / {proc.get('open_fds', '未知')}")
        field("等待位置", proc.get("wait_channel") if proc.get("wait_channel") != "0" else "不可见或未等待")
        for key, gap in proc["gaps"].items():
            field("缺口", key + " · " + gap)
        return
    if "startup" in report:
        field("启动时间", " · ".join(report["startup"]["timing"]))
        for service in report["startup"]["services"]:
            field("服务耗时", service)
    if "failed" in report:
        field("失败单元", f"{len(report['failed'])} 个 · 本次详查 {len(report['units'])} 个")
    for item in report["units"]:
        state = item.get("state", {})
        field("单元", item["unit"])
        field("状态", " / ".join(state.get(k, "?") for k in ("LoadState", "ActiveState", "SubState")))
        field("状态变化", state.get("StateChangeTimestamp"))
        for k in ("Result", "ExecMainStatus", "NRestarts", "Requires", "Requisite"):
            if state.get(k):
                field(k, state[k])
        if item["failed_dependencies"]:
            field("失败依赖", "、".join(item["failed_dependencies"]))
        log = item.get("journal", {})
        field("本次启动日志", f"{log.get('lines', 0)} 行 · " + ("、".join(
            f"{k} ×{v}" for k, v in log.get("signals", {}).items()) or "未匹配已知特征"))
        for key, gap in item["gaps"].items():
            field("缺口", key + " · " + gap)
        field("下一步", item["next"])


def show_boot(report, *, summary=True):
    if "unit_detail" in report:
        unit = report["unit_detail"]
        field("离线单元", unit["unit"] + " · 运行状态未知")
        field("主文件", unit["source"] or unit.get("gap"))
        for key, links in unit["links"].items():
            field(key, " ".join(links) or "空")
        field("历史命中", str(sum(i["count"] for i in unit["history"])))
        field("范围", unit["limits"])
        return
    if not any(s["id"] == "boot.grub" for s in report.get("skills", [])):
        print("  未获取引导检查结果，请核对后台服务版本。")
    for finding in report.get("skills", []):
        if finding["id"] == "boot.grub":
            if summary:
                field("引导引用", finding["summary"])
            for evidence in finding["evidence"]:
                field("引导配置", evidence["source"] + " · " + evidence["config"])
                for entry in evidence["entries"][:12]:
                    field(f"L{entry['line']}", entry["name"] + " · " + gib(entry["bytes"]))


def is_current(row):
    return "/" in row.get("mounts", []) or (
        os.name == "nt" and row["type"] == "root" and row["protected"])


def system_root(row, report):
    """整盘仅有一个系统时可代选根分区，多系统保留用户选择权。"""
    systems = row.get("systems", [])
    if len(systems) == 1:
        root = choose(systems[0]["root"], report)
        if root["disk"] != row["path"]:
            raise ValueError("根分区归属不明确，请刷新")
        return root
    return row


def lock_target(row, devices=None):
    """重新扫描并匹配目标。当前根分区仅允许作为本机检查对象。"""
    if not is_current(row):
        return confirm(row)
    # 当前根分区只允许观察，不能作为离线写入目标。
    if "device" not in row:
        current = path_row(row["path"], [])
        if is_current(current) and current["identity"][:2] == row["identity"][:2]:
            return current
    else:
        keys = ("path", "disk", "device", "uuid", "partuuid", "mounts")
        for current in devices if devices is not None else client_devices():
            if is_current(current) and all(current[k] == row[k] for k in keys):
                return current
    raise ValueError("当前系统已变化，请重新选择")


def mode_for(row):
    """按目标实际挂载关系选择检测方式，发行版名称相同并不代表是本机。"""
    if is_current(row):
        return "live"
    if row["selectable"] and row["os"] and row["os"]["id"] != "windows":
        if "device" not in row or (not row["mounts"] and row["fs"] in EXT):
            return "offline"
    return None


def show_window(result):
    if result["warning"]:
        field("采样中断，正在重试", result["warning"])
    elif not result["samples"]:
        print(f"  正在建立基线，约 {INTERVAL} 秒后可查看首个样本。")
    else:
        last = result["samples"][-1]
        field("最新样本", f"{last['time']}  CPU {last['cpu_pct']:.1f}%  内存 {last['memory_pct']:.1f}%")
        field("滚动窗口", f"{len(result['samples'])} 个样本 · {last['elapsed_s']:.0f} 秒")
        show_summary(result)
    if (result["warning"] or not result["samples"]) and "check" in result:
        show_check(result["check"])


def modes(row):
    from simulation import reason
    recommended = mode_for(row)
    live = recommended == "live"
    static = recommended == "offline" or (live and "/" in row.get("mounts", []))
    return {
        "1": ("实时诊断", live, "" if live else "仅限本机"),
        "2": ("离线诊断", recommended == "offline", "" if static else "此系统不支持"),
        "3": ("模拟启动", False, reason(row)),
    }


def unit_reader(row, report):
    """每轮重新绑定原目标，拒绝磁盘更换后用新系统的证据解释旧报告。"""
    mode = report.get("mode")
    if mode not in ("offline","local_static"):
        return None
    def fetch(unit=None, probe=None):
        from offline import assess, directory_text
        if mode=="local_static":
            from routing import static_probe
            from unitfiles import static_unit
            from pathlib import Path
            devices = client_devices()
            current = lock_target(row,devices)
            if "/" not in current["mounts"] or current["path"]!=report["target"]:
                raise ValueError("当前根分区已变化")
            def read(name):
                return directory_text(Path("/"),name)
            return static_probe(probe,read,devices,current["path"],mode) if probe else static_unit(
                unit,read,report.get("history",[]))
        target = confirm(row)
        if unit:
            fresh = read_offline(target,unit)
        elif "device" in target:
            fresh = client_devices(target,probe=probe)
        else:
            fresh = assess(target,[],probe=probe)
        if any(report.get(k) != fresh.get(k) for k in ("mode","target","uuid")):
            raise ValueError("离线目标已变化")
        return fresh["unit_detail" if unit else "probe_result"]
    fetch.probe = lambda key: fetch(probe=key)
    fetch.static_mode = mode
    return fetch


def latest_static(row):
    if is_current(row):
        from offline import local_static
        devices = client_devices()
        return local_static(lock_target(row, devices), devices)
    return read_offline(confirm(row))


def initial(report, live):
    findings = list(report.get("skills", []))
    if live:
        findings += report.get("check", {}).get("skills", [])
    alerts = [s for level in ("risk", "clue") for s in findings if s["status"] == level]
    risks = sum(s["status"] == "risk" for s in alerts)
    gaps = sum(s["status"] == "unknown" for s in findings)
    if alerts:
        verdict = f"{risks} 项风险 · {len(alerts)-risks} 条线索"
    elif not any(s["status"] == "clear" for s in findings):
        verdict = "证据不足，暂时无法判断"
    else:
        verdict = "已检查范围内未发现明显风险"
    field("初步诊断", verdict if live else report["assessment"])
    if not live:
        for risk in report["risks"][:3]:
            field("风险", risk)
        if report["history"]:
            field("历史线索", "、".join(dict.fromkeys(h["signal"] for h in report["history"][:3])))
        if report["mode"] == "offline":
            print("  启动状态未知。")
    for item in alerts[:3]:
        if live or item["summary"] not in report["risks"]:
            field("风险" if item["status"] == "risk" else "线索", item["summary"])
    if gaps or report.get("gaps") or report.get("check", {}).get("gaps"):
        print("  有证据缺口，详见 [4]。")
    step = next((s["next_check"] for s in alerts if s.get("next_check")), None)
    if step:
        field("建议", step)


def select_item(title, choices):
    page(title)
    if not choices:
        print("  没有可选项目。")
        return None
    offset = 0
    while True:
        visible = choices[offset:offset+10]
        for i, (label, _) in enumerate(visible, 1):
            print(f"  [{i}]  {clean(label)}")
        more = offset + len(visible) < len(choices)
        nav = ("[11] 下一页   " if more else "") + ("[12] 上一页   " if offset else "")
        key = input(f"\n  {nav}[0] 返回\n  traveler > ").strip()
        print()
        if key in ("0", ""):
            return None
        if key == "11" and more:
            offset += 10
        elif key == "12" and offset:
            offset -= 10
        elif key in {str(i) for i in range(1, len(visible)+1)}:
            return visible[int(key)-1][1]


def choose_unit(report=None):
    from unitfiles import UNIT
    from check import command, failed_units
    names = {}
    if report is None:
        for unit in failed_units():
            names[unit] = "失败"
        for line in command("/usr/bin/systemctl", "list-units", "--type=service",
                            "--state=running", "--plain", "--no-legend", "--no-pager", "--full"):
            if line.split():
                names.setdefault(line.split()[0], "运行中")
    else:
        for event in report["history"]:
            if event.get("device"):
                names[event["device"]] = "历史记录"
        for unit in ("ssh.service", "sshd.service", "NetworkManager.service",
                     "systemd-networkd.service", "systemd-resolved.service", "local-fs.target"):
            names.setdefault(unit, "常用检查项，待核实")
    choices = [(f"{name} · {state}", name) for name, state in names.items() if UNIT.fullmatch(name)]
    return select_item("选择服务", choices)


def diagnose(unit=None, pid=None):
    if unit is not None:
        return REGISTRY.invoke("probe.service", "host", unit=unit)
    if pid is not None:
        return REGISTRY.invoke("probe.process", "host", pid=pid)
    return REGISTRY.invoke("probe.startup", "host")


def deeper(row, mode):
    if mode == "1":
        key = select_item("深入探测 · 本机", [("启动与服务", "boot"),
                          ("系统服务与依赖", "unit"), ("进程占用", "pid")])
        if key == "boot":
            show_diagnosis(diagnose())
        elif key == "unit":
            unit = choose_unit()
            if unit:
                show_diagnosis(diagnose(unit=unit))
        elif key == "pid":
            from check import command
            lines = command("/usr/bin/ps", "-eo", "pid=,pcpu=,comm=", "--sort=-pcpu")
            choices = []
            for line in lines:
                pid, cpu, name = line.split(None, 2)
                choices.append((f"{name} · PID {pid} · CPU {cpu}%", int(pid)))
            pid = select_item("选择进程", choices)
            if pid:
                show_diagnosis(diagnose(pid=pid))
        return
    current = is_current(row)
    choices = [("挂载检查", "mount"), ("系统服务", "unit"), ("历史异常记录", "history")]
    if not current:
        choices.insert(0, ("启动检查", "boot"))
    key = select_item("深入探测 · 静态检查", choices)
    if not key:
        return
    report = latest_static(row)
    if key == "boot":
        show_boot(report)
    elif key == "unit":
        unit = choose_unit(None if current else report)
        if unit:
            if current:
                show_diagnosis(diagnose(unit=unit))
            else:
                show_boot(read_offline(confirm(row), unit))
    elif key == "history":
        if not report["history"]:
            print("  未获取异常记录。")
        for item in report["history"][:20]:
            field(item["signal"], f"{item['device']} · {item['source']} · {item['last']}")
    else:
        if not report["mount_checks"]:
            print("  未获取挂载配置。")
        for item in report["mount_checks"]:
            field(f"fstab L{item['line']}", item["mount"] + " · " +
                  (item["issue"] or ", ".join(item["matches"])))


def open_case(row, entry="repair"):
    target = lock_target(row)
    if not target.get("uuid") or not target.get("partuuid") or is_current(target):
        print("  仅限离线系统。")
        return
    from simulation import identity
    from labdisk import main as lab_main
    lab_main([entry, identity(target)])


def show_plan(plan):
    heading("修复指引 · 仅供参考")
    field("前提", plan["prerequisite"])
    field("处理", plan["guidance"])
    field("验证", plan["verification"])
    field("关联能力", plan["related_skill"] or "需人工处理")


def candidate_page(report, row=None):
    """直接查看当前诊断结果。关闭自动检索时仍允许单次查询。"""
    knowledge = report.get("knowledge", {})
    if knowledge.get("status") in (None, "disabled", "unavailable"):
        field("故障候选","本轮知识检索不可用，请复查或返回设置。")
        return
    if knowledge.get("backend") == "bm25-fallback":
        field("检索", "在线向量不可用，已使用本地全文检索")
    options = knowledge.get("options", [])
    if not options:
        field("故障候选", "证据不足或没有适用案例")
        return
    selected = select_item("可能原因 · 选择后查看依据", [
        (item["title"] + " · 置信度 " + item["confidence"], item) for item in options])
    if selected:
        field("可能原因", selected["title"])
        field("典型表现", selected["symptoms"])
        for record in knowledge["evidence"]["records"]:
            if record["ref"] in selected["refs"]:
                field("依据", f"{record['scope']} · {record['source']} · {record['ref']}")
        field("排除条件", selected["counter"])
        field("下一步", selected["check"])
        show_hints(selected)
        if selected.get("source") == "local" or selected["id"].startswith("user."):
            field("个人卡片", "仅供参考，未绑定修复操作")
            return
        extra = "   [2] 按此方向只读补查" if selected.get("probes") else ""
        action = input(f"  [1] 查看修复指引{extra}   [0] 返回  > ").strip()
        if action == "2" and extra and row is not None:
            from routing import local_plan, show_plan as show_local
            current = dict(report,knowledge=knowledge,chosen_card=selected["id"])
            show_local(local_plan(current,unit_reader(row,current)))
        elif action == "1":
            from kb.repair import lookup
            scope = knowledge["evidence"]
            show_plan(lookup(selected["id"], **{k: scope[k] for k in ("mode", "system", "version", "arch")}))


def results(row, mode):
    """管理本页诊断和复查，只在离开时停止本页创建的采样器。"""
    if mode == "3":
        from simulation import simulate
        return simulate(confirm(row), select_item)
    live = mode == "1"
    local = None
    first = True
    try:
        while True:
            if not live:
                from knowledge import enrich
                result = enrich(latest_static(row))
                offline_report(result, brief=True)
            else:
                if first:
                    result = client_devices(live=b"live.start")
                    if result is None:
                        local = RollingSampler()
                        local.start()
                        result = local.read()
                else:
                    result = local.read() if local else client_devices(live=b"live.read")
                    if result is None:
                        raise ValueError("采样服务已断开，请重新选择")
                result = dict(result)
                if sys.platform == "linux":
                    result["check"] = check()
                heading("05  本机实时诊断 · " + row["path"])
                from knowledge import enrich
                result = enrich(result)
                initial(result, True)
                show_knowledge(result["knowledge"], True)
                if result["warning"]:
                    field("采样中断", result["warning"])
                elif result["samples"]:
                    last = result["samples"][-1]
                    field("最新", f"{last['time']} · CPU {last['cpu_pct']:.1f}% · 内存 {last['memory_pct']:.1f}%")
                else:
                    print(f"  趋势采样中，约 {INTERVAL} 秒后更新。")
                if first:
                    print("  退出本页后停止采样。" if local else
                          f"  每 {INTERVAL} 秒更新，保留 {WINDOW // 60} 分钟。")
            first = False
            while True:
                extra = "   [2] 深入探测   [3] 修复故障" if sys.platform == "linux" else ""
                print(f"  [1] 复查{extra}")
                print("  [4] 详情   [5] 证据与时间线")
                assisted = profiles.active in ("cloud","local")
                if assisted:
                    print("  [6] 故障候选   [7] 联合诊断 · " + profiles.LABELS[profiles.active])
                print("  [0] 返回   [Q] 退出")
                key = input("  traveler > ").strip().lower()
                print()
                if key in ("0", "q"):
                    return key
                if key in ("1", ""):
                    break
                try:
                    if key=="7" and assisted:
                        from agent import interactive as joint
                        if joint(result,row,reader=unit_reader(row,result),backend=profiles.active)==0:
                            break
                    elif key=="6" and assisted:
                        candidate_page(result,row)
                    elif key=="5":
                        show_overview(result["knowledge"])
                    elif key == "4":
                        if live:
                            show_window(result)
                            show_knowledge(result["knowledge"], False)
                        else:
                            offline_report(result)
                    elif key == "2" and sys.platform == "linux":
                        deeper(row, mode)
                    elif key == "3" and sys.platform == "linux":
                        if open_case(row) == "q":
                            return "q"
                        print("  正在复查…")
                        break
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    field("操作未完成", str(exc))
    finally:
        if local:
            local.stop()


def detection(row):
    """绑定选定目标并分派专业菜单操作。写权限仍由具体操作复核。"""
    choices = modes(row)
    while True:
        heading("04  " + system_label(row) + " · " + row["path"])
        print("  系统检测")
        for number, (name, recommended, reason) in choices.items():
            label = paint("推荐", "32") if recommended else ""
            if reason:
                label = paint("锁定 · " + reason, "33")
            print(f"  [{number}] {name}  {label}")
        available = (sys.platform == "linux" and not is_current(row)
                     and row.get("uuid") and row.get("partuuid") and row.get("selectable")
                     and not row.get("mounts") and not row.get("protected")
                     and not row.get("ro") and row.get("fs") == "ext4")
        print("  [4] 故障修复" + ("" if available else "  锁定 · 需未挂载且可写的离线 Linux ext4 分区"))
        print("  [5] 更多工具")
        print("  [0] 重选系统   [Q] 退出")
        key = input("  traveler > ").strip().lower()
        print()
        if key in ("0", "q"):
            return key
        if key == "5":
            tools = [("主机信息", "9")]
            if profiles.active!="rules":
                tools.append(("知识库","10"))
            if available:
                tools += [("救援报告", "8"), ("数据迁移", "5"),
                          ("系统重装", "6"), ("故障实验", "7")]
            else:
                print("  迁移、重装、报告与故障实验需要已登记的离线测试盘。")
            key = select_item("更多工具", tools)
        elif key not in (*choices, "4"):
            continue
        if key == "10":
            from library import manage
            manage(select_item)
        elif key == "9":
            show_host_page(local_host())
        elif key in ("4", "5", "6", "7", "8"):
            if not available:
                print("  请先选择未挂载且可写的离线 Linux ext4 分区。")
                continue
            if key == "4":
                open_case(row)
            elif key == "7":
                action = select_item("故障实验 · 原盘", [("注入故障", "inject"), ("撤销注入", "restore")])
                if action:
                    open_case(row, action)
            else:
                from copies import main as copies_main
                from simulation import identity
                section = {"5": "transfer", "6": "install", "8": "report"}[key]
                if copies_main(select_item, section, identity(lock_target(row))) == 11:
                    return "q"
        elif key in choices and not choices[key][2]:
            if results(row, key) == "q":
                return "q"


def user_check(row):
    """将检查结果转成用户可读的影响说明，符合条件时进入确认修复流程。"""
    from simple import summary
    from knowledge import enrich
    target = lock_target(row)
    current = is_current(target)
    if current:
        if sys.platform != "linux":
            return "暂时无法检查这个系统。"
        report = check()
        window = client_devices(live=b"live.start")
        if window and not window.get("warning"):
            diagnosis = dict(window, mode="live", check=report)
            report = dict(report, skills=report["skills"] + window.get("skills", []))
        else:
            diagnosis = report
    else:
        diagnosis = report = latest_static(target)
    if profiles.active in ("cloud","local"):
        from agent import interactive as joint
        enriched = enrich(diagnosis)
        if enriched["knowledge"].get("backend")=="bm25-fallback":
            print("  在线检索失败，已改用本地资料。")
        if enriched["knowledge"].get("status")!="unavailable":
            attempt = joint(enriched,target,guided=True,reader=unit_reader(target,enriched),
                          backend=profiles.active)
            if attempt is not None:
                return summary(latest_static(target))
        else:
            print("  知识库暂不可用，继续使用脚本检查。")
    if not current and "device" in target and (report.get("config_faults") or any(
            item.get("mount") == "/boot" and item.get("status") == "risk"
            for item in report.get("mount_checks", []))):
        from simulation import identity
        from labdisk import main as lab_main
        if lab_main(["guided", identity(target)]) == 0:
            return ""
    return summary(report)


def page(title, *, brand=False):
    width = min(68, max(24, shutil.get_terminal_size().columns - 5))
    name = paint(">_", "36") + " SysTraveler · 系统旅人" if brand else paint("系统旅人", "36")
    print("\n  " + name + "   /   " + paint(title, "37"))
    if profiles.active:
        print("  运行方式 · " + profiles.LABELS[profiles.active])
    print("  " + paint("─" * width, "36"))


def user_mode():
    while True:
        try:
            systems = [r for r in client_devices() if r.get("os") and
                       (is_current(r) or (r["type"] == "part" and mode_for(r) == "offline"))]
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            systems = []
        page("用户模式   /   选择系统")
        names = []
        for row in systems:
            name = clean(row["os"].get("name") or "其他系统")
            names.append(name + ("   ·   使用中" if is_current(row) else ""))
        for number, name in enumerate(names, 1):
            print("  " + paint(f"[{number}]") + "  " + name)
        if not names:
            print("  未找到可检查的系统。")
        key = input("\n  [0] 返回模式选择    [Q] 退出\n  > ").strip().lower()
        print()
        if key in ("0", "q"):
            return key
        if key not in [str(i) for i in range(1, len(systems)+1)]:
            continue
        row = systems[int(key)-1]
        page("检查结果   /   " + names[int(key)-1])
        try:
            result = user_check(row)
            if result:
                print("  " + result)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            print("  暂时无法检查这个系统。")
        if input("\n  [0] 返回系统列表    [Q] 退出\n  > ").strip().lower() == "q":
            return "q"


def _current_mode_summary(cfg):
    mode = profiles.configured_mode(cfg)
    if mode == "rules":
        return "脚本模式（AI 已关闭）"
    if mode == "local":
        return f"本地 RAG + 小模型 · {cfg['local_model']}"
    from preferences import LLM_PRESETS, provider_label
    return f"联网 RAG + 商业模型 · {provider_label(cfg['llm_url'], LLM_PRESETS)} / {cfg['llm_model']}"


def _enter_session(search, target_ui):
    """按系统设置解析本次运行方式。服务未就绪或拒绝联网时可本次回退脚本或前往设置。"""
    from preferences import configure, load
    cfg = load()
    mode = profiles.configured_mode(cfg)
    if mode == "local":
        ready = profiles.local_ready(cfg) and profiles.verify("local", cfg=cfg)
        if not ready:
            print(f"  本地模型服务未就绪（{cfg['local_url']}）。")
            choice = input("  [1] 本次改用脚本模式继续   [2] 打开系统设置   [0] 返回 > ").strip()
            if choice == "2":
                configure(select_item)
                return "back"
            if choice != "1":
                return "back"
            mode = "rules"
    elif mode == "cloud":
        _, lock, _ = profiles.inspect(local_host())
        if lock["cloud"]:
            print("  " + lock["cloud"])
            choice = input("  [1] 本次改用脚本模式继续   [2] 打开系统设置   [0] 返回 > ").strip()
            if choice == "2":
                configure(select_item)
                return "back"
            if choice != "1":
                return "back"
            mode = "rules"
        else:
            print("  将向所选向量和语言模型服务发送内置知识与脱敏观测，可能计费。口述原文另行确认。")
            choice = input("  [1] 本次允许联网   [2] 本次改用脚本模式   [0] 返回 > ").strip()
            if choice == "2":
                mode = "rules"
            elif choice != "1":
                return "back"
            elif not profiles.verify("cloud", cfg=cfg):
                if input("  [1] 本次改用脚本模式继续   [0] 返回 > ").strip() != "1":
                    return "back"
                mode = "rules"
    with profiles.session(mode):
        return user_mode() if target_ui == "user" else expert_menu(search)


def start_menu(search):
    """主界面固定为用户模式、专业模式与系统设置；硬件检测和 AI 配置均在系统设置内完成。"""
    from preferences import configure, load
    while True:
        cfg = load()
        page("主菜单   v" + VERSION, brand=True)
        print("  当前方式 · " + _current_mode_summary(cfg))
        print("  [1] 用户模式   查看问题并确认修复")
        print("  [2] 专业模式   查看证据、选择工具和管理副本")
        print("  [3] 系统设置   硬件检测、AI 与模型配置、网络、下载依赖、知识库")
        print("  [0] 退出")
        key = input("\n  traveler > ").strip().lower()
        print()
        if key in ("0", "q"):
            return 0
        if key == "3":
            configure(select_item)
            continue
        if key == "1":
            if _enter_session(search, "user") == "q":
                return 0
        elif key == "2":
            if _enter_session(search, "expert") != "back":
                return 0


def expert_menu(search):
    return interactive(search)


def interactive(search):
    while True:
        page("专业模式   /   选择系统盘")
        report = scan(search)
        show_disks(report)
        while True:
            if sys.platform == "linux":
                print("  [C] 资料与独立副本")
            print("\n  [编号] 选择磁盘   [M] 手选   [S] 搜索   [R] 刷新\n  [0] 返回   [Q] 退出")
            key = input("  traveler > ").strip()
            print()
            if key.lower() == "q":
                return 0
            if key.lower() in ("0", "b"):
                return "back"
            if key.lower() == "c" and sys.platform == "linux":
                from copies import main as copies_main
                copies_main(select_item)
                break
            if key.lower() == "r":
                break
            if key.lower() == "s":
                directory = input("  搜索目录（留空恢复默认）› ").strip().strip('"')
                search = [directory] if directory else None
                break
            if key.lower() == "m":
                key = input("  设备或文件路径 > ").strip()
                if not key:
                    continue
            try:
                row = system_root(choose(key, report), report)
                if row.get("install_candidate"):
                    from blank import start
                    if start(row, select_item) == 11:
                        return 0
                    break
                show_target(row)
                if not row["selectable"] and not is_current(row):
                    continue
                if input("  [1] 确认选择   [0] 取消 > ").strip().lower() not in ("1", "y"):
                    continue
                if detection(lock_target(row)) == "q":
                    return 0
                break
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                print(paint("  " + str(exc), "33"))
                continue


def search_page(argv):
    from retrieval import search
    parser = argparse.ArgumentParser(prog="syst search")
    from casebook import MODES
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("query", nargs="?", help="故障描述")
    choice.add_argument("--plan", metavar="ID", help="单独查看对应修复指引")
    parser.add_argument("--system", help="目标发行版 ID")
    parser.add_argument("--release", help="目标版本号")
    parser.add_argument("--arch", help="目标架构")
    parser.add_argument("--mode", choices=MODES, help="检测场景")
    parser.add_argument("--online", action="store_true", help="将查询原文发送给已配置的接口生成向量")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        context = dict(mode=args.mode, system=args.system, arch=args.arch, version=args.release)
        if args.plan:
            if args.online:
                parser.error("修复指引仅按编号本地查询")
            from kb.repair import lookup
            plan = lookup(args.plan, **context)
            if args.json:
                print(json.dumps(plan, ensure_ascii=False, indent=2))
            else:
                show_plan(plan)
            return 0
        result = search(args.query, args.online, **context)
    except ValueError as error:
        parser.error(str(error))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        heading("故障知识库 · " + result["backend"])
        show_options(result, hints=True)
        if not result["options"]:
            print("  未找到相关案例")
    return 0


def main():
    if sys.argv[1:] == ["_joint"]:
        from agent import worker
        return worker()
    if sys.argv[1:] == ["settings"]:
        from preferences import configure
        return configure(select_item)
    if sys.argv[1:] == ["cards"]:
        from library import manage
        return manage(select_item)
    if sys.argv[1:2] == ["search"]:
        return search_page(sys.argv[2:])
    if sys.argv[1:2] == ["probes"]:
        from probe_cli import main as probe_main
        return probe_main(sys.argv[2:])
    if sys.argv[1:2] == ["--blank-install"] and len(sys.argv) == 3:
        from blank import run
        return run(sys.argv[2], select_item)
    if sys.argv[1:2] == ["copies"] and len(sys.argv) <= 4:
        from copies import main as copies_main
        return copies_main(select_item, *sys.argv[2:])
    if sys.argv[1:2] == ["install"]:
        from installer import main as install_main
        return install_main(sys.argv[2:])
    if sys.argv[1:2] == ["migrate"]:
        from migrate import main as migrate_main
        return migrate_main(sys.argv[2:], select_item)
    if sys.argv[1:2] == ["report"]:
        from reports import main as report_main
        return report_main(sys.argv[2:])
    if sys.argv[1:2] == ["lab"]:
        from labdisk import main as lab_main
        return lab_main(sys.argv[2:])
    if sys.argv[1:2] == ["repair"]:
        from repair import main as repair_main
        return repair_main(sys.argv[2:])
    parser = argparse.ArgumentParser(prog="syst", description="主机感知与系统定位 · 另见 syst cards / search / repair / report / migrate / install --help")
    parser.add_argument("--version", action="version", version="SysTraveler " + VERSION)
    parser.add_argument("page", nargs="?", choices=["host", "scan", "all", "observe", "assess", "skills", "check", "diagnose", *ACTIONS], help="主机 / 目标 / 全部 / 本机采样 / 离线评估 / 本机初筛 / 专项诊断 / Skill 清单 / 服务管理")
    parser.add_argument("--duration", type=int, help="本机采样总秒数，默认 180")
    parser.add_argument("--interval", type=int, help=f"采样间隔秒数，默认 {INTERVAL}")
    parser.add_argument("--online", action="store_true", help="check / assess 使用配置的在线检索")
    parser.add_argument("--router",choices=("local","rules","cloud"),help="只读选路方式，本地模型、规则或联网模型")
    parser.add_argument("--agent", action="store_true", help="check / assess 向已配置的联网模型发送脱敏证据和内置卡片，仅生成建议")
    parser.add_argument("--ask",action="store_true",help="允许模型选路时追问一次，回车跳过")
    parser.add_argument("--share-symptom",action="store_true",help="允许联网模型为本次选路读取口述原文")
    parser.add_argument("--symptom", help="check / assess 按口述匹配本地卡并只读排查")
    parser.add_argument("--baseline", action="store_true", help="check / assess 跳过案例检索")
    parser.add_argument("--json", action="store_true", help="输出 JSON，不进入交互界面")
    parser.add_argument("--check-tls", metavar="HOST", help="显式测试指定主机的 TLS 443 连通性")
    parser.add_argument("--search", metavar="DIR", action="append", help="指定虚拟机搜索目录，可重复")
    parser.add_argument("--target", metavar="PATH", help="直接定位系统根目录、设备或虚拟机文件")
    parser.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--virtual-session", help=argparse.SUPPRESS)
    parser.add_argument("--session-profile",choices=tuple(profiles.LABELS),help=argparse.SUPPRESS)
    focus = parser.add_mutually_exclusive_group()
    focus.add_argument("--unit", help="本机或离线 systemd 单元全名")
    focus.add_argument("--pid", type=int, help="本机专项诊断的进程号")
    args = parser.parse_args()
    if args.router:
        if args.router!="cloud" and (args.online or args.agent):
            parser.error("本地选路不能同时启用在线选项")
        args.agent = True
    if args.ask and (not args.agent or args.router=="rules"):
        parser.error("--ask 仅用于本地模型或联网模型选路")
    if args.share_symptom and (not args.agent or args.router in ("rules","local") or not args.symptom):
        parser.error("--share-symptom 需要 --symptom 及联网模型选路")
    if args.symptom is not None and (not args.symptom.strip() or args.baseline or args.page not in ("check","assess")):
        parser.error("--symptom 仅用于非基线 check / assess，描述不能为空")
    if args.agent and (args.baseline or args.page not in ("assess", "check")):
        parser.error("--agent 仅用于非基线 check / assess")
    if (args.baseline or args.online) and args.page not in ("assess", "check"):
        parser.error("检索选项仅适用于 assess 或 check")
    if args.baseline and args.online:
        parser.error("--baseline 与 --online 不能同时使用")
    focused = args.unit is not None or args.pid is not None
    if focused and args.page != "diagnose":
        parser.error("--unit 与 --pid 仅用于 diagnose")
    if args.page == "diagnose":
        if (args.duration is not None or args.interval is not None or args.search or args.check_tls
                or args.serve or args.virtual_session is not None):
            parser.error("专项诊断不接受这些选项")
        if args.target is not None:
            if args.pid is not None or not args.target or args.target.isdecimal():
                parser.error("离线诊断需指定根分区或目录，不接受本机 PID")
            report = read_offline(confirm(choose(args.target, scan([]))), args.unit)
            offline_report(report, args.json)
            if not args.json:
                show_boot(report, summary=False)
        else:
            if sys.platform != "linux":
                parser.error("本机专项诊断需要 Linux")
            result = diagnose(args.unit, args.pid)
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                show_diagnosis(result)
        return 0
    if args.virtual_session is not None:
        from simulation import launch
        with profiles.session(args.session_profile or "rules"):
            return launch(args.virtual_session, select_item)
    if args.page != "observe" and (args.duration is not None or args.interval is not None):
        parser.error("采样参数仅用于 observe")
    if args.page == "check":
        if args.target or args.search or args.check_tls or args.serve:
            parser.error("check 只检查当前运行系统，仅支持 --json")
        report = check()
        if not args.baseline:
            from knowledge import enrich
            report = enrich(report, False if args.router in ("local","rules") else (args.online or (False if args.symptom else None)))
        if args.symptom:
            from routing import describe
            report = describe(report,args.symptom,None,args.agent,args.json)
        if args.agent:
            import agent
            from dispatch import investigate
            report["agent"] = investigate(report,backend=args.router or "cloud",
                    narrative=args.symptom or "",share=args.share_symptom,interactive=args.ask)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            show_check(report)
            if not args.baseline:
                show_knowledge(report["knowledge"], False)
            if args.agent:
                agent.display(report["agent"])
        return 0
    if args.page == "skills":
        if args.target or args.search or args.check_tls or args.serve:
            parser.error("skills 仅支持 --json")
        if args.json:
            print(json.dumps(REGISTRY.catalog(), ensure_ascii=False, indent=2))
        else:
            heading("Skill 清单")
            for skill in REGISTRY.catalog():
                risk = {"read": "只读", "backup": "备份", "modify": "需确认", "overwrite": "整盘覆盖"}
                field(skill["id"], skill["name"] + " · " + risk[skill["risk"]] + " · " + " / ".join(skill["modes"]))
        return 0
    if args.page in ("observe", "assess"):
        if args.search or args.check_tls:
            parser.error("状态检查不接受搜索或联网参数")
        if args.page == "observe":
            if args.target is not None:
                parser.error("observe 仅采集当前运行系统，离线目标请用 assess --target")
            live(180 if args.duration is None else args.duration,
                 INTERVAL if args.interval is None else args.interval, args.json)
        else:
            if not args.target or args.target.isdecimal():
                parser.error("assess 需要 --target 指定根分区或离线系统目录")
            row = confirm(choose(args.target, scan([])))
            report = read_offline(row)
            if args.agent or args.symptom:
                import agent
                from knowledge import enrich
                report = enrich(report, False if args.router in ("local","rules") else (args.online or (False if args.symptom else None)))
                if args.symptom:
                    from routing import describe
                    report = describe(report,args.symptom,unit_reader(row,report),args.agent,args.json)
            if args.agent:
                from dispatch import investigate
                report["agent"] = investigate(report,unit_reader(row,report),backend=args.router or "cloud",
                    narrative=args.symptom or "",share=args.share_symptom,interactive=args.ask)
            offline_report(report, args.json, baseline=args.baseline, online=args.online or None)
            if args.agent and not args.json:
                agent.display(report["agent"])
        return 0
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
        from service import ensure_started
        ensure_started()
        return start_menu(args.search)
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
