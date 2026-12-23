"""在本轮报告限定的目标内提供一次性探针编号。外发结果只含枚举、计数和证据码。"""
from dataclasses import dataclass
import math
import subprocess
import sys
import time

from evidence import SIGNALS, KNOWN
from skills import REGISTRY
from host import read
from skills.operations import StaticTarget
from unitfiles import UNIT

MAX_PROBES = 5
BUDGET = 120


@dataclass(frozen=True)
class Tool:
    skill: str
    label: str
    arg: object = None
    parent: str = ""
    ancestors: tuple = ()
    reason: str = "signal"
    mode: str = "host"


def safe_unit(name):
    return isinstance(name, str) and UNIT.fullmatch(name)


def discover(report, reader):
    """本机仅追查这次检查命中的服务和资源占用者。离线不得回落到本机。"""
    mode = report["knowledge"]["evidence"]["mode"]
    if mode in ("offline","local_static") and reader:
        names = [r.get("device") for r in report.get("history", []) if safe_unit(r.get("device"))]
        from service_context import role
        # 在原有三个名额内优先保留与现象相符的历史服务，不凭口述构造目标。
        if report.get("symptom_roles"):
            names.sort(key=lambda n:role(n) not in report["symptom_roles"])
        for name in list(dict.fromkeys(names))[:3]:
            yield Tool("probe.offline_unit", "追查历史异常服务的静态依赖", name, reason="history")
        codes = {c for r in report["knowledge"]["evidence"]["records"] for c in r["codes"]}
        for name, label, signals in [
            ("systemd-resolved.service", "核对解析服务静态依赖", {"dns","unreachable"}),
            ("systemd-timesyncd.service", "核对时间服务静态依赖", {"cert","ntp","clock"}),
            ("systemd-networkd.service", "核对网络服务静态依赖", {"dhcp_timeout","netplan","unreachable"})]:
            if codes & signals:
                yield Tool("probe.offline_unit", label, name)
        return
    if mode not in ("check","live") or sys.platform != "linux":
        return
    part = report.get("check", {}) if mode == "live" else report
    if report["knowledge"]["evidence"].get("excluded_check"):
        return
    yield Tool("probe.startup", "检查启动状态、失败单元和直接依赖")
    yield Tool("probe.network", "检查链路、默认路由、DNS配置和时钟同步")
    for item in part.get("unit_details", [])[:3]:
        if safe_unit(item.get("unit")):
            yield Tool("probe.service", "复核初筛失败服务、日志与依赖", item["unit"])
    for finding in part.get("skills", []):
        if finding["id"] == "host.processes" and finding.get("evidence"):
            rates = finding["evidence"][0].get("rates", {})
            for metric,label in (("cpu_pct","CPU"), ("rss_mib","内存")):
                for item in rates.get(metric, [])[:1]:
                    if type(item.get("pid")) is int:
                        yield Tool("probe.process", f"再次采样{label}占用最高的进程", item["pid"])


def linked(report, reader, data):
    """只开放本轮卡片关联、场景允许且无需模型提供参数的操作。"""
    from routing import MODE_MAP, PROBES, STATIC
    mode = MODE_MAP[data["mode"]]
    for route in data["routes"]:
        for key in route["probes"]:
            if PROBES[key]["parameters"] or key in ("probe.network","probe.startup"):
                continue
            if mode == "host" and (sys.platform != "linux" or
                    report["knowledge"]["evidence"].get("excluded_check")):
                continue
            if key in STATIC and not callable(getattr(reader,"__dict__",{}).get("probe")):
                continue
            if mode=="simulation" and report.get("mode")!="simulation":
                continue
            yield Tool(key,PROBES[key]["name"],reason="card",mode=mode)


def run(tool, reader):
    """返回可公开的摘要及本地后续选项。服务名和 PID 始终留在执行端。"""
    skill, arg = tool.skill, tool.arg
    follow = []
    codes = set()
    if skill == "probe.offline_unit":
        mode = getattr(reader,"static_mode",None)
        if mode != "local_static":
            mode = "offline"
        detail = REGISTRY.invoke(skill,mode,context=StaticTarget(reader,mode=mode),unit=arg)
        if detail["unit"] != arg:
            raise ValueError("服务身份变化")
        if not detail.get("source"):
            return "unknown", [], {"main_file_readable":False}, []
        links = detail["links"]
        required = set(links.get("Requires", []) + links.get("Requisite", []))
        after = set(links.get("After", []))
        values = dict(main_file_readable=True, requires=len(required), after=len(after),
                      runtime="unknown")
        values["requires_and_after"] = len(required & after)
        if tool.parent:
            values["reverse_after"] = tool.parent in after
            if values["reverse_after"]:
                codes.add("dependency")
                values["finding"] = "两份主文件存在启动顺序环：甲要求乙且排在乙之后，乙又排在甲之后。仅确认静态冲突，未核对覆盖片段与实际启动事务。"
            else:
                values["finding"] = "主文件未发现这对单元的双向 After，不能排除其他依赖问题。"
        # 仅在本地保留路径。逐跳确认的主文件顺序可以形成长环，不能据此推断运行状态。
        for depth, ancestor in enumerate(reversed(tool.ancestors), 2):
            if ancestor in after:
                codes.add("dependency")
                values["cycle_length"] = depth + 1
                values["finding"] = f"已读取的主文件形成 {depth+1} 个单元的启动顺序环，尚未核对覆盖片段和实际启动事务。"
                break
        if values.get("reverse_after") and "cycle_length" not in values:
            values["cycle_length"] = 2
        for name in sorted(required & after)[:3]:
            if safe_unit(name) and name != arg:
                follow.append(Tool(skill, "追查上一单元必须且先于它启动的依赖，检查启动顺序环", name, arg, tool.ancestors + ((tool.parent,) if tool.parent else ())))
    elif skill == "probe.process":
        process = REGISTRY.invoke(skill, "host", pid=arg)["process"]
        values = {k:process[k] for k in ("cpu_pct","rss_mib","rss_delta_mib","threads","open_fds")
                  if type(process.get(k)) in (float,int) and math.isfinite(process[k])}
        if values.get("cpu_pct",0) >= 90:
            codes.add("cpu")
    elif skill == "probe.network":
        values = REGISTRY.invoke(skill, "host")
        if not values["routes"]:
            codes.add("unreachable")
        if not values["resolvers"]:
            codes.add("dns")
    elif skill in ("probe.startup","probe.service"):
        report = REGISTRY.invoke(skill, "host", **({"unit":arg} if arg else {}))
        units = report["units"]
        failed = report.get("failed")
        values = dict(checked=len(units), failed_dependencies=0, gaps=len(report["gaps"]))
        if failed is not None:
            values["failed_total"] = len(failed)
        if "startup" in report:
            values["startup_timed"] = bool(report["startup"].get("timing"))
        for item in units:
            values["gaps"] += len(item.get("gaps", {}))
            deps = item.get("failed_dependencies") or []
            values["failed_dependencies"] += len(deps)
            if deps:
                codes.add("dependency")
            if item.get("state",{}).get("ActiveState") == "failed":
                codes.add("unit")
            if item.get("state",{}).get("LoadState") == "masked":
                codes.add("masked")
            for signal in item.get("journal",{}).get("signals",{}):
                if signal in SIGNALS:
                    codes.add(SIGNALS[signal])
            follow.extend(Tool("probe.service","追查失败的直接依赖",n,reason="dependency") for n in deps[:3] if safe_unit(n))
        if not codes and values["gaps"]:
            return "unknown", [], values, follow
    elif tool.reason=="card":
        from routing import PROBES, STATIC, compact
        if skill not in PROBES or tool.mode not in PROBES[skill]["modes"]:
            raise ValueError("未注册或场景不匹配")
        if skill in STATIC:
            return (*reader.probe(skill),[])
        if skill=="probe.simulation":
            from skills.probe_ops import SimulationTarget
            return (*compact(REGISTRY.invoke(skill,"simulation",context=SimulationTarget(reader))),[])
        return (*compact(REGISTRY.invoke(skill,"host")),[])
    else:
        raise ValueError("探针未开放")
    return ("clue" if codes else "clear"), sorted(codes & KNOWN), values, follow


def supplement(data, report, fact):
    """补采后仅追加能解释新信号的内置参考卡。它们不产生新的写入权限。"""
    if not fact["codes"]:
        return
    from retrieval import search
    from casebook import eligible
    pack = report["knowledge"]["evidence"]
    scope = {k:pack[k] for k in ("mode","system","version","arch")}
    query = " ".join(c.title for c in eligible(**scope) if set(c.signals).intersection(fact["codes"]))
    if not query:
        return
    row = dict(fact, ref=str(fact["id"]))
    result = search(query, False, [row], **scope)
    for opt in result["options"][:3]:
        if opt.get("source") == "local" or opt["id"].startswith("user."):
            continue
        prior = next((c for c in data["cards"] if c["id"] == opt["id"]), None)
        if prior:
            if not prior["skill"]:
                prior["refs"].append(fact["id"])
            continue
        data["cards"].append(dict(id=opt["id"], title=opt["title"], skill=None,
                                  refs=[fact["id"]], advice=opt["check"], exclude=opt["counter"],
                                  support="专项线索"))


def history_counts(report):
    """只按本地合法单元名统计，模型只看到脱敏计数。"""
    counts = {}
    for row in report.get("history", []):
        name, count = row.get("device"), row.get("count",1)
        if safe_unit(name) and type(count) is int and count > 0:
            counts[name] = min(9999,counts.get(name,0)+count)
    return counts


def rank_tools(tools, facts, counts=None):
    """优先验证直接依赖和命中异常的探针。相同优先级按本轮编号稳定排序。"""
    signals = {code for f in facts if f["status"] in ("risk","clue") for code in f["codes"]}
    match = {
        "probe.network":{"link","route","dns","unreachable","dhcp_timeout","cert","clock","ntp","flap"},
        "probe.process":{"cpu","memory","oom","fd"},
        "probe.startup":{"emergency","init","dependency","unit","masked"},
        "probe.service":{"loop","crash","unit","dependency","masked","override"},
    }
    def priority(tool):
        if tool.parent or tool.reason == "dependency":
            return 0
        if tool.skill == "probe.offline_unit":
            return 1 if tool.reason == "history" else 2
        if signals & match.get(tool.skill,set()):
            return 1 if tool.skill != "probe.startup" else 2
        return 3
    counts = counts or {}
    return sorted(tools, key=lambda i: (priority(tools[i]), -counts.get(tools[i].arg,0), i))


def loop(report, data, refs, transport, validate, reader, trace, progress):
    """单一路径连续只读取证，每一跳独立扣预算。分叉、失败或闭环后交回模型。"""
    deadline = time.monotonic() + BUDGET
    tools = {}
    seen = {}
    def add(options):
        for tool in options:
            key = (tool.skill, tool.arg)
            if key not in seen:
                seen[key] = len(seen)+1
                tools[seen[key]] = tool
            elif tool.parent and seen[key] in tools and not tools[seen[key]].parent:
                # 已在历史候选中但尚未检查，此时才能补充其上游关系。
                tools[seen[key]] = tool
    from routing import routes
    from service_context import annotate, correlations, role
    counts = history_counts(report)
    if report.get("explicit_card"):
        data["explicit_card"] = True
    add(discover(report, reader))
    rounds = 0
    chained = None
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError
        turn = len(trace)
        automatic = chained is not None
        if automatic:
            choice, chained = chained, None
        else:
            data["routes"] = routes(report,data)
            add(linked(report,reader,data))
            order = rank_tools(tools, data["facts"], counts) if turn < MAX_PROBES else []
            preferred = [r for r in data["routes"] if r["source"]=="user_hint"]
            if preferred:
                order.sort(key=lambda i:not (tools[i].parent or tools[i].skill in preferred[0]["probes"]))
            data["tools"] = []
            for i in order:
                t = tools[i]
                item = dict(id=i,purpose=t.label)
                matches = [r["id"] for r in data["routes"] if t.skill in r["probes"]]
                if matches:
                    item["cards"] = matches
                if t.skill == "probe.offline_unit":
                    item["history_count"] = counts.get(t.arg,0)
                    if t.parent:
                        item["parent_evidence"] = next(p["id"] for p in trace if p["target"] == t.parent)
                data["tools"].append(item)
            annotate(data["tools"],tools,report)
            data["remaining"] = MAX_PROBES-turn
            rounds += 1
            # 只扣除本地终端等待用户的时间，模型延迟仍计入总预算。
            from dispatch import Selector
            waited = transport.waited if isinstance(transport,Selector) else None
            reply = transport(data)
            if waited is not None:
                deadline += transport.waited-waited
            if time.monotonic() >= deadline:
                raise TimeoutError
            if not isinstance(reply,dict) or "probe" not in reply:
                result = validate(data, refs, reply)
                if trace and (any(p["status"] == "unknown" for p in trace) or
                              not any(ref.startswith("/agent/probes/") for ref in result["evidence"])):
                    result.update(confidence="低", skills=[])
                # 模型可能在首个分支无环时提交结论，显式保留尚未核对的候选数。
                pending = sum(t.skill == "probe.offline_unit" for t in tools.values())
                if pending and result.get("confidence") == "高":
                    result["confidence"] = "中"
                if report.get("symptom_roles") or report.get("symptom_conflicts"):
                    notes = correlations(report,trace)
                    if data["mode"] in ("offline","local_static") and notes:
                        result["correlations"] = notes
                return dict(result, rounds=rounds, probes=trace, pending_units=pending)
            choice = reply["probe"]
            if (set(reply) not in ({"probe"}, {"probe","compare"}) or
                    type(choice) is not int or choice not in order):
                raise ValueError("探针越界或重复")
            compare = reply.get("compare", [])
            if not isinstance(compare,list) or len(compare)>4 or any(
                    not isinstance(x,str) or not x.strip() or len(x)>80 or not x.isprintable() for x in compare):
                raise ValueError("待验证假设格式错误")
        tool = tools.pop(choice)
        if progress:
            action = "沿依赖继续" if automatic else "补查"
            print(f"  {action} {turn+1}/{MAX_PROBES} · {tool.label}", flush=True)
        if tool.skill != "probe.offline_unit" and tool.mode=="host":
            expected = (report.get("check") or report).get("boot_id")
            if expected and expected != read("/proc/sys/kernel/random/boot_id"):
                raise ValueError("本机启动身份已变化")
        try:
            status,codes,values,follow = run(tool, report if tool.mode=="simulation" else reader)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError, IndexError):
            status,codes,values,follow = "unknown", [], {}, []
        if values.get("cycle_length"):
            follow = []
        add(follow)
        if (tool.skill == "probe.offline_unit" and turn+1 < MAX_PROBES and
                len(follow) == 1 and not values.get("cycle_length") and status == "clear"):
            child = follow[0]
            candidate = seen[(child.skill,child.arg)]
            if tools.get(candidate) == child:
                chained = candidate
        idx = len(data["facts"])+1
        refs[idx] = f"/agent/probes/{turn}"
        scope = "history" if tool.skill=="probe.offline_logs" else data["mode"]
        fact = dict(id=idx, source=tool.skill, scope=scope, status=status, codes=codes,
                    purpose=tool.label, values=values)
        if tool.skill == "probe.offline_unit":
            fact["history_count"] = counts.get(tool.arg,0)
            label = role(tool.arg)
            if label:
                fact["role"] = label
                fact["matches_symptom"] = label in report.get("symptom_roles",())
        if tool.parent:
            fact["parent_evidence"] = next(p["id"] for p in trace if p["target"] == tool.parent)
            if status != "unknown":
                # 只反驳已读链条的闭环，不能据此排除其他分支、覆盖配置或历史故障。
                path = [idx]
                step = fact
                while "parent_evidence" in step:
                    path.append(step["parent_evidence"])
                    step = data["facts"][path[-1]-1]
                length = values.get("cycle_length")
                if length or not follow:
                    data.setdefault("order_checks", []).append(dict(
                        path=list(reversed(path[:length])), cycle=bool(length),
                        scope="仅已读主文件中的这条启动顺序链是否闭环"))
        if compare:
            data["pending"] = compare
        trace.append(dict(fact, cards=[r["id"] for r in data["routes"] if tool.skill in r["probes"]], target=tool.arg, compare=compare, automatic=automatic, round=rounds))
        data["facts"].append(fact)
        supplement(data, report, fact)
        data["latest_probe"] = dict(evidence=idx, observation=values.get("finding", values),
                                    status=status)
