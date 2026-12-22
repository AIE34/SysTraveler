"""百炼联合诊断。模型只排序有证据的本地方案，永远不解释命令或文件内容。"""
import http.client
import json
import math
import os
import subprocess
import sys

from kb.repair import lookup
from preferences import load, key_for
from remedies import INDEX

MODEL = "qwen-plus"
PROMPT = """你是 Linux 救援诊断员。综合同一目标的硬件、指标、事件时间线、冲突与检索卡片，
判断哪些异常可能同源，哪些独立。history 是历史，unknown 表示缺证。不要把相关性当因果，
不要推测未提供的现场事实。你可以自主决定先补查或直接完成。每轮只输出一个 JSON 对象。
若有未查明的启动、进程、服务失败、依赖或网络问题，且 tools 中有相关工具时，优先补查：
只返回 {"probe":整数工具编号}，不要其他字段。只能选本轮 tools，不能传参数。
若发现服务有必须先启动的依赖，应继续检查该依赖以排除启动顺序环。离线静态证据不能证明服务正在失败。
latest_probe 是刚查到的现场证据，优先核对它和 facts 末尾的证据，必须在最终 evidence 引用相关的专项证据编号。
runtime=unknown 只表示运行状态未知，不能否定已读取的静态配置。若有静态冲突，必须明确描述冲突及其可能影响，同时保留是否实际触发的不确定性。明确的独立配置故障无需为无关历史告警补查。
tools 为空或证据足够时给出最终 JSON，引用相关的补查证据编号。字段必须是
summary（中文总体判断，120字内），confidence（高、中、低之一），
evidence（支持判断的整数证据编号数组），order（建议执行的卡片 ID 数组，按修复顺序），
check（中文后续核查建议，100字内）。只可选择带 skill 的卡片，选择时在 evidence 引用其支持编号。
可独立修复的当前配置风险应一并列入，待核实的历史线索不要执行。证据不足时 order 为空。
说明用自然中文，不复述字段名或数字编号。区分已观察到的事实和推测。不要生成命令、要求用户输入或宣称修复成功。"""


def packet(report):
    """只传数字、受控枚举、内置卡片与相对时间。编号映射仅在本地保留。"""
    from overview import utc
    from skills import REGISTRY
    from evidence import KNOWN, SCOPE
    knowledge = report["knowledge"]
    if knowledge["status"] in ("disabled", "unavailable"):
        raise ValueError("请先启用知识检索并重新诊断")
    summary = knowledge["overview"]
    records = knowledge["evidence"]["records"]
    refs = {}
    facts = []
    cards = []
    context = {k: summary[k] for k in ("mode", "system", "arch", "version")}
    if context["mode"] not in SCOPE:
        raise ValueError("无有效诊断范围")
    base = utc(summary.get("checked"))
    sensors = {s["id"] for s in REGISTRY.catalog(detect_only=True)}
    sensors.update(("history", "sampling", "unit.journal", "serial"))
    ordered = sorted(records, key=lambda r: (not bool(r["codes"]), r["scope"] == "history"))
    for row in ordered[:96]:
        idx = len(facts)+1
        refs[row["ref"]] = idx
        when = utc(row["time"])
        if row["status"] not in ("risk", "clear", "unknown", "clue") or row["scope"] not in (
                "history","offline","check","live","simulation","local_static"):
            raise ValueError("证据类型异常")
        facts.append(dict(id=idx, status=row["status"], scope=row["scope"],
                          source=row["source"] if row["source"] in sensors else "other",
                          codes=[c for c in row["codes"] if c in KNOWN],
                          seconds=(when-base).total_seconds() if when and base else None))
    def ids(values):
        return [refs[r] for r in values if r in refs]
    for option in knowledge.get("options", []):
        if option.get("source") == "local" or option["id"].startswith("user."):
            continue
        plan = lookup(option["id"], **context)
        skill = plan["related_skill"]
        support = ids(option["refs"])
        if not support:
            continue
        if (context["mode"] != "offline" or not option["current"] or
                skill not in report.get("repair_candidates", [])):
            skill = None
        cards.append(dict(id=option["id"], title=option["title"], refs=support,
                          support=option["confidence"], exclude=option["counter"],
                          advice=plan["guidance"], verify=plan["verification"], skill=skill))
    if not facts:
        raise ValueError("没有可供联合诊断的证据")
    def numeric(data):
        return {k:v for k,v in data.items() if type(v) in (int,float) and math.isfinite(v)}
    data = dict(mode=context["mode"], hardware=numeric(summary["hardware"]),
                metrics={k:numeric(v) for k,v in summary["metrics"].items()},
                facts=facts, gaps=len(summary["gaps"]), omitted=len(records)-len(facts),
                links=[dict(refs=ids(h["refs"]), hint=h["hypothesis"]) for h in summary["hypotheses"]],
                conflicts=[ids(c["refs"]) for c in summary["conflicts"]], cards=cards)
    for k in ("system","arch"):
        if context[k] in ("ubuntu","debian","openeuler","x86_64","aarch64"):
            data[k] = context[k]
    return data, {i:r for r,i in refs.items()}


def request(data):
    """只向百炼北京区发出非流式请求。自定义向量接口的密钥不得复用。"""
    cfg = load()
    key = key_for(cfg) if not cfg["url"] else os.getenv("DASHSCOPE_API_KEY")
    if not key:
        raise ValueError("未配置百炼密钥")
    allowed = [c["id"] for c in data["cards"] if c.get("skill")]
    prompt = PROMPT + "\norder 只能从下列可执行 ID 中选择：" + json.dumps(allowed)
    if not allowed:
        prompt += "。本次仅诊断，所有卡片仅作参考，order 必须为 []。"
    if not data.get("tools"):
        prompt += "本轮只能提交最终判断，禁止请求探针。"
    payload = dict(model=MODEL, temperature=0, enable_thinking=False, max_tokens=800,
                   response_format={"type":"json_object"},
                   messages=[dict(role="system", content=prompt),
                             dict(role="user", content=json.dumps(data, ensure_ascii=False))])
    conn = http.client.HTTPSConnection("dashscope.aliyuncs.com", timeout=35)
    try:
        conn.request("POST", "/compatible-mode/v1/chat/completions",
                     body=json.dumps(payload).encode(),
                     headers={"Authorization":"Bearer " + key, "Content-Type":"application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"百炼 HTTP {response.status}")
        answer = json.loads(response.read(131072))["choices"][0]
        if answer["finish_reason"] != "stop":
            raise ValueError("模型输出不完整")
        return json.loads(answer["message"]["content"])
    finally:
        conn.close()


def validate(data, refs, result):
    """拒绝虚构引用、额外动作、重复动作和无对应当前证据的修复。"""
    if not isinstance(result, dict) or set(result) != {"summary","confidence","evidence","order","check"}:
        raise ValueError("格式异常")
    for k in ("summary","check"):
        text = result[k]
        if not isinstance(text,str) or not text.strip() or len(text)>300 or not text.isprintable():
            raise ValueError("说明异常")
    grade = result["confidence"]
    evidence, order = result["evidence"], result["order"]
    if (grade not in ("高","中","低") or not isinstance(evidence,list) or not evidence or
            any(type(i) is not int or i not in refs for i in evidence) or
            not isinstance(order,list) or len(order)>len(INDEX)):
        raise ValueError("引用异常")
    cards = {c["id"]:c for c in data["cards"]}
    skills = []
    for key in order:
        card = cards.get(key)
        if not card or not card["skill"] or not any(
                f["scope"] == "offline" and f["status"] == "risk" and f["id"] in card["refs"]
                and f["id"] in evidence for f in data["facts"]):
            raise ValueError("未授权的建议")
        skill = card["skill"]
        if skill not in {"repair."+k for k in INDEX} or skill in skills:
            raise ValueError("未知或重复的方案")
        skills.append(skill)
    # 整体置信度是受证据约束的模型分级，不是经过统计校准的概率。
    current = [f for f in data["facts"] if f["id"] in evidence and f["scope"] not in
               ("history","simulation") and f["status"] in ("risk","clue")]
    if not current:
        grade = "低"
    elif grade == "高" and (len(current)<2 or data["conflicts"] or data["omitted"] or data["gaps"]):
        grade = "中"
    basis = list(dict.fromkeys(data["facts"][i-1]["source"] for i in evidence))
    return dict(model=MODEL, sources=basis, summary=result["summary"], confidence=grade,
                evidence=[refs[i] for i in evidence], check=result["check"],
                skills=skills if grade != "低" else [], status="ok")


def diagnose(report, transport=None, *, reader=None, progress=False):
    from investigation import loop
    trace = []
    try:
        data, refs = packet(report)
        return loop(report, data, refs, transport or request, validate, reader, trace, progress)
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, IndexError, AttributeError,
            http.client.HTTPException, subprocess.SubprocessError, RecursionError):
        return dict(status="unavailable", skills=[], probes=trace)


def display(result, guided=False):
    for item in result.get("probes", []):
        if not guided:
            label = {"clear":"未发现明确风险", "clue":"发现线索", "unknown":"证据不足"}[item["status"]]
            target = " · " + str(item["target"]) if item["target"] is not None else ""
            print("  " + item["purpose"] + target + " · " + label)
        if item["values"].get("reverse_after") and guided:
            print("  两个服务都在等对方先启动，可能导致启动失败。")
        elif not guided and item["values"].get("finding"):
            print("  " + item["values"]["finding"])
    if result["status"] != "ok":
        print("  联合诊断不可用或证据不足，保留本地诊断，不执行修复。")
        return
    print("  整机联合诊断 · 整体置信度 " + result["confidence"])
    print("  " + result["summary"])
    if not guided:
        print("  依据 · " + "、".join(result["sources"]))
    print("  建议复核 · " + result["check"])
    for i, skill in enumerate(result["skills"], 1):
        print(f"  {i}. " + INDEX[skill[7:]].explanation)
    if not result["skills"]:
        print("  本轮没有可自动执行的修复。")


def interactive(report, target, guided=False, reader=None):
    """普通用户进程访问模型，提权边界只传目标令牌和受限的 Skill ID。"""
    from simulation import identity
    import labdisk
    print("  正在通过百炼分析整机证据…", flush=True)
    result = diagnose(report, reader=reader, progress=not guided)
    display(result, guided)
    if not result["skills"] or "device" not in target or report.get("mode") != "offline":
        return
    return labdisk.main(["agent", identity(target), *result["skills"]] + (["--simple"] if guided else []))


def as_caller(data):
    """模拟工作区已提权。仅在恢复到调用者身份后读取其密钥并联网。"""
    import pwd
    uid = int(os.environ.get("SUDO_UID", "0"))
    if uid == 0:
        raise ValueError("请以普通用户启动 syst")
    account = pwd.getpwuid(uid)
    child = subprocess.run([sys.executable, "-I", sys.argv[0], "_joint"],
                           input=json.dumps(data).encode(), capture_output=True,
                           user=uid, group=account.pw_gid, extra_groups=[], cwd="/",
                           env={"HOME":account.pw_dir, "PATH":"/usr/bin:/bin"},
                           check=True, timeout=45)
    return json.loads(child.stdout)


def worker():
    try:
        print(json.dumps(request(json.load(sys.stdin))))
        return 0
    except Exception:
        return 1


def batch(folder, rows, root, access, kernel, recheck, skills, mode, guided=False):
    """审批对象是本地完整方案。前一步可能改变后续前提，方案变化时停止。"""
    from offline import collect, directory_text, new_report
    from repair import audit
    from skills import REGISTRY
    from skills.operations import RepairTarget
    from treatment import evaluate
    if (mode not in ("registered", "workspace") or not skills or len(set(skills)) != len(skills)
            or any(skill not in {"repair."+key for key in INDEX} for skill in skills)):
        raise ValueError("方案含未授权操作")
    with access(False) as path:
        items = [evaluate(INDEX[s[7:]], path, rows, root, kernel) for s in skills]
    if not all(items):
        print("  方案已变化或缺少修复条件，未写入。请重新检查。")
        return []
    label = "模拟副本" if mode == "workspace" else "登记原盘"
    print("  将修改所选系统的以下设置" if guided else
          f"  待确认方案 · {label} · {root['path']} · {root['uuid']}")
    for i,item in enumerate(items,1):
        rule = INDEX[item.key]
        print(f"  {i}. {rule.label}" if guided else f"  {i}. /{rule.path} · {rule.explanation}")
    print("  每项先备份再写入。失败时停止并尝试恢复复查失败项，已通过的步骤保留。")
    plan = json.dumps(skills).encode()
    if input("  [1] 确认整套修复   [0] 取消 > ").strip() != "1":
        audit(folder, "joint-cancelled", plan, plan)
        return []
    audit(folder, "joint-approved", plan, plan, steps=skills, model=MODEL)
    completed = []
    try:
        for item,skill in zip(items, skills):
            ctx = RepairTarget(mode, folder, rows, root, access, kernel, recheck, False, item,
                               approved=item)
            if not REGISTRY.invoke(skill, mode, context=ctx):
                raise ValueError("操作未完成")
            completed.append(skill)
            print("  已回读验证 · " + INDEX[item.key].label)
        recheck()
        with access(False) as path:
            report = collect(new_report("offline", root["path"], label), rows,
                             lambda name: directory_text(path, name))
            if any(evaluate(INDEX[i.key], path, rows, root, kernel) is not False for i in items):
                raise ValueError("最终复查未通过")
        print("  修复后复诊 · " + report["assessment"])
        for risk in report["risks"]:
            print("  仍需处理 · " + (risk if risk.isprintable() else ascii(risk)))
        print("  已验证目标配置，运行效果仍需启动确认。")
        audit(folder, "joint-verified", plan, plan, steps=completed, remaining=len(report["risks"]))
        return completed
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt):
        audit(folder, "joint-stopped", plan, plan, steps=completed)
        print(f"  已停止，已通过 {len(completed)}/{len(items)} 项。请复查目标。")
        raise


def workspace_plan(work, disk, rows, root):
    """仅把脱敏材料交给普通用户身份的模型进程，副本写入仍交给注册操作。"""
    from knowledge import enrich
    from repair import layout, mounted
    from workspace import static_report
    from treatment import has_kernel

    def kernel(row):
        with mounted(disk, row) as path:
            return has_kernel(path)

    def recheck():
        if layout(work) != (disk, rows, root):
            raise ValueError("副本布局变化")

    report = enrich(static_report(disk, rows, root), False)
    def read_unit(name):
        from offline import directory_text
        from unitfiles import static_unit
        recheck()
        with mounted(disk, root) as path:
            return static_unit(name, lambda n: directory_text(path, n), report.get("history", []))

    result = diagnose(report, as_caller, reader=read_unit, progress=True)
    display(result)
    if result["skills"]:
        return batch(work, rows, root, lambda write: mounted(disk, root, write), kernel,
                     recheck, result["skills"], "workspace")
