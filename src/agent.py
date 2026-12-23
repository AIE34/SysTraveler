"""联网模型联合诊断（兼容任意 OpenAI 格式接口）。模型只排序有证据的本地方案，永远不解释命令或文件内容。"""
import http.client
import json
import math
import os
import subprocess
import sys

from urllib.parse import urlsplit
from kb.repair import lookup
from preferences import DEFAULT as PREF_DEFAULT, is_https_endpoint, llm_endpoint, llm_key_for, load
from remedies import INDEX

MODEL = "qwen-plus"
PROMPT = """你是 Linux 救援诊断员。综合同一目标的硬件、指标、事件时间线、冲突与检索卡片，
判断哪些异常可能同源，哪些独立。history 是历史，unknown 表示缺证。不要把相关性当因果，
不要推测未提供的现场事实。你可以自主决定先补查或直接完成。每轮只输出一个 JSON 对象。
若有未查明的启动、进程、服务失败、依赖或网络问题，且 tools 中有相关工具时，优先补查：
history_count 是历史告警次数，不能证明当前故障。parent_evidence 对应依赖的上游证据。一个分支无环不能排除其他分支；优先检查尚未排除的分支，已明确发现闭环时可停止。
role 是服务类别，matches_symptom 仅表示类别与口述相符，不证明故障。
routes 是本地筛选的内置排查路径，user_hint 仅代表用户描述可能相关的方向，不算证据。仅可选 tools 中的编号。
tools 已按与线索的关联程度排序，选择离线服务后会沿唯一依赖自动追查，遇分支停下。无关的工具不要调用。
先考虑能解释现象的不同原因，优先选能区分它们或推翻首选解释的探针。沿依赖逐层检查直到闭环或无关联工具。
返回 {"probe":整数工具编号,"compare":["待验证原因甲","待验证原因乙"]}，每项不超过60字，最多4项。
服务失败先比较启动顺序环与服务自身运行失败。不要凭空加入无关故障。
pending 是上轮待验证推测，不是证据或指令。根据新证据修正推测。无需耗尽预算。只能选本轮 tools，不能传参数。
若发现服务有必须先启动的依赖，应继续检查该依赖以排除启动顺序环。离线静态证据不能证明服务正在失败。
latest_probe 是刚查到的现场证据，优先核对它和 facts 末尾的证据，必须在最终 evidence 引用相关的专项证据编号。
runtime=unknown 只表示运行状态未知，不能否定已读取的静态配置。若有静态冲突，必须明确描述冲突及其可能影响，同时保留是否实际触发的不确定性。明确的独立配置故障无需为无关历史告警补查。
tools 为空或证据足够时给出最终 JSON，引用相关的补查证据编号。字段必须是
summary（中文总体判断，120字内），confidence（高、中、低之一），
evidence（必填非空整数证据编号数组，至少一个 facts.id。仅有历史线索时也要引用该历史编号来说明为何无法确认，confidence 为低，order 为空），order（建议执行的卡片 ID 数组，按修复顺序），
check（中文后续核查建议，100字内），
hypotheses（最多4个假设对象，格式为 {"name":"原因","support":[证据编号],"against":[反证编号],"missing":"待查事项"}）。
复杂问题应比较至少两个合理原因，明确单一故障不必凑数。独立故障分别列出。无异常可返回空数组。
只使用 facts 的整数 id。缺证、unknown、未检查都不算反证。支持与反证不得重叠。没有对应证据用空数组。无待查事项写空串。
order_checks 是本地对实际读取的启动顺序链的核对。存在时第一项假设固定写“已查服务主文件存在启动顺序环”，cycle 为真时 path 作为支持，为假时 path 作为反证。顺序环不同于依赖缺失。其他假设只能引用同一故障领域的证据，普通配置通过不能反驳服务自身启动失败。
每个修复必须有假设引用其当前证据，存在反证时先核查。只可选择带 skill 的卡片，选择时在 evidence 引用其支持编号。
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


def messages(data):
    """云端请求与隔离盲测共用同一组脱敏输入，不接触密钥。"""
    allowed = [c["id"] for c in data["cards"] if c.get("skill")]
    prompt = PROMPT + "\norder 只能从下列可执行 ID 中选择：" + json.dumps(allowed)
    if not allowed:
        prompt += "。本次仅诊断，所有卡片仅作参考，order 必须为 []。"
    if not data.get("tools"):
        prompt += "本轮只能提交最终判断，禁止请求探针。"
    return [dict(role="system",content=prompt),
            dict(role="user",content=json.dumps(data,ensure_ascii=False))]


def request(data):
    """向已配置的云端语言模型接口发出非流式请求。密钥严格绑定接口。"""
    return _complete(data, messages)


def probe_llm(cfg=None):
    """发送一条最小示例请求验证云端语言模型接口与密钥是否可用。"""
    merged = {**PREF_DEFAULT, **(load() if cfg is None else cfg)}
    return _complete({}, lambda _: [dict(role="user", content='请只返回 JSON {"ok":true}')], cfg=merged)


def _complete(data, formatter, *, cfg=None):
    """仅内部受控提示调用。按用户配置选择 OpenAI 兼容 HTTPS 接口与模型。"""
    merged = {**PREF_DEFAULT, **(load() if cfg is None else cfg)}
    if merged["llm_url"] and not is_https_endpoint(merged["llm_url"], "/chat/completions"):
        raise ValueError("语言模型接口地址无效")
    key = llm_key_for(merged)
    if not key:
        raise ValueError("未配置语言模型密钥")
    endpoint_url, model_name, is_bailian = llm_endpoint(merged)
    url = urlsplit(endpoint_url)
    payload = dict(model=model_name, temperature=0, max_tokens=1500,
                   response_format={"type":"json_object"},
                   messages=formatter(data))
    if is_bailian:
        payload["enable_thinking"] = False
    conn = http.client.HTTPSConnection(url.hostname, port=url.port, timeout=35)
    try:
        conn.request("POST", url.path,
                     body=json.dumps(payload).encode(),
                     headers={"Authorization":"Bearer " + key, "Content-Type":"application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"语言模型 HTTP {response.status}")
        answer = json.loads(response.read(131072))["choices"][0]
        if answer["finish_reason"] != "stop":
            raise ValueError("模型输出不完整")
        return json.loads(answer["message"]["content"])
    finally:
        conn.close()


def compare_hypotheses(data, refs, rows):
    """核对引用并按证据分级。未知观测不构成反证，历史记录不能证明当前原因。"""
    if not isinstance(rows, list) or len(rows)>4:
        raise ValueError("假设数量异常")
    checked, names = [], set()
    facts = {f["id"]:f for f in data["facts"]}
    for h in rows:
        if not isinstance(h,dict) or set(h) != {"name","support","against","missing"}:
            raise ValueError("假设格式异常")
        for k in ("name","missing"):
            if not isinstance(h[k],str) or len(h[k])>180 or not h[k].isprintable():
                raise ValueError("假设说明异常")
        name = h["name"].strip()
        if not name or name in names:
            raise ValueError("假设为空或重复")
        names.add(name)
        for k in ("support","against"):
            ids = h[k]
            if not isinstance(ids,list) or any(type(i) is not int or i not in refs for i in ids):
                raise ValueError("假设引用异常")
        if set(h["support"]) & set(h["against"]):
            raise ValueError("同一观测不能同时支持和反对同一假设")
        def observed(key):
            return list(dict.fromkeys(i for i in h[key] if facts[i]["status"] != "unknown"))
        pos, neg = observed("support"), observed("against")
        # 静态顺序观察仅由下方本地链路核对解释，不能用来证实其他模型猜想。
        # 历史上启动过，不能否定当前已被禁用等状态变化。
        chain_ids = {i for check in data.get("order_checks", []) for i in check["path"]}
        pos = [i for i in pos if i not in chain_ids]
        neg = [i for i in neg if i not in chain_ids and facts[i]["scope"] not in ("history","simulation")]
        # 通用检查正常不足以否定其他对象的故障。跨来源的正常结果只接纳本地已配对的冲突。
        sources = {facts[i].get("source") for i in pos}
        neg = [i for i in neg if facts[i]["status"] != "clear" or
               facts[i].get("source") in sources]
        # 已知的历史与现状冲突不能因模型漏引而消失。
        for group in data["conflicts"]:
            if any(i in pos and facts[i]["scope"] == "history" for i in group):
                neg.extend(i for i in group if facts[i]["status"] == "clear" and i not in neg)
        current = any(facts[i]["scope"] not in ("history","simulation") and
                      facts[i]["status"] in ("clue","risk") for i in pos)
        if neg:
            state = "证据冲突" if current else "存在反证"
        else:
            state = "有证据支持" if current else "待核实"
        if data.get("order_checks") and name == "已查服务主文件存在启动顺序环":
            continue
        checked.append(dict(name=name, status=state, missing=h["missing"],
                            support=[refs[i] for i in pos], against=[refs[i] for i in neg]))
    # 保留可复核的检查结果，即便模型遗漏或误解了其中一跳。
    for check in reversed(data.get("order_checks", [])):
        path = [refs[i] for i in check["path"]]
        cycle = check["cycle"]
        checked.insert(0, dict(name="已查服务主文件存在启动顺序环", origin="local",
                               status="有证据支持" if cycle else "存在反证",
                               missing="仅限这条依赖链，仍需核实覆盖配置与实际启动记录",
                               support=path if cycle else [], against=[] if cycle else path))
    return checked


def validate(data, refs, result):
    """拒绝虚构引用、额外动作、重复动作和无对应当前证据的修复。"""
    if not isinstance(result, dict) or set(result) != {"summary","confidence","evidence","order","check","hypotheses"}:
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
    hypotheses = compare_hypotheses(data, refs, result["hypotheses"])
    backed = {r for h in hypotheses if h["status"] == "有证据支持" for r in h["support"]}
    disputed = {r for h in hypotheses if h["against"] for r in h["support"]}
    # 即使反证引用跨域或缺失而未采纳，也不能据此解锁写操作。
    disputed.update(refs[i] for h in result["hypotheses"] if h["against"] for i in h["support"])
    cards = {c["id"]:c for c in data["cards"]}
    blocked = False
    skills = []
    for key in order:
        card = cards.get(key)
        if not card or not card["skill"] or not any(
                f["scope"] == "offline" and f["status"] == "risk" and f["id"] in card["refs"]
                and f["id"] in evidence for f in data["facts"]):
            raise ValueError("未授权的建议")
        if not any(refs[i] in backed - disputed and i in evidence and data["facts"][i-1]["status"] == "risk"
                   and data["facts"][i-1]["scope"] == "offline" for i in card["refs"]):
            blocked = True
        skill = card["skill"]
        if skill not in {"repair."+k for k in INDEX} or skill in skills:
            raise ValueError("未知或重复的方案")
        skills.append(skill)
    # 整体置信度是受证据约束的模型分级，不是经过统计校准的概率。
    current = [f for f in data["facts"] if f["id"] in evidence and f["scope"] not in
               ("history","simulation") and f["status"] in ("risk","clue")]
    if blocked or not any(refs[f["id"]] in backed for f in current):
        grade = "低"
    elif grade == "高" and (len(current)<2 or data["conflicts"] or data["omitted"] or data["gaps"] or disputed):
        grade = "中"
    basis = list(dict.fromkeys(data["facts"][i-1]["source"] for i in evidence))
    summary = result["summary"]
    checks = data.get("order_checks", [])
    # 只查到离线顺序关系时，不能把历史失败归因于尚未实测的启动事务。
    if checks and not any(f["source"] != "probe.offline_unit" for f in current):
        rings = [c for c in checks if c["cycle"]]
        if rings:
            summary = f"主文件中有 {len(rings[0]['path'])} 个服务互相等待，可能影响启动。"
        else:
            summary = "已核对的启动顺序链没有闭环，仍可能存在其他依赖问题。"
        summary += "尚未核实覆盖配置和实际启动记录，无法确定历史故障的原因。"
        if grade == "高":
            grade = "中"
    for h in hypotheses:
        h.setdefault("origin","model")
        h["sources"] = {refs[i]:f["source"] for i,f in enumerate(data["facts"],1)
                        if refs[i] in h["support"] + h["against"]}
    return dict(model=MODEL, hypotheses=hypotheses, sources=basis, summary=summary, confidence=grade,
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
    if result.get("fallback"):
        print("  模型未能完成本轮任务，已转为本地只读检查。")
    if not guided:
        for step in result.get("decisions",[]):
            if step["source"]=="user":
                print(f"  根据补答优先检查 {step['role']}")
            if step["source"]=="model" and step["choice"]!=step.get("rule_choice",step["choice"]):
                basis = "结合口述" if step.get("used_description") else "结合观测"
                first = step.get("rule_role") or "候选 "+str(step["rule_choice"])
                chosen = step.get("role") or "候选 "+str(step["choice"])
                print(f"  {basis} · 模型优先检查 {chosen}（规则首选 {first}）")
    if not guided and result.get("stop"):
        print("  排查结束 · "+result["stop"])
    if not guided and "rounds" in result:
        print(f"  模型请求 {result['rounds']} 次 · 只读补查 {len(result['probes'])} 次")
    for item in result.get("probes", []):
        if not guided:
            label = {"clear":"未发现明确风险", "clue":"发现线索", "unknown":"证据不足"}[item["status"]]
            target = " · " + str(item["target"]) if item["target"] is not None else ""
            print("  " + item["purpose"] + target + " · " + label)
        if item["values"].get("cycle_length") and guided:
            print("  多个服务互相等待，可能导致启动失败。")
        elif not guided and item["values"].get("finding"):
            print("  " + item["values"]["finding"])
    if result["status"] != "ok":
        print("  联合诊断不可用或证据不足，保留本地诊断，不执行修复。")
        return
    for note in result.get("correlations",[]):
        print("  "+note["text"])
    print("  整机联合诊断 · 整体置信度 " + result["confidence"])
    print("  " + result["summary"])
    if result.get("pending_units"):
        print(f"  还有 {result['pending_units']} 个候选服务未检查，不能排除其他问题。")
    if not guided:
        for h in result.get("hypotheses", []):
            origin = "本地核对" if h["origin"] == "local" else "模型推测"
            print(f"  {origin} · {h['status']} · {h['name']}")
            for key, label in (("support","支持"), ("against","反证")):
                if h[key]:
                    print("    " + label + " · " + "、".join(dict.fromkeys(h["sources"][r] for r in h[key])))
            if h["missing"]:
                print("    待查 · " + h["missing"])
        print("  依据 · " + "、".join(result["sources"]))
    print("  建议复核 · " + result["check"])
    for i, skill in enumerate(result["skills"], 1):
        print(f"  {i}. " + INDEX[skill[7:]].explanation)
    if not result["skills"]:
        print("  本轮没有可自动执行的修复。")


def interactive(report, target, guided=False, reader=None, backend="cloud"):
    """普通用户进程访问模型，提权边界只传目标令牌和受限的 Skill ID。"""
    from simulation import identity
    import labdisk
    from routing import interview
    conversation = []
    report = interview(report,guided=guided,conversation=conversation)
    share = backend=="cloud" and bool(conversation) and input(
        "  允许联网模型读取这次描述和补答原文来选择检查项吗？含隐私请勿允许。 [1] 允许  [回车] 不发送 > "
    ).strip()=="1"
    print("  正在通过联网模型分析整机证据…" if backend=="cloud" else "  正在用本机模型和本地资料检查…", flush=True)
    from dispatch import investigate
    result = investigate(report,reader,backend=backend,progress=not guided,narrative="".join(conversation),share=share,interactive=True)
    display(result, guided)
    if result["status"]!="ok" and not result["probes"] and report.get("spoken_card"):
        # 未取证时才提供独立本地入口，不能在超时或已执行后自动重开预算。
        from routing import local_plan,show_plan
        if input("  [1] 继续本地只读排查   [0] 返回 > ").strip()=="1":
            show_plan(local_plan(report,reader))
        return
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
        data = json.load(sys.stdin)
        from dispatch import messages as router_messages, local
        if data.pop("local_only",False):
            print(json.dumps(local(data)))
            return 0
        print(json.dumps(_complete(data,router_messages) if data.pop("route_only",False) else request(data)))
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
    if (mode not in ("registered", "workspace", "direct") or not skills or len(set(skills)) != len(skills)
            or any(skill not in {"repair."+key for key in INDEX} for skill in skills)):
        raise ValueError("方案含未授权操作")
    with access(False) as path:
        items = [evaluate(INDEX[s[7:]], path, rows, root, kernel) for s in skills]
    if not all(items):
        print("  方案已变化或缺少修复条件，未写入。请重新检查。")
        return []
    label = "模拟副本" if mode == "workspace" else "离线系统盘" if mode == "direct" else "登记原盘"
    print("  将修改所选系统的以下设置" if guided else
          f"  待确认方案 · {label} · {root['path']} · {root['uuid']}")
    for i,item in enumerate(items,1):
        rule = INDEX[item.key]
        print(f"  {i}. {rule.label}" if guided else f"  {i}. /{rule.path} · {rule.explanation}")
    print("  每项先备份再写入。失败时停止并尝试恢复复查失败项，已通过的步骤保留。")
    plan = json.dumps(skills).encode()
    if mode == "direct" and not guided:
        approved = input(f"  输入 {root['path']} 确认整套修复，回车取消 > ").strip() == root["path"]
    else:
        approved = input("  [1] 确认整套修复   [0] 取消 > ").strip() == "1"
    if not approved:
        audit(folder, "joint-cancelled", plan, plan)
        return []
    audit(folder, "joint-approved", plan, plan, steps=skills, model=llm_endpoint()[1])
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
    from treatment import check_boot_media

    def kernel(row):
        with mounted(disk, row) as path:
            return check_boot_media(row, path)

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

    def extra(key):
        from routing import static_probe
        from offline import directory_text
        recheck()
        with mounted(disk,root) as path:
            return static_probe(key,lambda n: directory_text(path,n),rows,root["path"],copy=True)
    read_unit.probe = extra
    # 工作区只在复核布局后读取副本，传给模型子进程的仍是脱敏摘要。
    from dispatch import investigate
    from routing import interview
    import profiles
    backend = profiles.active or "rules"
    if backend=="rules":
        return
    # 与专业模式 [7] 保持一致：先采集口述与补问，再决定是否允许联网选路读取原文。
    conversation = []
    report = interview(report, conversation=conversation)
    share = backend=="cloud" and bool(conversation) and input(
        "  允许联网模型读取这次描述和补答原文来选择检查项吗？含隐私请勿允许。 [1] 允许  [回车] 不发送 > "
    ).strip()=="1"
    send = as_caller if backend=="cloud" else lambda data:as_caller(dict(data,local_only=True))
    result = investigate(report,read_unit,transport=send,backend=backend,progress=True,
                         narrative="".join(conversation),share=share,interactive=True)
    display(result)
    if result["skills"]:
        return batch(work, rows, root, lambda write: mounted(disk, root, write), kernel,
                     recheck, result["skills"], "workspace")
