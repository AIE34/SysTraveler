"""连接内置排查卡和只读工具。口述只在本地检索，不充当系统观测或修复授权。"""
from casebook import eligible
from kb.model import MODE_MAP, PROBES
from kb.repair import lookup
from skills import REGISTRY

STATIC = frozenset(("probe.offline_fstab", "probe.offline_boot",
                    "probe.offline_config", "probe.offline_logs"))


def scope(report):
    pack = report["knowledge"]["evidence"]
    return {k:pack[k] for k in ("mode","system","arch","version")}


def suggest(report, text):
    """重新套用诊断场景限制，手工浏览允许的未知平台特例不能自动调度。"""
    from retrieval import search
    context = scope(report)
    cards = {c.key:c for c in eligible(**context)}
    rows = search(text[:1000], False, **context)["options"]
    return [cards[r["id"]] for r in rows if r["source"] != "local" and r["id"] in cards]


def interview(report, text=None, *, guided=False, conversation=None):
    """仅保留内置编号和功能类别。补答可调整排序，不能增加证据或操作权限。"""
    if report.get("knowledge",{}).get("status") in ("disabled","unavailable",None):
        return report
    manual = text is None
    if manual:
        text = input("  遇到了什么问题？直接回车跳过 > ").strip()
    if not text.strip():
        return report
    from service_context import parse, role
    query,roles,conflicts = parse(text)
    def match(query,roles):
        cards = suggest(report,query) if query else []
        # 当服务类别与本轮告警相符时，避免短语的弱命中把数据库等带到无关配置卡。
        if roles:
            from investigation import safe_unit
            observed = {role(row["device"]) for row in report.get("history",[]) if safe_unit(row.get("device"))}
            observed.update(role(row.get("unit")) for row in (report.get("check") or report).get("unit_details",[]) if safe_unit(row.get("unit")))
            direct = {"远程登录":"network.ssh", "时间同步":"clock.sync",
                      "域名解析":"network.dns", "定时任务":"service.timer"}
            preferred = [direct[r] for r in roles if r in direct]
            if not cards or observed.intersection(roles) or (None in observed and not preferred):
                preferred.append("service.failed")
            index = {c.key:c for c in eligible(**scope(report))}
            if preferred and (not cards or not cards[0].key.startswith("service.")):
                cards = [index[k] for k in preferred if k in index] + [c for c in cards if c.key not in preferred]
        return cards
    cards = match(query,roles)
    if manual and conversation is not None:
        if not cards or not roles:
            question = "具体哪一步出错？换个方式还能用吗？"
        else:
            question = cards[0].questions[0] if cards[0].questions else "出错前后有什么变化？"
        answer = input("  "+question+"（回车跳过） > ").strip()
        if answer:
            text = text[:600]+"，"+answer[:390]
            query,roles,conflicts = parse(text)
            cards = match(query,roles) or cards
        conversation.append(text[:1000])
    if not cards:
        if manual:
            print("  暂未匹配到相关问题，继续检查系统。")
        return report
    if manual and conversation is None and cards[0].questions:
        answer = input("  "+cards[0].questions[0]+"（回车跳过） > ").strip()
        if answer:
            query,roles,conflicts = parse(text[:600]+"，"+answer[:390])
            cards = match(query,roles) or cards
    selected = cards[0]
    if manual and not guided:
        for n,card in enumerate(cards[:5],1):
            print(f"  [{n}] {card.title}")
        choice = input("  选择排查方向（回车推荐，0 跳过） > ").strip()
        explicit = bool(choice)
        choice = choice or "1"
        if choice not in [str(n) for n in range(1,min(5,len(cards))+1)]:
            if conversation is not None:
                conversation.clear()
            return report
        selected = cards[int(choice)-1]
    if manual:
        print("  优先检查 · "+selected.title)
        if not guided:
            print("  "+selected.route)
    routed = dict(report, spoken_card=selected.key)
    if manual and not guided:
        routed["explicit_card"] = explicit
    if roles and (not manual or guided or selected==cards[0]):
        routed["symptom_roles"] = roles
    if conflicts:
        routed["symptom_conflicts"] = conflicts
    return routed


def routes(report, data):
    context = scope(report)
    selected = report.get("spoken_card") or report.get("chosen_card")
    index = {c.key:c for c in eligible(**context)}
    keys = [selected]+[c["id"] for c in data["cards"]]
    return [dict(id=k, title=index[k].title, route=index[k].route,
                 source="user_hint" if k==report.get("spoken_card") else "retrieval",
                 probes=index[k].hints(context["mode"])["probes"])
            for k in dict.fromkeys(keys) if k in index]


def static_probe(key, read, rows, target, mode="offline", copy=False):
    """服务端仅分派四种固定读取，不接受文件路径、命令或写入 Skill。"""
    from skills.probe_ops import StaticTarget
    if not isinstance(key,str) or key not in STATIC or mode not in ("offline","local_static"):
        raise ValueError("不支持的静态探针")
    ctx = StaticTarget(read,mode=mode,rows=rows,target=target,copy=copy)
    return compact(REGISTRY.invoke(key,mode,context=ctx))


def compact(raw):
    """只回传计数和已登记信号。历史日志、模拟信号由调用方保持独立来源。"""
    from evidence import KNOWN, SIGNALS
    values = {"gaps":len(raw.get("gaps",()))}
    signals = raw.get("codes") or raw.get("signals") or ()
    if not signals:
        signals = raw.get("journal",{}).get("signals",{})
    codes = {SIGNALS.get(s,s) for s in signals}
    codes.update(raw.get("pressure_codes",()))
    for k in ("blocked_count","zombies","max_temp_c","thermal_readings","interfaces_sampled",
              "tcp_listen_count","rules_checked","resolv_nameservers","silent_seconds","swap_active","dpkg_pending_updates"):
        value = raw.get(k)
        if type(value) in (int,float) and 0<=value<=10**12:
            values[k] = value
    for key,code in (("space_alerts","space"),("inode_alerts","inode"),("readonly_paths","readonly"),
                     ("tmpfs_alerts","tmpfs_full"),("deleted_open","deleted_open")):
        if isinstance(raw.get(key),list):
            values[key] = len(raw[key])
            if raw[key]:
                codes.add(code)
    for key in ("error_deltas","lock_files_present","rpm_repo_files"):
        if isinstance(raw.get(key),(dict,list,tuple)):
            values[key] = len(raw[key])
    for item in raw.get("error_deltas",[]):
        if isinstance(item,dict) and item.get("code") in ("rx_errors","tx_errors"):
            codes.add(item["code"])
    if raw.get("dpkg_pending_updates"):
        codes.add("dpkg")
    if raw.get("blocked_count"):
        codes.add("host.blocked")
    if raw.get("zombies"):
        codes.add("zombies")
    if raw.get("raid",{}).get("degraded"):
        codes.add("raid")
    if raw.get("raid",{}).get("faulty_members"):
        codes.add("member")
    if "selinux" in raw:
        values["enforcing"] = raw["selinux"]=="enforcing"
    if "conntrack" in raw and isinstance(raw["conntrack"],dict):
        pct = raw["conntrack"].get("used_pct")
        if type(pct) in (int,float) and 0<=pct<=100:
            values["conntrack_pct"] = pct
            if pct>=90:
                codes.add("conntrack")
    if raw.get("copy") is True:
        values["copy"] = True
    if raw.get("status")=="risk":
        values["risk_detected"] = True
    codes = sorted(codes & KNOWN)
    status = "clue" if codes or raw.get("status") in ("risk","clue") else (
        "unknown" if raw.get("status")=="unknown" or values["gaps"] or
        (len(values)==1 and not raw.get("status")) else "clear")
    return status,codes,values


def local_plan(report, reader=None):
    """与模型共用候选、预算和复核，只按脚本排序执行关联探针，不生成写操作。"""
    from agent import packet
    from investigation import loop
    data, refs = packet(report)
    trace = []
    chosen = report.get("chosen_card") or report.get("spoken_card")
    def choose(view):
        for item in view["tools"]:
            matches = item.get("cards",[])
            if item.get("matches_symptom") or (chosen in matches if chosen else matches) or item.get("parent_evidence"):
                return {"probe":item["id"]}
        return {}
    def finish(view, refs, reply):
        related = {c["id"] for c in view["cards"] if c["support"]=="专项线索"}
        return dict(status="local",evidence=[refs[p["id"]] for p in trace],skills=[],
                    routes=[r for r in view["routes"] if not chosen or r["id"]==chosen or r["id"] in related])
    result = loop(report,data,refs,choose,finish,reader,trace,False)
    # 本地排查挂在 investigation 下，共用调度器内部使用的 agent 前缀在此换回实际路径。
    for owner,key in [(result,"evidence")]+[(note,"refs") for note in result.get("correlations",[])]:
        owner[key] = [ref.replace("/agent/probes/","/investigation/probes/",1) for ref in owner[key]]
    result["guides"] = [lookup(item["id"], **scope(report)) for item in result["routes"]]
    return result


def describe(report,text,reader,use_model,as_json):
    routed = interview(report,text)
    if not use_model:
        routed["investigation"] = (local_plan(routed,reader) if routed.get("spoken_card") else
                                    dict(status="no_match",skills=[],probes=[],routes=[],guides=[]))
        if not as_json:
            show_plan(routed["investigation"])
    return routed


def show_plan(result):
    for note in result.get("correlations",[]):
        print("  "+note["text"])
    if not result["routes"]:
        print("  暂无匹配的排查方向。")
        return
    for p in result["probes"]:
        state = {"clear":"未见明确异常","clue":"发现线索","unknown":"证据不足"}[p["status"]]
        print(f"  {p['purpose']} · {state}  " + "、".join(p["codes"]))
        if p["values"].get("finding"):
            print("  "+p["values"]["finding"])
    if not result["probes"]:
        print("  本轮没有可安全运行的相关探针。")
    for card,guide in zip(result["routes"][:3],result["guides"]):
        print("  "+card["title"]+" · "+card["route"])
        if guide["related_skill"]:
            print("  关联修复 · "+guide["related_skill"]+"（需独立检出并批准）")
        print("  处理前提 · "+guide["prerequisite"])
        print("  参考处理 · "+guide["guidance"])
        print("  验证 · "+guide["verification"])
    print("  以上仅供排查，未修改系统。")
