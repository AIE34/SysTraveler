"""脚本控制只读调查的预算和停止。模型只能在本轮候选中选一个编号。"""
import http.client
import json
import os
import subprocess

ERRORS = (ValueError, RuntimeError, OSError, KeyError, TypeError, IndexError,
          AttributeError, http.client.HTTPException, subprocess.SubprocessError, RecursionError)


def messages(view):
    """不传原文、服务名、路径、修复参数或个人卡。"""
    payload = dict(tools=view["tools"],remaining=view["remaining"],
                   hints=[r["title"] for r in view.get("routes",[]) if r["source"]=="user_hint"],
                   facts=[{k:f[k] for k in ("id","source","scope","status","codes","parent_evidence","values","role","matches_symptom")
                           if k in f} for f in view["facts"] if f["codes"] or "values" in f])
    return [dict(role="system",content=(
        '选择最能区分故障原因的下一项检查。优先追查已发现的依赖和与现象一致的线索。'
        '历史次数不能证明当前故障。只返回 JSON {"probe":整数}，整数必须取自 tools 的 id。')),
        dict(role="user",content=json.dumps(payload,ensure_ascii=False))]


def local(view):
    """本地选路只请求回环地址，不使用云端凭据，也不会改发云端。"""
    conn = http.client.HTTPConnection("127.0.0.1",8080,timeout=15)
    try:
        body = dict(model=os.getenv("SYST_LOCAL_MODEL","local"),messages=messages(view),
                    temperature=0,max_tokens=40,response_format={"type":"json_object"})
        conn.request("POST","/v1/chat/completions",body=json.dumps(body),
                     headers={"Content-Type":"application/json"})
        response = conn.getresponse()
        if response.status!=200:
            raise ValueError("本地模型不可用")
        return json.loads(json.loads(response.read(32768))["choices"][0]["message"]["content"])
    finally:
        conn.close()


class Selector:
    """单次调查共用一个状态。失败后停止模型请求，不重置探针或重新读取。"""
    def __init__(self, ask):
        self.ask = ask
        self.calls = 0
        self.fallback = False
        self.steps = []
        self.stop = ""

    def __call__(self, view):
        if any(c["cycle"] for c in view.get("order_checks",[])):
            self.stop = "已核实静态启动顺序环"
            return {}
        tools = view["tools"]
        if view.get("mode") in ("live","check") and not view.get("routes") and not any(
                f["status"] in ("clue","risk") for f in view["facts"]):
            self.stop = "初筛未发现待查线索"
            return {}
        if not tools:
            self.stop = "达到补查上限" if not view["remaining"] else "候选已查完"
            return {}
        # 先沿已查出的上游追查，不在此时转向无关历史告警。
        children = [t for t in tools if "parent_evidence" in t]
        hints = {r["id"] for r in view.get("routes",[]) if r["source"]=="user_hint"}
        focused = [t for t in tools if hints.intersection(t.get("cards",[]))]
        relevant = [t for t in tools if t.get("matches_symptom")]
        options = children or relevant or focused or tools
        ids = [t["id"] for t in options]
        choice, source = ids[0], "rule"
        if len(ids)>1 and not self.fallback and self.ask:
            self.calls += 1
            try:
                reply = self.ask(dict(view,tools=options))
                if (not isinstance(reply,dict) or set(reply)!={"probe"}
                        or type(reply["probe"]) is not int or reply["probe"] not in ids):
                    raise ValueError("无效的候选编号")
                choice, source = reply["probe"], "model"
            except ERRORS:
                self.fallback = True
        self.steps.append(dict(choice=choice,source=source,candidates=ids))
        return {"probe":choice}


def investigate(report, reader=None, *, backend="cloud", progress=False, transport=None):
    """选路与最终解释分离。云端最终方案仍要通过原有验证，本地和回退仅提供只读结论。"""
    import agent
    from investigation import loop
    if backend not in ("local","cloud","rules"):
        raise ValueError("未知选路方式")
    def choose(view):
        if transport:
            return transport(dict(view,route_only=True))
        return local(view) if backend=="local" else agent._complete(view,messages)
    selector = Selector(None if backend=="rules" else choose)
    trace = []
    final_calls = 0
    def finish(data,refs,reply):
        nonlocal final_calls
        if backend=="cloud" and not selector.fallback:
            final_calls += 1
            try:
                final = dict(data,tools=[],remaining=0)
                return agent.validate(final,refs,(transport or agent.request)(final))
            except ERRORS:
                selector.fallback = True
        rings = [c for c in data.get("order_checks",[]) if c["cycle"]]
        codes = {code for p in trace for code in p["codes"]}
        titles = [c["title"] for c in data["cards"] if c["skill"] or
                  any(p["id"] in c["refs"] for p in trace)]
        hypotheses = []
        for card in data["cards"]:
            support = [refs[i] for i in card["refs"] if data["facts"][i-1]["status"] == "risk"
                       and data["facts"][i-1]["scope"] not in ("history","simulation")]
            if support:
                hypotheses.append(dict(name=card["title"],status="有证据支持",origin="local",
                    missing=card.get("verify",""),against=[],support=support,
                    sources={refs[i]:data["facts"][i-1]["source"] for i in card["refs"]}))
        if rings:
            summary = "主文件存在启动顺序环，仍需核实实际启动记录。"
        elif titles:
            summary = "待核查 · " + "、".join(titles[:4])
        elif codes:
            summary = "发现需要复核的线索 · " + "、".join(sorted(codes))
        else:
            summary = "本轮补查未能确定根因，请结合初筛结果继续核实。"
        return dict(status="ok",summary=summary,confidence="中" if rings else "低",
                    evidence=list(dict.fromkeys([refs[p["id"]] for p in trace]+[ref for h in hypotheses for ref in h["support"]])),skills=[],
                    sources=list(dict.fromkeys(p["source"] for p in trace)) or ["初筛"],
                    check="请查看候选卡的排除条件与复核步骤。",hypotheses=hypotheses)
    try:
        data,refs = agent.packet(report)
        result = loop(report,data,refs,selector,finish,reader,trace,progress)
    except ERRORS:
        result = dict(status="unavailable",skills=[],probes=trace)
    result.update(backend=backend,fallback=selector.fallback,decisions=selector.steps,
                  stop=selector.stop,rounds=selector.calls+final_calls)
    return result
