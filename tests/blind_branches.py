"""等预算分支盲测。开发者知道题型，预测只接收合成文件，答案在所有输出完成后使用。"""
import argparse
import json
from pathlib import Path
import random
from statistics import median
import subprocess
from time import perf_counter
from concurrent.futures import ThreadPoolExecutor

import agent
from investigation import loop, MAX_PROBES
from knowledge import enrich
from offline import collect, new_report
from unitfiles import static_unit


def fixtures(seed):
    """同形对照更换闭环位置或移除文件。告警频次可指向故障，也可误导。"""
    rng = random.Random(seed)
    samples = []
    for i in range(12):
        names = [f"u{rng.getrandbits(48):012x}.service" for _ in range(12)]
        root, a, b, c, x, y, z, quiet, stale = names[:9]
        files = {}
        def unit(name, requires=(), after=()):
            files["etc/systemd/system/"+name] = (
                "[Unit]\nRequires="+" ".join(requires)+"\nAfter="+" ".join(after or requires)+"\n")
        # 三条分支全部查完需要七次。另两组缩短分支以构造可完整排除的对照。
        arms = [a,b,c]
        tips = [x,y,z]
        winner = [0,1,2,0,1,2,0,1,None,None,None,None][i]
        short = i >= 8
        unit(root,arms)
        for j,(arm,tip) in enumerate(zip(arms,tips)):
            if short:
                if not (i>=10 and j==1):
                    unit(arm,after=["network.target"])
            else:
                unit(arm,[tip])
                unit(tip,after=[root if winner==j else "network.target"])
        unit(stale,after=["network.target"])
        unit(quiet,after=["local-fs.target"])
        logs = [(root,8),(arms[0],4),(stale,1)]
        if i in (3,4,5):
            logs = [(stale,12),(root,7),(arms[(winner+1)%3],3)]
        elif i in (6,7):
            logs = [(root,8),(quiet,1),(stale,1)]
        elif short:
            logs = [(root,8),(b,3)]
        rng.shuffle(logs)
        files["var/log/syslog"] = "\n".join(
            f"systemd[1]: {name}: Failed with result exit-code." for name,n in logs for _ in range(n))
        bad = []
        if i in (2,5,7,9,11):
            files["etc/hostname"] = "invalid name!"
            bad.append("hostname")
        if i in (4,7,8):
            files["etc/logrotate.conf"] = "rotate broken"
            bad.append("logs")
        truth = "cycle" if winner is not None else ("open" if i<10 else "missing")
        samples.append((files,dict(case=i, state=truth, risks=bad,
                                   ring=sorted([root,arms[winner],tips[winner]]) if winner is not None else [])))
    rng.shuffle(samples)
    return [s[0] for s in samples],[s[1] for s in samples]


def observed(trace, edges):
    """只计读到的路径。缺失与没查完不同，局部无环不代表全部无环。"""
    for index,p in enumerate(trace):
        length = p["values"].get("cycle_length")
        if length:
            ring = [p["target"]]
            while len(ring)<length:
                p = next(q for q in trace[:index] if q["id"]==p["parent_evidence"])
                ring.append(p["target"])
            return "cycle",sorted(ring)
    forks = [name for name,children in edges.items() if len(children)>1]
    if not forks:
        return "undecided",[]
    visited = {p["target"] for p in trace}
    needed = {child for children in edges.values() for child in children}
    if needed - visited:
        return "undecided",[]
    if any(p["status"]=="unknown" for p in trace):
        return "missing",[]
    return "open",[]


def route_messages(data):
    """补充消融只让模型选一个编号。由与纯脚本相同的规则停止并核验证据。"""
    view = {k:data[k] for k in ("tools","remaining","facts")}
    return [dict(role="system",content=(
        '选一个尚未检查的服务探针以发现启动顺序环。优先沿已知分支追查，再核对其他分支。'
        'history_count 为历史失败次数，可能是干扰。只输出 JSON {"probe":整数}，'
        '整数必须是 tools 中的 id，不要解释或输出其他字段。')),
        dict(role="user",content=json.dumps(view,ensure_ascii=False))]


def predict(files, request=None, router=False, hybrid=False, backend=None):
    report = enrich(collect(new_report("offline","sample","sample"),[],files.get),False)
    edges, trace = {}, []
    calls = 0
    def reader(name):
        u = static_unit(name,files.get,report["history"])
        links = u["links"]
        edges[name] = set(links.get("Requires",[])) & set(links.get("After",[]))
        return u
    def ask(data):
        nonlocal calls
        if router and (not data["tools"] or any(c["cycle"] for c in data.get("order_checks",[]))):
            return {}
        if request is None:
            # 强基线采用生产排序、相同候选和连续取证，找到环才提前停止。
            if data["tools"] and not any(c["cycle"] for c in data.get("order_checks",[])):
                return {"probe":data["tools"][0]["id"]}
            return {}
        calls += 1
        reply = request(data)
        if router and (not isinstance(reply,dict) or set(reply)!={"probe"}):
            raise ValueError("路由格式错误")
        return reply
    def finish(data,refs,reply):
        if request is not None and not router:
            return agent.validate(data,refs,reply)
        return dict(evidence=list(refs.values()),status="ok")
    data,refs = agent.packet(report)
    from dispatch import Selector
    policy = Selector(request) if hybrid else None
    start = perf_counter()
    try:
        if backend:
            from dispatch import investigate
            result = investigate(report,reader,backend=backend)
            trace = result["probes"]
            calls = result["rounds"]
            status = result["status"]
        else:
            result = loop(report,data,refs,policy or ask,finish,reader,trace,False)
            status = "ok"
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,IndexError,AttributeError) as e:
        status = type(e).__name__
        result = {}
    elapsed = perf_counter()-start
    if policy:
        calls = policy.calls
    assert len(trace)<=MAX_PROBES and calls<=MAX_PROBES+1
    state,ring = observed(trace,edges)
    supported = {r for h in result.get("hypotheses",[]) if h["status"]=="有证据支持" for r in h["support"]}
    risks = {code for row in report["knowledge"]["evidence"]["records"]
             if row["source"]=="configuration.files" and row["status"]=="risk"
             and ((not backend and (router or request is None)) or row["ref"] in supported) for code in row["codes"]}
    return dict(status=status,state=state,ring=ring,risks=sorted(risks),calls=calls,
                fallback=bool(result.get("fallback") or policy and policy.fallback),
                probes=len(trace),path=[p["target"] for p in trace],seconds=round(elapsed,3))


def score(rows,answers):
    assert len(rows)==len(answers)
    stats = dict(exact=0,located=0,cycle=0,open=0,missing=0,undecided=0,wrong=0,invalid=0,
                 calls=sum(r["calls"] for r in rows),probes=sum(r["probes"] for r in rows),
                 median=median(r["seconds"] for r in rows))
    for row,answer in zip(rows,answers):
        hit = row["state"]==answer["state"] and row["ring"]==answer["ring"]
        stats["located"] += int(hit)
        if row["status"]!="ok":
            stats["invalid"] += 1
        elif row["state"]=="undecided":
            stats["undecided"] += 1
        elif hit and row["risks"]==answer["risks"]:
            stats["exact"] += 1
            stats[row["state"]] += 1
        else:
            stats["wrong"] += 1
    return stats


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=("script","online","local"))
    parser.add_argument("--seed",type=int,default=214)
    parser.add_argument("--runtime",type=Path)
    parser.add_argument("--router",action="store_true")
    args = parser.parse_args()
    samples,answers = fixtures(args.seed)
    if args.mode=="local":
        runner = args.runtime.resolve()
        proc = subprocess.Popen(["node",str(runner/"branch_local.mjs"),str(runner/"qwen.gguf")],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf8")
        def receive():
            while line := proc.stdout.readline():
                if line.startswith("{"):
                    return json.loads(line)
            raise RuntimeError("推理进程退出")
        def local(data):
            print(json.dumps(route_messages(data) if args.router else agent.messages(data)),file=proc.stdin,flush=True)
            return receive()
        try:
            assert receive()["ready"]
            rows = [predict(f,local,args.router) for f in samples]
        finally:
            proc.stdin.close()
            proc.wait(timeout=30)
    elif args.mode=="online":
        with ThreadPoolExecutor(max_workers=3) as pool:
            request = (lambda d:agent._complete(d,route_messages)) if args.router else agent.request
            rows = list(pool.map(lambda f:predict(f,request,args.router),samples))
    else:
        rows = [predict(f) for f in samples]
    print(json.dumps(dict(seed=args.seed,mode=args.mode,router=args.router,stats=score(rows,answers),rows=rows,answers=answers)))


if __name__=="__main__":
    main()
