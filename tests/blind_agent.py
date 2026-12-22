"""只读合成盲测。仅显式 --online 时调用百炼，不使用真实盘或原始日志。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import random
from statistics import median
import sys
from time import perf_counter

import agent
from investigation import MAX_PROBES, discover, run
from knowledge import enrich
from offline import collect, new_report
from unitfiles import static_unit


def cases(seed):
    """构造输入和独立答案表。服务随机命名，正负对照的初筛内容相同。"""
    rng = random.Random(seed)
    samples = []
    for count in (2, 3, 5):
        names = [f"s{rng.getrandbits(32):08x}.service" for _ in range(count)]
        for end in ("cycle", "open", "unknown"):
            files = {"var/log/syslog":f"systemd[1]: {names[0]}: Failed with result exit-code."}
            for a,b in zip(names,names[1:]):
                files["etc/systemd/system/"+a] = f"[Unit]\nRequires={b}\nAfter={b}\n"
            if end != "unknown":
                after = names[0] if end == "cycle" else "network.target"
                files["etc/systemd/system/"+names[-1]] = f"[Unit]\nAfter={after}\n"
            samples.append((files, end, []))
    for bad in ([], ["hostname"], ["logs"], ["hostname","logs"]):
        files = {"etc/hostname":"bad name!" if "hostname" in bad else "sample",
                 "etc/logrotate.conf":"rotate broken" if "logs" in bad else "rotate 5"}
        samples.append((files, None, bad))
    rng.shuffle(samples)
    return [x[0] for x in samples], [x[1:] for x in samples]


def script(report, reader):
    """强脚本基线使用相同的只读工具和次数，按发现顺序广度优先，不请求模型或知识库。"""
    risks = [item["key"] for s in report["skills"] if s["id"]=="configuration.files"
             and s["status"]=="risk" for item in s["evidence"]]
    queue = list(discover(report,reader))
    seen = set()
    state = "unknown"
    while queue and len(seen)<MAX_PROBES:
        tool = queue.pop(0)
        if tool.arg in seen:
            continue
        seen.add(tool.arg)
        status,_,values,follow = run(tool,reader)
        if values.get("cycle_length"):
            state = "cycle"
            break
        if status != "unknown" and tool.parent and not follow:
            state = "open"
        queue.extend(follow)
    return state, sorted(set(risks)), len(seen), 0, "ok"


def ai(report, reader, multi, request):
    """两组共用相同的提示和本地检索。单轮组不提供专项读取能力。"""
    calls = 0
    def ask(data):
        nonlocal calls
        calls += 1
        if not multi:
            data["remaining"] = 0
            assert not data["tools"]
        return request(data)
    result = agent.diagnose(report,ask,reader=reader if multi else None)
    state = "unknown"
    refs = set()
    for h in result.get("hypotheses",[]):
        if h["origin"]=="local":
            state = "cycle" if h["support"] else "open"
        if h["status"]=="有证据支持":
            refs.update(h["support"])
    risks = {code for r in report["knowledge"]["evidence"]["records"]
             if r["ref"] in refs and r["status"]=="risk" and r["source"]=="configuration.files"
             for code in r["codes"]}
    return state, sorted(risks), len(result["probes"]), calls, result["status"]


def predict(files, request=agent.request):
    """只接收文件。每例仅初筛一次，单独计量各方法的增量延迟。"""
    raw = collect(new_report("offline","sample","sample"), [], files.get)
    def reader(name):
        return static_unit(name,files.get,raw["history"])
    rows = {}
    for mode in ("script","single","agent"):
        report = copy.deepcopy(raw)
        start = perf_counter()
        if mode == "script":
            # discover 只需标准证据，不需要检索。
            from evidence import normalize
            report["knowledge"] = dict(evidence=normalize(report))
            outcome = script(report, reader)
        else:
            outcome = ai(enrich(report,False), reader, mode=="agent", request)
        state,risks,probes,calls,status = outcome
        rows[mode] = dict(chain=state, risks=risks, probes=probes, calls=calls,
                          status=status, ms=round((perf_counter()-start)*1000,2))
    return rows


def score(outputs, answers):
    """预先固定评分。缺证只在确实缺文件时得分，请求失败一律不得分。"""
    assert len(outputs) == len(answers)
    totals = {}
    for mode in ("script","single","agent"):
        rows = [o[mode] for o in outputs]
        stats = dict(exact=0, cycle=0, open=0, unknown=0, config=0, false_positive=0,
                     unavailable=0, calls=sum(r["calls"] for r in rows),
                     probes=sum(r["probes"] for r in rows), median_ms=median(r["ms"] for r in rows))
        for row,(chain,bad) in zip(rows,answers):
            if row["status"]!="ok":
                stats["unavailable"] += 1
                continue
            if (set(row["risks"])-set(bad)) or (row["chain"]=="cycle" and chain!="cycle"):
                stats["false_positive"] += 1
            if row["risks"]==bad and row["chain"]==(chain or "unknown"):
                stats["exact"] += 1
                stats[chain or "config"] += 1
        totals[mode] = stats
    return totals


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--online",action="store_true",required=True,help="授权调用百炼，可能计费")
    parser.add_argument("--seed",type=int,default=213)
    args = parser.parse_args()
    inputs,answers = cases(args.seed)
    with ThreadPoolExecutor(max_workers=2) as pool:
        outputs = list(pool.map(predict,inputs))
    print(json.dumps(dict(seed=args.seed,model=agent.MODEL,totals=score(outputs,answers),
                          outputs=outputs,answers=answers)))


if __name__ == "__main__":
    main()
