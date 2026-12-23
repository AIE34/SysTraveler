"""固定旧题及独立生成的双分支题，共用原评分函数。可检查最终结构化证据，不评价自然语言解释。"""
import argparse
import json
import random
from concurrent.futures import ThreadPoolExecutor

import agent
from blind_branches import fixtures, predict, score
from dispatch import local, messages


def fresh(seed):
    """两条路径长短不同。加入间歇的旁路失败、缺失文件与并发配置异常。"""
    rng = random.Random(seed)
    cases = []
    for i in range(12):
        root,left,right,end,other = [f"s{rng.getrandbits(40):010x}.service" for _ in range(5)]
        files = {}
        def unit(n, deps=(), after=()):
            files["etc/systemd/system/"+n] = "[Unit]\nRequires="+" ".join(deps)+"\nAfter="+" ".join(after or deps)
        unit(root,[left,right])
        unit(left,[end])
        unit(other,after=["network.target"])
        unit(right,after=[root if i%4==1 else "network.target"])
        if i%4!=3:
            unit(end,after=[root if i%4==0 else "network.target"])
        logs = [(root,5),(other,rng.randint(1,8))]
        rng.shuffle(logs)
        files["var/log/syslog"] = "\n".join(
            f"systemd[1]: {name}: Failed with result exit-code." for name,n in logs for _ in range(n))
        risks = []
        if i%3==0:
            files["etc/logrotate.conf"]="rotate bad"
            risks.append("logs")
        ring = [[root,left,end],[root,right],[],[]][i%4]
        state = ("cycle","cycle","open","missing")[i%4]
        cases.append((files,dict(case=i,ring=sorted(ring),state=state,risks=risks)))
    rng.shuffle(cases)
    return zip(*cases)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=["script","local","online"])
    parser.add_argument("--repeat-seed",type=int,help="单独复测随机重命名的三分支题")
    parser.add_argument("--full",action="store_true",help="计入最终解释与校验，独立标记回退")
    args = parser.parse_args()
    request = dict(script=None,local=local,online=lambda view:agent._complete(view,messages))[args.mode]
    groups = (("old",fixtures,741632),("new",fresh,517903))
    if args.repeat_seed is not None:
        groups = (("repeat",fixtures,args.repeat_seed),)
    def run(f):
        if args.full and args.mode!="script":
            return predict(f,backend="cloud" if args.mode=="online" else "local")
        return predict(f,request,router=True,hybrid=request is not None)
    for name,make,seed in groups:
        inputs,answers = make(seed)
        with ThreadPoolExecutor(max_workers=3 if args.mode=="online" else 1) as pool:
            rows = list(pool.map(run,inputs))
        stats = score(rows,answers)
        stats["fallback"] = sum(r["fallback"] for r in rows)
        print(json.dumps(dict(group=name,full=args.full,mode=args.mode,seed=seed,stats=stats,rows=rows,answers=answers)),flush=True)


if __name__=="__main__":
    main()
