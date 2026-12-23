"""在 Linux 临时目录运行完整只读 CLI，保留模型回退与实际探针数，不接入真实设备。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile

from semantic_gain import fixture, transfer


def variants():
    """选路代码冻结后追加的服务组合和口语改写，不更改取证上限和评分。"""
    groups = (
        (("postfix","redis-server","nfs-server"),(
            "收到的都能看，但点发送后一直留在发件箱里。",
            "大家的会话都保不住，应用报缓存连接被拒，重登一下又掉。",
            "大家同用的目录一进就卡，存到自己主目录就没事。")),
        (("ntpd","sddm","sshd"),(
            "网页说凭据过期，我一看机器竟然显示明年，手动改回就好了。",
            "按组合键切到黑屏能打命令，切回去输完口令又让选用户。",
            "在机房键盘上能操作，在家拿证书连过去连提示符都看不到。")),
        (("podman","crond","cups"),(
            "镜像列表还在，但一运行就报创建命名空间失败。",
            "平时半夜会自动清理，最近只能早上自己手动执行。",
            "想要纸质单据，右下角显示前面还有二十份没出来。")),
        (("systemd-networkd","dnsmasq","caddy"),(
            "重插网线后一直等不到自动分配的地址，自己填完就可以用。",
            "用数字访问没问题，改回平常的名字就提示找不到主机。",
            "内网直连应用端口正常，从统一入口进每个页面都是坏网关。")),
    )
    for i,(names,texts) in enumerate(groups):
        for j,text in enumerate(texts):
            files,target = fixture(names,j,7310+i,True,"systemd[1]: stale.service: Failed with result exit-code.")
            yield "variants",files,text,target



def measure(binary,mode,case,answer=None):
    _,files,text,target = case
    with tempfile.TemporaryDirectory() as tmp:
        fixture = dict(files)
        fixture["etc/os-release"] = "ID=ubuntu\nVERSION_ID=24.04\nNAME=Ubuntu\n"
        fixture["etc/hostname"] = "example"
        for name,body in fixture.items():
            p = Path(tmp)/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_text(body)
        cmd = [binary,"assess","--target",tmp,"--symptom",text,"--router",
               "cloud" if mode=="masked" else mode,"--json"]
        if mode=="cloud":
            cmd.append("--share-symptom")
        if answer is not None:
            cmd.append("--ask")
        process = subprocess.run(cmd,input=((answer or "")+"\n").encode(),capture_output=True,
                                 timeout=180,check=True)
        raw = process.stdout.decode()
        prompts = process.stderr.decode()
        result = json.loads(raw)["agent"]
        trace = result["probes"]
        questions = [d for d in result["decisions"] if d.get("clarification")]
        assert len(questions)<=1 and prompts.count("具体在哪一步出了问题")==len(questions)
        assert text not in raw and not result["skills"] and len(trace)<=5
        by_id = {p["id"]:p for p in trace}
        found = None
        for p in trace:
            if p["values"].get("cycle_length")==3:
                parent = by_id[p["parent_evidence"]]
                found = by_id[parent["parent_evidence"]]["target"]
        state = ("fallback" if result["fallback"] else "invalid" if result["status"]!="ok"
                 else "unknown" if not found else "hit" if found==target else "wrong")
        return dict(group=mode,state=state,located=found==target,probes=len(trace),asked=bool(questions),
                    steps=[{k:s.get(k) for k in ("choice","rule_choice","remaining","reason","role","rule_role","source","candidates","model_choice","clarification","answered")}
                           for s in result["decisions"]],
                    calls=result["rounds"],changed=any(s["source"]=="model" and s["choice"]!=s["rule_choice"]
                                                       for s in result["decisions"]))


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("mode",choices=["rules","local","masked","cloud"])
    parser.add_argument("--variants",action="store_true")
    parser.add_argument("--skip",action="store_true",help="开启追问并模拟回车跳过")
    args = parser.parse_args()
    if args.skip and args.mode=="rules":
        parser.error("纯规则不使用交互追问")
    with ThreadPoolExecutor(max_workers=3 if args.mode in ("cloud","masked") else 1) as pool:
        for result in pool.map(lambda case:measure(args.binary,args.mode,case,"" if args.skip else None),variants() if args.variants else transfer()):
            print(json.dumps(result),flush=True)
