"""在 Linux 临时目录运行完整只读 CLI，保留模型回退与实际探针数，不接入真实设备。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile

from semantic_gain import transfer


def measure(binary,mode,case):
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
        raw = subprocess.check_output(cmd,timeout=180).decode()
        result = json.loads(raw)["agent"]
        trace = result["probes"]
        assert text not in raw and not result["skills"] and len(trace)<=5
        by_id = {p["id"]:p for p in trace}
        found = None
        for p in trace:
            if p["values"].get("cycle_length")==3:
                parent = by_id[p["parent_evidence"]]
                found = by_id[parent["parent_evidence"]]["target"]
        state = ("fallback" if result["fallback"] else "invalid" if result["status"]!="ok"
                 else "unknown" if not found else "hit" if found==target else "wrong")
        return dict(group=mode,state=state,located=found==target,probes=len(trace),
                    calls=result["rounds"],changed=any(s["source"]=="model" and s["choice"]!=s["rule_choice"]
                                                       for s in result["decisions"]))


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("mode",choices=["rules","local","masked","cloud"])
    args = parser.parse_args()
    with ThreadPoolExecutor(max_workers=3 if args.mode in ("cloud","masked") else 1) as pool:
        for result in pool.map(lambda case:measure(args.binary,args.mode,case),transfer()):
            print(json.dumps(result),flush=True)
