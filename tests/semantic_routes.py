"""合成多服务故障。先冻结输入，再按实际读到的依赖和环评分，不对解释文案打分。"""
import argparse
import json
import random
from unittest.mock import patch

from dispatch import investigate
from knowledge import enrich
from offline import collect, new_report
from routing import interview
from unitfiles import static_unit

DEV = (
    ("sshd", "远程登录一直超时"),
    ("nginx", "网页服务启动失败"),
    ("postgresql", "数据库一直连不上"),
    ("cups", "打印机没反应"),
    ("docker", "容器启动失败"),
    ("chronyd", "时间同步失败"),
)
HOLD = (
    ("ssh", "别的电脑通过 SSH 登不进来"),
    ("apache2", "网站访问报错"),
    ("mariadb", "打开应用提示无法连接数据库"),
    ("cups-browsed", "打印任务一直卡在队列里"),
    ("containerd", "机器重启后所有容器都起不来"),
    ("systemd-timesyncd", "每次开机系统时钟都不准"),
)


def samples(hold):
    """同一症状分别配有环与无环，另有历史高频干扰及并发配置异常。"""
    rng = random.Random(27391 if hold else 8241)
    group = HOLD if hold else DEV
    for i,(name,complaint) in enumerate(group):
        for ring in (True,False):
            others = rng.sample([n for n,_ in group if n!=name],2)
            names = others+[name]
            rng.shuffle(names)
            logs,files = [],{}
            for n in names:
                root = n+".service"
                logs.extend([f"systemd[1]: {root}: Failed with result exit-code."]*
                            ((1,5,10)[i%3] if name==n else rng.randint(3,9)))
                a,b = [f"step{rng.getrandbits(36):09x}.service" for _ in range(2)]
                for unit,dep in [(root,a),(a,b)]:
                    files["etc/systemd/system/"+unit] = f"[Unit]\nRequires={dep}\nAfter={dep}"
                end = root if n==name and ring else "network.target"
                files["etc/systemd/system/"+b] = "[Unit]\nAfter="+end
            files["var/log/syslog"] = "\n".join(logs)
            if i%2:
                files["etc/hostname"] = "not valid!"
            text = ("网络正常，" if i%2==0 else "不是磁盘空间不足，")+complaint
            yield (files,text),(name+".service",ring)


def run(files,text,backend):
    report = enrich(collect(new_report("offline","sample","sample"),[],files.get),False)
    report = interview(report,text)
    def reader(n):
        return static_unit(n,files.get,[])
    return investigate(report,reader,backend=backend)


def evaluate(backend,hold):
    rows = []
    for inputs,(target,ring) in samples(hold):
        result = run(*inputs,backend)
        probes = result["probes"]
        chain = []
        for p in probes:
            if p["target"]==target or (chain and p.get("parent_evidence")==chain[-1]["id"]):
                chain.append(p)
        complete = len(chain)==3 and all(p["values"].get("main_file_readable") for p in chain)
        found = bool(complete and chain[-1]["values"].get("cycle_length")==3)
        rows.append(dict(first=bool(probes and probes[0]["target"]==target),
                         exact=bool(result["status"]=="ok" and complete and found==ring),
                         probes=len(probes),fallback=result["fallback"],calls=result["rounds"]))
    return {key:sum(r[key] for r in rows) for key in rows[0]}


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("backend",choices=("rules","local","cloud"))
    parser.add_argument("--hold",action="store_true")
    args = parser.parse_args()
    with patch("library.changes",return_value={}):
        print(json.dumps(evaluate(args.backend,args.hold)))
