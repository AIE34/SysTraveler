"""固定配对取证实验。只将合成现象和实际探针视图送入选路器，答案留在评分端。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import random
from unittest.mock import patch

import agent
from dispatch import Selector, local, messages
from investigation import loop
from knowledge import enrich
from offline import collect, new_report
from routing import interview
from unitfiles import static_unit

# 同一组三种不同原因用相同首述和告警分布，依赖终点只有实际读取才能看到。
CASES = (
    ("办公室的业务系统用不了了", (
        ("dnsmasq","把地址栏里的字母换成那串点分数字就又能进了。"),
        ("chronyd","好几个页面都说还没到生效日期，右下角显示的是去年。"),
        ("nginx","那台机器能通，后台也能进去，唯独对外提供的首页一直是502。"))),
    ("交接班后工作台就不好用了", (
        ("cups","点了三遍出单，纸一张没出来，还有三份在排队。"),
        ("smbd","同事放在公共盘里的表格我看不到，自己电脑里的表格能打开。"),
        ("postfix","写完按发送一直留在发件箱，收别人的倒是没问题。"))),
    ("更新过后有些东西就不工作了", (
        ("sshd","坐在机器前能进，从另一台电脑用22端口敲命令就不行。"),
        ("docker","以前拉下来的镜像都还在，隔离运行的实例一个也拉不起来。"),
        ("gdm","黑底的文字窗口能进，输完密码又回到选头像的地方。"))),
    ("重启以后业务经常报错", (
        ("postgresql","登录页能进，查旧订单和保存新订单都提示连接池拿不到连接。"),
        ("cron","手点生成日报能成功，到了每天六点却不会自己跑。"),
        ("NetworkManager","插上网线灯亮，拿到的是169.254开头的号码，连网关也不通。"))),
)

SIGNALS = (
    ("dnsmasq","temporary failure in name resolution"),
    ("chronyd","no suitable server for synchronization"),
    ("sshd","sshd: authentication refused"),
    ("NetworkManager","dhcp timeout"),
    ("nfs-server","nfs: server store not responding"),
    ("systemd-resolved","could not resolve host"),
)


def fixture(names,index,seed,branch=False,signal="",negative=False):
    """三个候选每条需读三份文件。分支题另需读共同上游，预算均为五次。"""
    rng = random.Random(seed)
    units = [name+".service" for name in names]
    target = units[index]
    rng.shuffle(units)
    files,logs = {},[]
    def write(unit,needs,after):
        files["etc/systemd/system/"+unit] = "[Unit]\nRequires="+needs+"\nAfter="+after
    if branch:
        write("portal.service"," ".join(units)," ".join(units))
        logs.append("systemd[1]: portal.service: Failed with result exit-code.")
    for pos,unit in enumerate(units):
        if not branch:
            logs.extend([f"systemd[1]: {unit}: Failed with result exit-code."]*(4-pos))
        a,b = [f"s{rng.getrandbits(44):011x}.service" for _ in range(2)]
        write(unit,a,a)
        write(a,b,b)
        write(b,"",unit if unit==target and not negative else "network.target")
    files["var/log/syslog"] = "\n".join(logs+[signal])
    return files,target


def dataset():
    for i,(opening,variants) in enumerate(CASES):
        for j,(_,reply) in enumerate(variants):
            files,target = fixture([v[0] for v in variants],j,193+i)
            for name,text in (("opening",opening),("reply",opening+"，"+reply)):
                yield name,files,text,target
    for i,(unit,signal) in enumerate(SIGNALS):
        names = [unit,SIGNALS[(i+1)%6][0],SIGNALS[(i+2)%6][0]]
        for label,log in (("branch",""),("signal",signal)):
            files,target = fixture(names,0,883+i,True,log)
            yield label,files,"",target
        files,_ = fixture(names,0,883+i,True,signal,True)
        yield "clear",files,"",None


def run(files,text,mode):
    report = enrich(collect(new_report("offline","sample","sample"),[],files.get),False)
    if text:
        report = interview(report,text)
    data,refs = agent.packet(report)
    trace = []
    def reader(name):
        return static_unit(name,files.get,report["history"])
    def finish(*args):
        return dict(status="ok",evidence=list(refs.values()))
    ask = None if mode in ("rules","linked") else local if mode=="local" else lambda v:agent._complete(v,messages)
    selector = Selector(ask, rank=mode!="rules", narrative=text if mode not in ("rules","masked") else "")
    loop(report,data,refs,selector,finish,reader,trace,False)
    return trace,selector


def score(case,mode):
    name,files,text,target = case
    trace,selector = run(files,text,mode)
    path = {p["id"]:p for p in trace}
    found = None
    for p in trace:
        length = p["values"].get("cycle_length")
        if length:
            for _ in range(length-1):
                p = path[p["parent_evidence"]]
            found = p["target"]
    first = next((p["target"] for p in trace if p["target"]!="portal.service"),None)
    state = ("fallback" if selector.fallback else "wrong" if found and found!=target else
             "clear" if not target else "hit" if found==target else "unknown")
    return dict(group=name,state=state,first=first==target,probes=len(trace),calls=selector.calls,
                changed=any(s["source"]=="model" and s["choice"]!=s["rule_choice"] for s in selector.steps),
                source=next((s["source"] for s in selector.steps if len(s["candidates"])>1),"single"))


def transfer():
    """另一组口述只在读取公共上游后才出现相应候选。额外放入不相关的旧告警。"""
    variants = (
        (("systemd-resolved","apache2","systemd-timesyncd"),(
            "收藏夹里的入口全都说找不到主机，同事发我四段数字却能直达。",
            "通过入口看所有页面都报网关错误，在后端本机访问对应端口很快就有内容。",
            "不光内部门户，别的安全页面也说尚未生效，任务栏比手机慢了整整一年。")),
        (("mariadb","smbd","dovecot"),(
            "同事猜是网络，结果能进系统，只有提交交易时显示事务回滚、死锁重试。",
            "同事能改公共盘的文档，我也能在本地改，唯独映射过来的那个盘打不开。",
            "对外发通知没有问题，但是同步收件箱时总停在验证账号这步。")),
        (("containerd","ssh","lightdm"),(
            "控制台能用，就是用同一个镜像建的几个沙箱全部卡在创建这一步。",
            "我用钥匙文件从开发机过去跑命令一直被拒，本人坐在机器前就可以。",
            "切到纯文字的控制台能够进去，切回去选头像后闪一下又让选头像。")),
        (("crond","cups-browsed","NetworkManager"),(
            "手动点一下就能归档，原来每周日凌晨都会多一个包，这几周都没有。",
            "账单预览没问题，点了出纸后，队列一直在增加，旁边那台机器也没动静。",
            "同一根线插到隔壁就有地址，我这台一直在等自动分配，手工填完就好了。")),
    )
    for i,(names,texts) in enumerate(variants):
        for j,text in enumerate(texts):
            files,target = fixture(names,j,3920+i,True,"systemd[1]: old.service: Failed with result exit-code.")
            yield "transfer",files,text,target


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=["rules","linked","local","cloud","masked"])
    parser.add_argument("--transfer",action="store_true")
    args = parser.parse_args()
    cases = list(transfer() if args.transfer else dataset())
    if args.mode=="masked" and not args.transfer:
        cases = [c for c in cases if c[0]=="reply"]
    with patch("library.changes",return_value={}), ThreadPoolExecutor(
            max_workers=3 if args.mode in ("cloud","masked") else 1) as pool:
        for row in pool.map(lambda c:score(c,args.mode),cases):
            print(json.dumps(row),flush=True)
