"""将口述和服务名映射到有限功能类别。仅用于排序，不产生事实或授权。"""
import re

# 精确匹配服务基名，不能将自定义单元、实例名或用户原文发送给模型。
GROUPS = (
    ("远程登录", "ssh sshd dropbear", r"远程登录|远程连接|远程终端|ssh[d]?|安全外壳"),
    ("网站服务", "nginx apache2 httpd caddy haproxy", r"网页服务|网站|站点|反向代理|web服务"),
    ("数据库", "mysql mysqld mariadb postgresql redis redis-server mongod", r"数据库|数据表|查询超时|缓存服务"),
    ("打印", "cups cups-browsed cupsd", r"打印|印表机"),
    ("容器", "docker containerd podman kubelet cri-o", r"容器|镜像拉取|集群节点"),
    ("时间同步", "chrony chronyd ntpd ntp systemd-timesyncd", r"时钟|时间同步|时间不准|时间偏差|校时|ntp"),
    ("域名解析", "systemd-resolved dnsmasq named bind9 unbound", r"域名解析|dns|解析失败|名字解析"),
    ("网络连接", "networkmanager systemd-networkd networking wpa_supplicant", r"断网|网卡|无线网络|获取地址|连不上网"),
    ("文件共享", "smb smbd nmbd nfs-server nfs-kernel-server", r"共享目录|共享文件|文件共享|网络盘|nfs|samba"),
    ("图形登录", "gdm gdm3 sddm lightdm display-manager", r"图形界面|桌面登录|登录界面|进不了桌面"),
    ("邮件", "postfix dovecot exim4 sendmail", r"邮件|邮箱|收信|发信|收件箱|发件箱|退信|收件人|smtp|imap|pop3"),
    ("定时任务", "cron crond atd", r"定时任务|计划任务|定时执行"),
)
ROLES = {name:role for role,names,_ in GROUPS for name in names.split()}


def role(unit):
    if not isinstance(unit,str) or not unit.endswith(".service"):
        return None
    return ROLES.get(unit[:-8].split("@",1)[0].lower())


def parse(text):
    """分句处理明确排除和正常反馈。冲突描述保留为待核实，不能作反证。"""
    positive,negative,active = set(),set(),[]
    for clause in re.split(r"[，,。；;！!？?\n]|但是|不过|然而|但",text[:1000].lower()):
        if not clause.strip():
            continue
        excluded = re.search(r"^\s*(?:不是|并非|已排除|排除了)|(?<![不未没])(?<!无法)正常(?:了|的)?\s*$|没有问题$|没问题$",clause)
        if not excluded:
            active.append(clause)
        for label,names,pattern in GROUPS:
            if re.search(pattern,clause) or any(re.search(r"(?<![a-z0-9])"+re.escape(n)+r"(?![a-z0-9])",clause)
                                               for n in names.split()):
                (negative if excluded else positive).add(label)
    return "，".join(active), sorted(positive-negative), sorted(positive & negative)


def annotate(items, tools, report):
    """只在已获准的候选上附加角色。只有明确相关的服务可提前，已发现的依赖优先。"""
    for item in items:
        t = tools[item["id"]]
        if t.skill not in ("probe.service","probe.offline_unit"):
            continue
        label = role(t.arg)
        if label:
            item["role"] = label
            if label in report.get("symptom_roles",()):
                item["matches_symptom"] = True
    items.sort(key=lambda item: 0 if "parent_evidence" in item else
               1 if item.get("matches_symptom") else 2)


def correlations(report, trace):
    """按父证据追溯已读路径。旁路闭环不能证明用户描述的服务出错。"""
    details = []
    for label in report.get("symptom_conflicts",()):
        if label in GROUP_LABELS:
            details.append(dict(role=label,state="conflict",refs=[],
                                text=label+"的描述前后不一致，请核对故障发生的时间。"))
    for label in report.get("symptom_roles",()):
        if label not in GROUP_LABELS:
            continue
        path = set()
        refs = []
        cycle = missing = False
        for n,p in enumerate(trace):
            if p["source"]!="probe.offline_unit":
                continue
            if role(p["target"])==label or p.get("parent_evidence") in path:
                path.add(p["id"])
                refs.append(f"/agent/probes/{n}")
                cycle |= bool(p["values"].get("cycle_length"))
                missing |= p["status"]=="unknown"
        if cycle:
            state,text = "cycle","相关启动链中发现循环等待，还需核对实际启动记录。"
        elif not refs:
            state,text = "unverified","没有取得相关服务的启动配置。"
        elif missing:
            state,text = "incomplete","部分启动配置不可读，原因待查。"
        else:
            state,text = "no_cycle_seen","已读部分未见循环等待，仍需查看运行记录。"
        details.append(dict(role=label,state=state,refs=refs,text=label+" · "+text))
    return details


GROUP_LABELS = frozenset(ROLES.values())


def rank_signals(view):
    """静态依赖分叉时可按既有信号排序。日志只改变检查次序，不作为当前故障证明。"""
    categories = {"域名解析":{"dns","resolv_broken"}, "文件共享":{"nfs"},
                  "远程登录":{"ssh","sshd_config"}, "时间同步":{"ntp","clock","clock_jump"},
                  "网络连接":{"dhcp_timeout","unreachable","flap","link","route"}}
    codes = {c for f in view["facts"] if f["status"] in ("risk","clue") for c in f["codes"]}
    support = {}
    for tool in view["tools"]:
        matches = categories.get(tool.get("role"),())
        if codes.intersection(matches):
            support[tool["id"]] = "signal"
        elif tool.get("matches_symptom"):
            support[tool["id"]] = "symptom"
    ordered = sorted(view["tools"],key=lambda t:t["id"] not in support)
    return dict(view,tools=ordered,support=support)
