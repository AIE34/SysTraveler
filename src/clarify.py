"""在只读检查分叉前询问可观察的现象。仅从本次合法选项中返回编号。"""
import re
import sys


# 选项描述用户看到的操作，避免让用户自行判断服务名或根因。
OBSERVATIONS = {
    "远程登录":"从另一台电脑连接过来时进不去",
    "图形登录":"在这台电脑上输入密码后进不了桌面",
    "容器":"启动隔离的应用实例时失败",
    "网络连接":"刚连上网就出问题，拿不到地址或无法联网",
    "域名解析":"用数字地址能打开，换成网站名称就不行",
    "网站服务":"能访问网站，但页面报错或打不开内容",
    "时间同步":"机器日期或时间明显不对",
    "打印":"任务已发送，设备却不出纸",
    "数据库":"查询或保存业务记录时出错",
    "文件共享":"打不开同事共享的文件或目录",
    "邮件":"收发或同步邮件时出错",
    "定时任务":"手动执行正常，到了指定时间却不自动运行",
}

# 同一类表象可能来自不同功能。没有客观依据、且一次试错可能耗尽剩余预算时再问。
OVERLAPS = ({"远程登录","图形登录"}, {"网络连接","域名解析"},
            {"文件共享","数据库"}, {"网站服务","域名解析"})


def eligible(options):
    """没有足够不同的可观察现象时不问，尤其不能用类别区别同类的多个实例。"""
    roles = {t.get("role") for t in options}
    return 2 <= len(options) <= 4 and len(roles)==len(options) and roles <= OBSERVATIONS.keys()


# 描述中的操作和报错只用于判断是否值得打断用户，不能决定检查结果。
# 保留模型主动请求；选择与具体表现相符且没有另一种明显解释，才省略兜底问题。
CUES = {
    "远程登录": r"异地|另一台|远程|钥匙文件|密钥|公钥|终端连接|ssh|22端口",
    "图形登录": r"头像|登录界面|桌面|图形界面|黑屏|登录画面",
    "网络连接": r"网线|网关|分配.{0,5}地址|网卡|无线|断网|dhcp",
    "域名解析": r"找不到主机|名字.{0,8}(失败|打不开)|域名|解析|数字地址|dns",
    "网站服务": r"网关错误|坏网关|后端|页面.{0,5}报错|http|[45]0[0-9]",
    "文件共享": r"共享|映射|公共盘|网络盘|共用.{0,4}目录|同用.{0,4}目录|挂载",
    "数据库": r"事务|回滚|死锁|连接池|缓存|查询|写入记录|数据库",
}


def trigger(options, model_choice, requested, remaining, branch, narrative):
    """决定是否在执行暂定选择之前请求一次用户补充。"""
    if requested:
        return "model"
    if branch and remaining <= 4:
        roles = {t["role"] for t in options}
        chosen = next(t["role"] for t in options if t["id"]==model_choice)
        if any(chosen in pair and pair <= roles for pair in OVERLAPS):
            cues = {role for role in roles if role in CUES and re.search(CUES[role],narrative,re.I)}
            if cues!={chosen}:
                return "overlap"
    return ""


def prompt(labels):
    """问题只写到标准错误。用户选择显示序号，不能直接输入工具编号。"""
    print("\n  具体在哪一步出了问题？",file=sys.stderr)
    for i,label in enumerate(labels,1):
        print(f"  [{i}] {label}",file=sys.stderr)
    print("  [0] 不确定，继续检查（回车跳过） > ",end="",file=sys.stderr,flush=True)
    answer = sys.stdin.readline().strip()
    print(file=sys.stderr)
    return int(answer) if answer in {str(i) for i in range(1,len(labels)+1)} else 0
