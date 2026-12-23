"""从本轮 Linux 挂载证据检索本地案例。只产生解释，不生成或调用操作。"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    key: str
    needs: tuple
    causes: tuple
    check: str
    plain: str


# 自编案例。前置条件全部满足才可引用，顺序决定多项异常时的展示优先级。
CASES = (
    Case("stop_protected", ("protected",), ("配置引用了受保护的设备",),
         "停止修改，核对救援盘和目标盘身份。", "设置指向了正在使用的硬盘，请先核对选中的系统。"),
    Case("resolve_identity", ("identity",), ("磁盘副本标识重复或根分区选择有误",),
         "核对原盘与副本的标识和连接关系。", "暂时无法确认系统所在的硬盘，请先核对硬盘。"),
    Case("review_duplicates", ("duplicate",), ("同一路径有多条挂载记录",),
         "逐行核对挂载顺序和用途。", "同一位置有多条设置，需要核对哪一条有效。"),
    Case("review_syntax", ("syntax",), ("挂载条目缺少字段",),
         "对照备份检查该行是否被截断。", "一条硬盘设置不完整，请先查看备份。"),
    Case("verify_inventory", ("missing", "required"), ("原机设备未接入或不可见", "配置仍引用旧标识或填写错误"),
         "先确认原机磁盘是否接齐，再用原机分区清单核对标识。", "找不到系统需要的分区，请先确认原来的硬盘都已连接。"),
    Case("check_optional", ("missing", "optional"), ("可选设备已断开", "可选挂载引用已过期"),
         "核对可选设备用途，不能据此判断启动失败。", "有一个可选分区没有找到，请确认是否还需要它。"),
    Case("collect_inventory", ("inventory",), ("缺少可用的分区清单",),
         "补充分区清单后重新检查。", "还没读到硬盘信息，暂时无法确认设置是否正确。"),
    Case("read_config", ("unreadable",), ("未读取到挂载配置",),
         "核对目标根目录和读取权限。", "没有读到硬盘设置，请先确认选中的系统。"),
    Case("check_reference", ("unsupported",), ("设备引用无法核验",),
         "核对设备映射、引用格式和转义字符。", "部分硬盘设置暂时无法确认。"),
    Case("review_history", ("clear", "wait"), ("当前引用匹配，但过去有设备等待或挂载失败记录",),
         "核对故障时间和当次启动日志，不用旧日志推断当前故障。", "目前的硬盘设置能匹配，过去曾有连接或读取问题。"),
)

# 历史日志不一定属于同一次启动或同一设备，只改变补证方向。
CONTEXT = (
    ("存储 I/O 错误", "核对报错设备和时间，排查读盘问题。"),
    ("文件系统错误", "核对当时出错的分区及文件系统。"),
    ("挂载或设备等待失败", "核对等待的是哪个设备以及发生在哪次启动。"),
)


def observations(finding, readable):
    """只检索结构化原因码，设备名、配置原文和日志不能成为检索指令。"""
    if readable is False and not finding["evidence"]:
        yield None, {"unreadable"}
    for item in finding["evidence"]:
        if item["status"] != "clear":
            tags = set(item.get("reasons", ()))
            tags.add("optional" if item["optional"] else "required")
            yield int(item["line"]), tags


def retrieve(report):
    """同一份报告可重放，按行保留证据。结果不回写检测器或修复候选。"""
    mode = report.get("mode")
    if mode not in ("offline", "local_static"):
        return []
    finding = next((x for x in report.get("skills", []) if x["id"] == "fstab.references"
                    and x["mode"] == mode), None)
    if not finding:
        return []
    signals = {h["signal"] for h in report.get("history", [])}
    facts = list(observations(finding, report.get("fstab_readable")))
    if finding["status"] == "clear" and "挂载或设备等待失败" in signals:
        facts.append((None, {"clear", "wait"}))
    results = []
    for case in CASES:
        lines = [line for line, tags in facts if tags.issuperset(case.needs)]
        if not lines:
            continue
        history = [dict(signal=s, check=c) for s, c in CONTEXT if s in signals
                   and case.key in ("verify_inventory", "review_history", "check_optional")]
        results.append(dict(case=case.key, source="fstab.references", mode=mode,
                            lines=[n for n in lines if n is not None], causes=list(case.causes),
                            check=case.check, plain=case.plain, history=history))
    return results


def enrich(report, online=None):
    """检索失败时保留原始诊断，避免知识层故障中断救援。"""
    try:
        from retrieval import explain
        import profiles
        if online is None or profiles.active=="rules":
            from preferences import load
            mode = profiles.retrieval_mode(load()["mode"])
            if mode == "off":
                from evidence import normalize
                from overview import overview
                pack = normalize(report)
                return dict(report, knowledge=dict(status="disabled", backend="off", cases=[],
                            options=[], evidence=pack, overview=overview(report, pack)))
            online = mode == "online"
        if profiles.active=="local":
            from preferences import load as load_prefs
            online = "local" if load_prefs().get("local_embed_url") else False
        cases = retrieve(report)
        analysis = explain(report, online)
    except Exception:
        return dict(report, knowledge={"status": "unavailable", "cases": []})
    matched = cases or analysis["options"]
    return dict(report, knowledge={"status": "matched" if matched else "no_match", "cases": cases, **analysis})
