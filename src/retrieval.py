"""中英文全文检索与可选向量重排。证据置信度独立计算，任何排序都不能授权写入。"""
from collections import Counter
from functools import lru_cache
import math
import re

from casebook import CARDS, eligible, reference
from overview import overview
from evidence import normalize


def tokens(text):
    """中文用相邻双字，保留 ENOSPC、inode、systemd 等完整术语。"""
    for word in re.findall(r"[a-z0-9_]+|[\u3400-\u9fff]+", text.lower()):
        if word.isascii() or len(word) == 1:
            yield word
        else:
            yield from (word[i:i+2] for i in range(len(word)-1))


@lru_cache(maxsize=16)
def corpus(cards):
    docs = [Counter(tokens(c.text)) for c in cards]
    df = Counter(t for doc in docs for t in doc)
    lengths = [sum(doc.values()) for doc in docs]
    return docs, df, lengths, sum(lengths)/len(docs)


def bm25(query, cards=CARDS):
    docs, df, lengths, average = corpus(cards)
    scores = []
    terms = set(tokens(query))
    for doc, size in zip(docs, lengths):
        scale = 1.2 * (0.25 + 0.75 * size / average)
        scores.append(sum(math.log(1 + (len(docs) - df[t] + .5) / (df[t] + .5))
                          * doc[t] * 2.2 / (doc[t] + scale) for t in terms if t in doc))
    return scores


def _service_status(query):
    """只对单个明确的 systemd 退出码或完整退出行限制内置卡。"""
    from symptoms import _SERIAL_STYLE
    text = _SERIAL_STYLE.sub("", query).strip()
    match = re.fullmatch(
        r"(?:(?:systemd\[1\]:[ \t]+)?[^\s:]{1,240}\.service: (?:Main|Control) process exited, "
        r"code=exited,[ \t]*)?status=(\d{3}/[A-Z]+)", text, re.I | re.ASCII)
    if match:
        return {
            "200/CHDIR": "service.env", "203/EXEC": "service.env",
            "208/STDIN": "service.stdio", "209/STDOUT": "service.stdio", "222/STDERR": "service.stdio",
            "216/GROUP": "service.identity", "217/USER": "service.identity",
            "226/NAMESPACE": "service.namespace",
        }.get(match[1].upper())


def search(query, online=False, evidence=None, **context):
    """手动查询允许自由文本。诊断查询仅由内置标签生成，并强制至少一条匹配证据。"""
    if not query.strip() or len(query) > 1000:
        raise ValueError("检索内容需为 1 至 1000 字")
    from library import changes, overlay
    import sqlite3
    cards = eligible(browse=evidence is None, **context)
    warning = False
    try:
        data = changes()
        cards = overlay(cards, context, evidence is None, data)
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error, AttributeError):
        data = {}
        warning = True
    if not cards:
        return dict(backend="none", options=[])
    lexical = bm25(query, cards)
    vectors = None
    backend = "bm25"
    # 向量只为有资格进入结果的内置卡排序。保留完整 BM25 语料的词频统计。
    present = {tag for r in (evidence or []) for tag in r["codes"]}
    from symptoms import only_boot_mount_errors
    mounts_only = (evidence is None and not (context.get("arch") or "").strip()
                   and only_boot_mount_errors(query))

    service = _service_status(query) if evidence is None else None

    def relevant(card):
        if evidence is None:
            if service:
                return card.key == service or card.key in data
            return not mounts_only or card.key == "boot.mount" or card.key in data
        if card.key in ("disk.absent", "disk.changed") and "missing" not in present:
            return False
        if card.key == "config.logs" and "logs" not in present:
            return False
        return bool(present.intersection(card.signals))

    public = [c for c in cards if c.key not in data and relevant(c)]
    if online and public:
        try:
            if online == "local":
                from embedding import similarity_local
                from preferences import load as load_prefs
                cfg = load_prefs()
                scores = similarity_local(query, [c.text for c in public], cfg)
                backend = "bm25+" + (cfg.get("local_embed_model") or "local-embed")
            else:
                from embedding import similarity, model_name
                scores = similarity(query, [c.text for c in public])
                backend = "bm25+" + model_name()
            # 只在整批分数及模型信息有效时启用重排，容忍单位向量点积的舍入误差。
            if len(scores) != len(public) or any(
                type(x) not in (float, int) or not math.isfinite(x) or abs(x) > 1 + 1e-9
                for x in scores
            ):
                raise ValueError("invalid similarity scores")
            vectors = {card.key: value for card, value in zip(public, scores)}
        except Exception:
            vectors = None
            backend = "bm25-fallback"
    high = max(lexical) or 1
    options = []
    for i, card in enumerate(cards):
        if not relevant(card):
            continue
        vec = None if vectors is None else vectors.get(card.key)
        if evidence is None and not lexical[i] and (vec is None or vec < .35):
            continue
        matches = [r for r in (evidence or []) if set(card.signals).intersection(r["codes"])]
        # 同一探针的多行只计一次。历史日志和模拟启动不能证明原机当前状态。
        current = [r for r in matches if r["scope"] not in ("history", "simulation")]
        multiple = len({r["source"] for r in current}) >= 2
        risk = any(r["status"] == "risk" for r in current)
        grade = "待核实"
        if current:
            grade = "高" if multiple and risk else "中" if multiple or risk else "低"
        if (card.key.startswith("user.") or card.key in ("disk.absent", "disk.changed", "disk.quota", "memory.limit")
                or card.key in ("disk.inode", "disk.space") and not any(
                    card.signals[0] in r["codes"] for r in current)):
            grade = "待核实"
        score = lexical[i]/high if vec is None else .45*lexical[i]/high + .55*vec
        options.append(dict(id=card.key, source="local" if card.key in data else reference(card.key), auto=bool(card.signals), title=card.title, symptoms=card.symptoms,
                            counter=card.counter, check=card.check, confidence=grade,
                            refs=[r["ref"] for r in matches], relevance=score,
                            current=bool(current), **card.hints(context.get("mode"))))
    priority = {"高": 3, "中": 2, "低": 1, "待核实": 0}
    # 先看本轮证据，再看可信程度。同一缺盘现象保留两种解释，不按相似度定因。
    options.sort(key=lambda x: (x["current"], priority[x["confidence"]], x["relevance"]), reverse=True)
    # 保留排在前五以外的当前可修复配置，让联合诊断可以覆盖同轮全部故障。
    extra = [o for o in options[5:] if evidence is not None and o["current"] and
             (o["id"].startswith("config.") or o["id"] == "disk.changed")]
    # 先按完整分数选出候选，避免四舍五入在第五名附近制造并列。
    selected = options[:5] + extra
    for option in selected:
        option["relevance"] = round(option["relevance"], 4)
    return dict(backend=backend, options=selected, library_error=warning)


def explain(report, online=False):
    """不发送原报告或原始标签。只将命中证据码的内置标题作为查询。"""
    pack = normalize(report)
    codes = {tag for row in pack["records"] for tag in row["codes"]}
    context = dict(mode=pack["mode"], system=pack["system"], version=pack["version"], arch=pack["arch"])
    query = " ".join(c.title for c in eligible(**context) if codes.intersection(c.signals))
    result = search(query, online, pack["records"], **context) if query else dict(backend="none", options=[])
    return dict(evidence=pack, overview=overview(report, pack), **result)


def _boot_lookup(report, system):
    from boot_inventory import report_cards
    refs = report_cards(report, system)
    target = report["system"]
    cards = {c.key: c for c in eligible(mode="offline", system=target)}
    options = [dict(id=key, title=cards[key].title, refs=values, confidence="待核实",
                    current=False, auto=False, guide=f"syst search --system {target} --plan {key}")
               for key, values in refs.items()]
    return dict(schema="syst.boot_search/1", scope="snapshot", system=target, backend="boot-files",
                read_only=True, authorized=False, options=options)


def search_log_report(path, system=None):
    """Project one exported snapshot. No target access, model request or command execution."""
    from script_checks import decode, history_states, report_snapshot
    from kb.repair import PLANS
    from platform_matrix import MATRIX

    try:
        report = decode(report_snapshot(path))
        if report.get("schema") == "syst.boot_files/1":
            if "probe" in report:
                raise ValueError
            return _boot_lookup(report, system)
        history_states(report)
        codes = report["result"]["codes"]
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise ValueError("请核对报告格式、系统和证据，仅接受完整的离线日志或 boot-files JSON") from None

    if system is not None and system not in MATRIX:
        raise ValueError("请指定支持的 Linux 发行版 ID 或省略 --system")
    context = dict(mode="offline", system=system)
    records = [dict(source="probe.offline_logs", scope="history", codes=[code],
                    ref=code, status="clue") for code in codes]
    selected = [c for c in eligible(**context) if set(c.signals).intersection(codes)]
    query = " ".join(c.title for c in selected)[:1000]
    matches = search(query, evidence=records, **context) if query else dict(backend="none", options=[])
    for item in matches["options"]:
        if item["id"] in PLANS:
            item["guide"] = "syst search --plan " + item["id"]
    return dict(schema="syst.log_search/1", scope="history", read_only=True, authorized=False,
                system=system, codes=codes, **matches)
