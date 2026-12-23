"""内置卡的口述样例参与检索，补问和只读探针只作排查提示。"""
from dataclasses import dataclass

from skills import REGISTRY


# 仅提取只读操作的展示信息，不保存调用对象或参数。
PROBES = {op["id"]: op for op in REGISTRY.catalog()
          if op["read_only"] and op["actions"] == ["probe"]}
MODE_MAP = {
    "check": "host",
    "live": "host",
    "offline": "offline",
    "local_static": "local_static",
    "simulation": "simulation",
}


@dataclass(frozen=True)
class Card:
    key: str
    signals: tuple
    title: str
    symptoms: str
    counter: str
    check: str
    user_phrases: tuple[str, ...] = ()
    questions: tuple[str, ...] = ()
    probes: tuple[str, ...] = ()
    route: str = ""

    def __post_init__(self):
        for phrases in (self.user_phrases, self.questions, self.probes):
            if not isinstance(phrases, tuple) or not all(isinstance(s, str) and s.strip() for s in phrases):
                raise ValueError(f"{self.key} 的排查条目必须是非空短句组成的元组")
        if len(set(self.probes)) != len(self.probes):
            raise ValueError(f"{self.key} 的只读探针存在重复项")
        if not isinstance(self.route, str) or not set(self.probes) <= PROBES.keys():
            raise ValueError(f"{self.key} 的排查说明或只读探针无效")

    @property
    def text(self):
        return "。".join((self.title, self.symptoms, self.counter, self.check, *self.user_phrases))

    def hints(self, mode=None):
        """未指定场景时仅供浏览。实际候选还须由本次报告、目标和可用参数决定。"""
        target = MODE_MAP.get(mode)
        probes = [key for key in self.probes if mode is None or target in PROBES[key]["modes"]]
        details = [
            dict(id=key, name=PROBES[key]["name"], purpose=PROBES[key]["purpose"],
                 modes=list(PROBES[key]["modes"]), parameters=list(PROBES[key]["parameters"]),
                 sources=list(PROBES[key]["sources"]))
            for key in probes
        ]
        return dict(user_phrases=list(self.user_phrases), questions=list(self.questions),
                    route=self.route, probes=probes, probe_details=details,
                    manual_only=bool(self.route and not probes))


def card(key, signals, title, symptoms, counter, check, *, user_phrases=(), questions=(),
         probes=(), route=""):
    return Card(key, tuple(signals.split()), title, symptoms, counter, check,
                user_phrases, questions, probes, route)


def probe_links(cards=None):
    """按只读探针汇总其关联的内置故障卡，用于工具目录与双向联立核对。"""
    if cards is None:
        from casebook import CARDS
        cards = CARDS
    mapping = {
        key: dict(id=key, name=info["name"], modes=list(info["modes"]),
                  sources=list(info["sources"]), parameters=list(info["parameters"]),
                  purpose=info["purpose"],
                  cards=[])
        for key, info in PROBES.items()
    }
    for entry in cards:
        for probe_id in entry.probes:
            if probe_id in mapping:
                mapping[probe_id]["cards"].append(entry.key)
    return mapping


def hint_lines(hints, *, detailed=True):
    """供命令行和卡片浏览共用，旧报告和个人卡没有提示时不输出。"""
    for question in hints.get("questions", ()):
        yield "建议补问", question
    if hints.get("route"):
        yield "排查顺序", hints["route"]
    if hints.get("manual_only"):
        yield "人工核对", "当前场景暂无对应的只读补查工具，不代表已排除故障"
    if hints.get("probes"):
        if detailed and hints.get("probe_details"):
            for item in hints["probe_details"]:
                flags = " ".join("--" + p for p in item["parameters"])
                label = item["name"] + " · " + item["id"] + (f"（需 {flags}）" if flags else "")
                yield "补查参考", label + " · " + item["purpose"]
        else:
            yield "补查参考", "、".join(PROBES[key]["name"] for key in hints["probes"] if key in PROBES)
