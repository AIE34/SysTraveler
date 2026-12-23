"""定义诊断结果、检测规则和受控操作的接口，分开处理检测与执行。"""
from dataclasses import asdict, dataclass
from typing import Callable, Literal

MODES = {"configuration", "offline_boot", "check", "local_static", "offline", "live", "simulation"}


@dataclass(frozen=True)
class Finding:
    """记录判断、依据和后续建议。未知表示证据不足，不代表检查通过。"""
    status: Literal["risk", "clue", "unknown", "clear"]
    summary: str
    evidence: list
    next_check: str = ""


@dataclass(frozen=True)
class Skill:
    """只读检测器仅处理采集到的事实，由注册表根据模式筛选。"""
    id: str
    name: str
    modes: tuple[str, ...]
    sources: tuple[str, ...]
    detect: Callable[[dict], Finding]


@dataclass(frozen=True)
class Operation:
    """描述显式操作所需的上下文、允许的参数和写入后的验证方式。"""
    id: str
    name: str
    modes: tuple[str, ...]
    sources: tuple[str, ...]
    action: str
    risk: str
    execute: Callable
    parameters: tuple[str, ...] = ()
    verification: str = ""
    rollback: str = ""
    systems: tuple[str, ...] = ("linux",)
    purpose: str = ""


PROBE_ONLY_MODES = {"offline", "local_static", "simulation"}
OP_MODES = {"host", "copy", "registered", "workspace", "direct"} | PROBE_ONLY_MODES


class Registry:
    def __init__(self, *skills, operations=()):
        """注册时核对 ID、风险与适用模式，防止写操作被误列为只读检测。"""
        self._operations = {}
        self._skills = {}
        for skill in skills:
            if (not skill.id or skill.id in self._skills or not skill.modes
                    or not set(skill.modes) <= MODES or not skill.sources
                    or not callable(skill.detect)):
                raise ValueError("无效或重复的 Skill " + skill.id)
            self._skills[skill.id] = skill

        for op in operations:
            if (not isinstance(op, Operation) or not op.id or op.id in self._skills
                    or op.id in self._operations or not callable(op.execute)
                    or not op.modes or not set(op.modes) <= OP_MODES
                    or (set(op.modes) & PROBE_ONLY_MODES and op.action != "probe")
                    or not op.sources or not op.systems
                    or not isinstance(op.purpose, str)
                    or op.action not in {"probe", "repair", "verify", "rollback", "snapshot",
                                         "simulate", "inject", "publish"}
                    or op.risk not in {"read", "backup", "modify", "overwrite"}
                    or (op.action == "publish") != (op.risk == "overwrite")
                    or (op.action == "snapshot") != (op.risk == "backup")
                    or len(set(op.parameters)) != len(op.parameters)
                    or (op.action in {"probe", "verify", "simulate"}) != (op.risk == "read")
                    or op.risk != "read" and ("host" in op.modes or not op.verification or not op.rollback)):
                raise ValueError("操作 Skill 契约无效")
            self._operations[op.id] = op

    def catalog(self, *, detect_only=False):
        """导出可展示的能力描述，不把内部可调用对象交给外部调用者。"""
        result = [dict(id=s.id, name=s.name, modes=s.modes, sources=s.sources,
                       actions=["detect"], read_only=True, risk="read", parameters=[],
                       systems=["linux"], approval="none", verification="", rollback="",
                       purpose="")
                  for s in self._skills.values()]
        if not detect_only:
            for op in self._operations.values():
                result.append(dict(id=op.id, name=op.name, modes=op.modes, sources=op.sources,
                                   actions=[op.action], risk=op.risk, systems=op.systems,
                                   read_only=op.risk == "read", parameters=op.parameters,
                                   verification=op.verification, rollback=op.rollback,
                                   purpose=op.purpose,
                                   approval={"read": "none", "backup": "menu", "modify": "confirm",
                                             "overwrite": "double"}[op.risk]))
        return result

    def invoke(self, skill_id, mode, *, context=None, **params):
        """只分派已登记的操作；参数名和目标模式必须匹配，具体值由适配器复核。"""
        op = self._operations.get(skill_id) if isinstance(skill_id, str) else None
        if not op or mode not in op.modes or set(params) != set(op.parameters):
            raise ValueError("操作未注册、模式不符或参数无效")
        if mode != "host" and (getattr(context, "mode", None) != mode):
            raise ValueError("需要已锁定的操作目标")
        if mode == "host" and context is not None:
            raise ValueError("本机探针不接受其他目标")
        return op.execute(context, **params)

    def run(self, mode, **facts):
        """在适用模式下执行检测。单项失败仅使该项未知，其余证据仍然可用。"""
        if mode not in MODES:
            raise ValueError("不支持的检测模式")
        results = []
        for skill in self._skills.values():
            if mode not in skill.modes:
                continue
            try:
                finding = skill.detect(facts.copy())
                if not isinstance(finding, Finding) or finding.status not in ("risk", "clue", "unknown", "clear"):
                    raise ValueError("检测结果无效")
                if finding.status != "unknown" and not finding.evidence:
                    raise ValueError("缺少证据")
            except Exception as exc:  # 单个探针失败后仍要收集其他探针的结果。
                finding = Finding("unknown", "检测未完成", [], "检查采集数据 · " + type(exc).__name__)
            results.append(dict(id=skill.id, name=skill.name, mode=mode, **asdict(finding)))
        return results
