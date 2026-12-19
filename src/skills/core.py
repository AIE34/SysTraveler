"""Bundled skills. Fact-only detection and explicit operations are separate paths."""
from dataclasses import asdict, dataclass
from typing import Callable, Literal

MODES = {"configuration", "offline_boot", "check", "local_static", "offline", "live", "simulation"}


@dataclass(frozen=True)
class Finding:
    status: Literal["risk", "clue", "unknown", "clear"]
    summary: str
    evidence: list
    next_check: str = ""


@dataclass(frozen=True)
class Skill:
    id: str
    name: str
    modes: tuple[str, ...]
    sources: tuple[str, ...]
    detect: Callable[[dict], Finding]


@dataclass(frozen=True)
class Operation:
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


class Registry:
    def __init__(self, *skills, operations=()):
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
                    or not op.modes or not set(op.modes) <= {"host", "copy", "registered", "workspace"}
                    or not op.sources or not op.systems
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
        result = [dict(id=s.id, name=s.name, modes=s.modes, sources=s.sources,
                       actions=["detect"], read_only=True, risk="read", parameters=[],
                       systems=["linux"], approval="none", verification="", rollback="")
                  for s in self._skills.values()]
        if not detect_only:
            for op in self._operations.values():
                result.append(dict(id=op.id, name=op.name, modes=op.modes, sources=op.sources,
                                   actions=[op.action], risk=op.risk, systems=op.systems,
                                   read_only=op.risk == "read", parameters=op.parameters,
                                   verification=op.verification, rollback=op.rollback,
                                   approval={"read": "none", "backup": "menu", "modify": "confirm",
                                             "overwrite": "double"}[op.risk]))
        return result

    def invoke(self, skill_id, mode, *, context=None, **params):
        op = self._operations.get(skill_id) if isinstance(skill_id, str) else None
        if not op or mode not in op.modes or set(params) != set(op.parameters):
            raise ValueError("操作未注册、模式不符或参数无效")
        if mode != "host" and (getattr(context, "mode", None) != mode):
            raise ValueError("需要已锁定的操作目标")
        if mode == "host" and context is not None:
            raise ValueError("本机探针不接受其他目标")
        return op.execute(context, **params)

    def run(self, mode, **facts):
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
            except Exception as exc:  # One detector must not suppress unrelated findings.
                finding = Finding("unknown", "检测未完成", [], "检查采集数据 · " + type(exc).__name__)
            results.append(dict(id=skill.id, name=skill.name, mode=mode, **asdict(finding)))
        return results
