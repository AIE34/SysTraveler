"""Only trusted, bundled detectors receive already collected evidence."""
from dataclasses import asdict, dataclass
from typing import Callable, Literal

MODES = {"offline_boot", "check", "local_static", "offline", "live", "simulation"}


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


class Registry:
    def __init__(self, *skills):
        self._skills = {}
        for skill in skills:
            if (not skill.id or skill.id in self._skills or not skill.modes
                    or not set(skill.modes) <= MODES or not skill.sources
                    or not callable(skill.detect)):
                raise ValueError("无效或重复的 Skill " + skill.id)
            self._skills[skill.id] = skill

    def catalog(self):
        return [dict(id=s.id, name=s.name, modes=s.modes, sources=s.sources,
                     actions=["detect"], read_only=True) for s in self._skills.values()]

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
