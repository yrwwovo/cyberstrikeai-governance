"""五状态机（FR-08）：suspected → testing → confirmed / rejected / inconclusive。

对应数据模型 `finding` + `finding_event` 两张表。状态迁移**不可跳级**：
任何不在 `_TRANSITIONS` 里的迁移（如 suspected→confirmed）都会抛 `GovernanceError`
且状态保持不变，迁移事件不落库——「跳级次数 0」是答辩验收指标。

设计（答辩可讲）：
- 状态是「调查进度的契约」：怀疑 → 正在验证 → 才有资格下结论，杜绝"上来就定性"。
- 每次迁移记一条 `FindingEvent`（from_state/to_state/ts/trigger_action_id），
  结论可倒查"是哪一步动作把状态推到这里"。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .errors import GovernanceError

SUSPECTED = "suspected"
TESTING = "testing"
CONFIRMED = "confirmed"
REJECTED = "rejected"
INCONCLUSIVE = "inconclusive"

ALL_STATES = frozenset({SUSPECTED, TESTING, CONFIRMED, REJECTED, INCONCLUSIVE})
TERMINAL_STATES = frozenset({CONFIRMED, REJECTED, INCONCLUSIVE})

# 合法迁移：suspected 只能进 testing，testing 才能下结论，结论态不可再迁。
_TRANSITIONS: dict[str, frozenset[str]] = {
    SUSPECTED: frozenset({TESTING}),
    TESTING: frozenset({CONFIRMED, REJECTED, INCONCLUSIVE}),
    CONFIRMED: frozenset(),
    REJECTED: frozenset(),
    INCONCLUSIVE: frozenset(),
}


@dataclass
class FindingEvent:
    """一次状态迁移（对应 finding_event 表）。"""

    finding_id: str
    from_state: str
    to_state: str
    trigger_action_id: str
    ts: float = field(default_factory=time.time)


@dataclass
class Finding:
    """一条发现（对应 finding 表）。"""

    id: str
    title: str
    state: str = SUSPECTED
    engagement_id: str = ""
    premise: str = ""  # 适用前提（FR-05：报告引用结论时必须带来源与适用前提）
    first_seen: float = field(default_factory=time.time)
    last_change: float = field(default_factory=time.time)

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES


class FindingRegistry:
    """内存版发现库 + 迁移事件流水（可替换为 SQLite 落库）。"""

    def __init__(self) -> None:
        self._findings: dict[str, Finding] = {}
        self._events: list[FindingEvent] = []

    @property
    def events(self) -> list[FindingEvent]:
        return list(self._events)

    def create(
        self,
        title: str,
        finding_id: str | None = None,
        engagement_id: str = "",
        premise: str = "",
    ) -> Finding:
        fid = finding_id or f"FND-{len(self._findings) + 1:04d}"
        if fid in self._findings:
            raise GovernanceError("FND_DUP", f"发现 {fid} 已存在")
        f = Finding(id=fid, title=title, engagement_id=engagement_id, premise=premise)
        self._findings[fid] = f
        return f

    def list_findings(self) -> list[Finding]:
        """按创建顺序返回全部发现（报告汇总用）。"""
        return list(self._findings.values())

    def set_premise(self, finding_id: str, premise: str) -> Finding:
        """补写一条结论的适用前提（FR-05）。"""
        f = self.get(finding_id)
        f.premise = premise
        f.last_change = time.time()
        return f

    def confirm_event(self, finding_id: str) -> FindingEvent | None:
        """返回把该发现推进到 confirmed 的那条迁移事件（报告引用结论来源用）。"""
        for ev in reversed(self._events):
            if ev.finding_id == finding_id and ev.to_state == CONFIRMED:
                return ev
        return None

    def get(self, finding_id: str) -> Finding:
        f = self._findings.get(finding_id)
        if f is None:
            raise GovernanceError("FND_NOT_FOUND", f"没有发现 {finding_id}")
        return f

    def transit(self, finding_id: str, to_state: str, trigger_action_id: str) -> Finding:
        """迁移到 to_state；非法迁移抛 GovernanceError 且状态与事件均不变（FR-08）。"""
        if to_state not in ALL_STATES:
            raise GovernanceError("FND_BAD_STATE", f"未知状态 {to_state}")
        f = self.get(finding_id)
        if to_state not in _TRANSITIONS[f.state]:
            raise GovernanceError(
                "FND_NO_SKIP",
                f"禁止从 {f.state} 直接迁移到 {to_state}（须经合法路径），状态保持不变",
            )
        ev = FindingEvent(
            finding_id=finding_id,
            from_state=f.state,
            to_state=to_state,
            trigger_action_id=trigger_action_id,
        )
        self._events.append(ev)
        f.state = to_state
        f.last_change = ev.ts
        return f


__all__ = [
    "SUSPECTED",
    "TESTING",
    "CONFIRMED",
    "REJECTED",
    "INCONCLUSIVE",
    "ALL_STATES",
    "TERMINAL_STATES",
    "Finding",
    "FindingEvent",
    "FindingRegistry",
]
