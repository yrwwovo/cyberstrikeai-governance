"""记忆三分存储（FR-04）：事实 / 推断 / 假设分开落库，推断与假设可标「待复核」。

对应数据模型的 `evidence` 与 `finding_event` 之间的认知分层：
- fact（事实）：由带证据编号（EV-*）的响应直接支撑，可直接引用。
- inference（推断）：由事实推出来的，**必须标 needs_review=True**，可被后续证据推翻。
- hypothesis（假设）：尚未验证的猜想，验证前不得进入报告结论。

IFR-04：同一事实的「推断」与「事实」两种来源，分别落不同分区；推断可被标记"待复核"。
失效标记（invalidate）对应「假设被证伪 / 事实被更正」：被失效的条目查询返回 None。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

FACT = "fact"
INFERENCE = "inference"
HYPOTHESIS = "hypothesis"
ALL_KINDS = frozenset({FACT, INFERENCE, HYPOTHESIS})


@dataclass
class MemoryEntry:
    key: str
    value: Any
    source: str  # 来源：evidence_id / action_id / 或人工
    kind: str
    needs_review: bool = False
    invalidated: bool = False
    ts: float = field(default_factory=time.time)


class Memory:
    """进程内三分记忆。事实/推断/假设各自独立命名空间。"""

    def __init__(self) -> None:
        self._stores: dict[str, dict[str, MemoryEntry]] = {
            FACT: {},
            INFERENCE: {},
            HYPOTHESIS: {},
        }

    @property
    def facts(self) -> dict[str, MemoryEntry]:
        return self._stores[FACT]

    @property
    def inferences(self) -> dict[str, MemoryEntry]:
        return self._stores[INFERENCE]

    @property
    def hypotheses(self) -> dict[str, MemoryEntry]:
        return self._stores[HYPOTHESIS]

    def store(
        self,
        kind: str,
        key: str,
        value: Any,
        source: str,
        *,
        needs_review: bool | None = None,
    ) -> MemoryEntry:
        """落一条记忆。kind ∈ {fact, inference, hypothesis}。

        needs_review 默认规则：inference/hypothesis 必须标待复核（可显式关闭）；
        fact 默认无需复核。
        """
        if kind not in ALL_KINDS:
            raise ValueError(f"未知记忆类型 {kind}")
        if needs_review is None:
            needs_review = kind in (INFERENCE, HYPOTHESIS)
        entry = MemoryEntry(
            key=key, value=value, source=source, kind=kind, needs_review=needs_review
        )
        self._stores[kind][key] = entry
        return entry

    def get(self, kind: str, key: str) -> MemoryEntry | None:
        """查询一条记忆；已失效（invalidate）的返回 None。"""
        entry = self._stores.get(kind, {}).get(key)
        if entry is None or entry.invalidated:
            return None
        return entry

    def invalidate(self, kind: str, key: str) -> bool:
        """失效标记：把该条目从有效记忆里摘除（不物理删除，留审计痕迹）。"""
        entry = self._stores.get(kind, {}).get(key)
        if entry is None:
            return False
        entry.invalidated = True
        return True


__all__ = [
    "FACT",
    "INFERENCE",
    "HYPOTHESIS",
    "ALL_KINDS",
    "MemoryEntry",
    "Memory",
]
