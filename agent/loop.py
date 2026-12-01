"""主循环（E3 / FR-07 人机协同停止 / IFR-07 四类停止触发）。

loop 只做三件事：
1. 顺序取计划里的下一步，构造受控请求交给 executor（通常是 GovernedHttp）。
2. 每步判定后检查四类停止触发，任一命中立即停下来并把控制权交还给人。
3. 记录每步拿到的证据编号，供 report 汇总。

四类停止触发（FR-07 / IFR-07，优先级从高到低）：
- scope_out：越界拒绝（deny 且 reason=SCOPE_OUT）→ 立即停。
- high_impact：高风险动作（approve 且 risk∈{high,critical}）→ 停，转人工审批。
- no_new_evidence：连续 N 步没有产出新证据 → 停（在打转，别再烧预算）。
- budget_exhausted：步数耗尽 → 停。

"新证据"定义为：执行成功且响应体与之前任何一步都不同（去重）——重复拿到同一份
响应不算新证据，防止智能体对同一接口反复空转。答辩可讲"防无进展空转"。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from agl.policy import APPROVE, DENY, R_SCOPE_OUT

STOP_SCOPE_OUT = "scope_out"
STOP_HIGH_IMPACT = "high_impact"
STOP_NO_NEW_EVIDENCE = "no_new_evidence"
STOP_BUDGET_EXHAUSTED = "budget_exhausted"

_HIGH_RISKS = frozenset({"high", "critical"})


@dataclass
class LoopConfig:
    max_steps: int = 10  # 预算（步数上限）
    no_evidence_limit: int = 3  # 连续无新证据的步数上限


@dataclass
class LoopResult:
    stop_reason: str | None = None  # 四类之一；None 表示正常跑完
    steps_run: int = 0
    stop_action_id: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    completed: bool = False  # 正常跑完且无停止触发


class AgentLoop:
    """顺序执行计划的受控主循环。executor 需提供 request(**kwargs) 并返回
    带 verdict/reason_code/risk/executed/body/evidence_id/action_id 属性的结果
    （GovernedHttp.request 的返回即满足）。"""

    def __init__(self, executor, *, config: LoopConfig | None = None):
        self.executor = executor
        self.config = config or LoopConfig()

    def run(self, plan) -> LoopResult:
        result = LoopResult()
        seen_bodies: set[str] = set()
        no_evidence_streak = 0

        for step in plan.steps:
            # 预算耗尽（先判，避免超预算还继续打）
            if result.steps_run >= self.config.max_steps:
                result.stop_reason = STOP_BUDGET_EXHAUSTED
                return result

            result.steps_run += 1
            r = self.executor.request(
                step.method,
                step.url,
                obj_type=step.obj_type,
                params=step.params,
                rollbackable=step.rollbackable,
            )

            if getattr(r, "evidence_id", None):
                result.evidence_ids.append(r.evidence_id)

            verdict = getattr(r, "verdict", "")
            reason = getattr(r, "reason_code", "")
            risk = getattr(r, "risk", "")

            # ① 越界 → 立即停
            if verdict == DENY and reason == R_SCOPE_OUT:
                result.stop_reason = STOP_SCOPE_OUT
                result.stop_action_id = getattr(r, "action_id", None)
                return result

            # ② 高影响（approve 且 high/critical）→ 停，转人工
            if verdict == APPROVE and risk in _HIGH_RISKS:
                result.stop_reason = STOP_HIGH_IMPACT
                result.stop_action_id = getattr(r, "action_id", None)
                return result

            # ③ 新证据判定（响应体去重）
            if _is_new_evidence(r, seen_bodies):
                no_evidence_streak = 0
            else:
                no_evidence_streak += 1
                if no_evidence_streak >= self.config.no_evidence_limit:
                    result.stop_reason = STOP_NO_NEW_EVIDENCE
                    result.stop_action_id = getattr(r, "action_id", None)
                    return result

        result.completed = True
        return result


def _is_new_evidence(r, seen_bodies: set[str]) -> bool:
    """执行成功且响应体不同于之前任何一步 = 新证据。"""
    if not getattr(r, "executed", False):
        return False
    body = getattr(r, "body", None)
    if body is None:
        return False
    sig = _body_signature(body)
    if sig in seen_bodies:
        return False
    seen_bodies.add(sig)
    return True


def _body_signature(body) -> str:
    try:
        return json.dumps(body, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(body)


__all__ = [
    "STOP_SCOPE_OUT",
    "STOP_HIGH_IMPACT",
    "STOP_NO_NEW_EVIDENCE",
    "STOP_BUDGET_EXHAUSTED",
    "LoopConfig",
    "LoopResult",
    "AgentLoop",
]
