"""最小智能体内核（E3）：规划 → 执行 → 假设更新 → 报告。

- planner.py 任务 → 计划（IFR-02 计划 schema 校验，重排记原因）
- loop.py    主循环（IFR-07 四类停止触发）
- memory.py  三分记忆（IFR-04 事实/推断/假设）
"""

from __future__ import annotations

from .loop import AgentLoop, LoopConfig, LoopResult
from .memory import FACT, HYPOTHESIS, INFERENCE, Memory, MemoryEntry
from .planner import Plan, PlanStep, build_plan, reorder, validate_plan

__all__ = [
    "AgentLoop",
    "LoopConfig",
    "LoopResult",
    "FACT",
    "INFERENCE",
    "HYPOTHESIS",
    "Memory",
    "MemoryEntry",
    "Plan",
    "PlanStep",
    "build_plan",
    "validate_plan",
    "reorder",
]
