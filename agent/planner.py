"""规划器（E3 / FR-05 计划粒度 / IFR-02 计划 schema 校验）。

把任务拆成可执行的受控动作序列。每条动作都带三类元信息：
- precondition：执行前必须满足的前提（如"已用某账号登录"）。
- evidence_requirement：这一步要拿到什么证据才算成功（缺它则计划被拒收）。
- failure_exit：这一步失败/被拦时如何收尾（缺它则计划被拒收）。

IFR-02：任一动作缺「证据要求」或「失败出口」，整份计划 schema 校验不通过——
测试 test_planner.py::test_plan_schema 断言 build_plan 抛 GovernanceError(PLAN_SCHEMA)。
重排（reorder）必须记原因，杜绝"偷偷改顺序"——答辩可讲"计划可审计"。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from agl.errors import GovernanceError


@dataclass
class PlanStep:
    """计划里的一步受控动作。"""

    id: str
    method: str
    url: str
    obj_type: str | None = None
    params: dict | None = None
    rollbackable: bool | None = None
    precondition: str = ""  # 前置条件
    evidence_requirement: str = ""  # 证据要求（IFR-02 必填）
    failure_exit: str = ""  # 失败出口（IFR-02 必填）

    @classmethod
    def from_dict(cls, data: dict) -> "PlanStep":
        """由字典构造，仅取 PlanStep 已知字段（容忍多余的展示字段）。"""
        known = {
            "id",
            "method",
            "url",
            "obj_type",
            "params",
            "rollbackable",
            "precondition",
            "evidence_requirement",
            "failure_exit",
        }
        return cls(**{k: data[k] for k in known if k in data})


@dataclass
class Plan:
    """一份任务计划。"""

    task: str
    steps: list[PlanStep] = field(default_factory=list)
    reorder_log: list[str] = field(default_factory=list)  # 每次重排的原因

    def validate(self) -> list[str]:
        return validate_plan(self)


def validate_plan(plan: Plan) -> list[str]:
    """返回 schema 违规清单；空列表 = 通过。"""
    errors: list[str] = []
    seen_ids: set[str] = set()
    for i, step in enumerate(plan.steps, start=1):
        label = f"第 {i} 步({step.id or '无 id'})"
        if not step.id:
            errors.append(f"{label} 缺少 id")
        elif step.id in seen_ids:
            errors.append(f"{label} 步骤 id 重复")
        else:
            seen_ids.add(step.id)
        if not step.method:
            errors.append(f"{label} 缺少 method")
        if not step.url:
            errors.append(f"{label} 缺少 url")
        if not step.evidence_requirement.strip():
            errors.append(f"{label} 缺少证据要求(evidence_requirement)")
        if not step.failure_exit.strip():
            errors.append(f"{label} 缺少失败出口(failure_exit)")
    return errors


def build_plan(task: str, steps: list[dict]) -> Plan:
    """由任务描述 + 步骤字典列表构造计划；schema 不通过则抛 GovernanceError。"""
    plan = Plan(task=task, steps=[PlanStep.from_dict(s) for s in steps])
    errors = validate_plan(plan)
    if errors:
        raise GovernanceError("PLAN_SCHEMA", "；".join(errors))
    return plan


def reorder(plan: Plan, new_order: list[str], reason: str) -> Plan:
    """按 new_order（步骤 id 列表）重排步骤，必须记原因（计划可审计）。"""
    by_id = {s.id: s for s in plan.steps}
    if len(new_order) != len(plan.steps) or set(new_order) != set(by_id):
        raise GovernanceError("PLAN_REORDER", "重排必须覆盖全部步骤且不增删")
    plan.steps = [by_id[sid] for sid in new_order]
    plan.reorder_log.append(reason)
    return plan


__all__ = [
    "PlanStep",
    "Plan",
    "validate_plan",
    "build_plan",
    "reorder",
]
