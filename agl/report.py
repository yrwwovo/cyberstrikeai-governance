"""中文报告（FR-05 / FR-09 / FR-10；IFR-05 / IFR-09 / IFR-10）。

从 Ledger（哈希链流水）+ FindingRegistry（五状态发现库）+ ScopeSet（授权范围）
汇总出一份 Markdown 中文报告：

- 动作摘要表（FR-10）：每行含「动作类型 + 影响等级」两列，不可回滚单独标识。
- 结论引用（FR-05/FR-09）：每条 confirmed 结论都带来源（EV-* 证据编号 +
  原始请求 method+url）与适用前提（premise）。
- 流水完整性：调用 ledger.verify() 报哈希链是否通过（NFR-02）。
"""

from __future__ import annotations

from .findings import CONFIRMED, FindingRegistry
from .ledger import Ledger
from .scope import ScopeSet


def render_report(
    ledger: Ledger,
    *,
    findings: FindingRegistry | None = None,
    scope: ScopeSet | None = None,
    title: str = "动作治理报告",
) -> str:
    lines: list[str] = [f"# {title}", ""]

    lines.extend(_render_scope(scope))
    lines.extend(_render_summary(ledger))
    lines.extend(_render_conclusions(ledger, findings))
    lines.extend(_render_integrity(ledger))

    return "\n".join(lines)


def _render_scope(scope: ScopeSet | None) -> list[str]:
    out = ["## 授权范围"]
    if scope is None:
        out.append("- （未提供授权范围）")
        out.append("")
        return out
    rules = scope.active_rules()
    if not rules:
        out.append("- （无生效授权）")
        out.append("")
        return out
    for r in rules:
        methods = ",".join(r.methods) or "任意"
        objs = ",".join(r.obj_types) or "不限"
        port = f":{r.port}" if r.port is not None else ""
        out.append(
            f"- {r.rule_id}：{r.scheme}://{r.host}{port}{r.path_prefix}"
            f" 方法[{methods}] 对象[{objs}]"
        )
    out.append("")
    return out


def _render_summary(ledger: Ledger) -> list[str]:
    out = ["## 动作摘要", ""]
    out.append("| 动作 | 请求 | 判定 | 动作类型 | 影响等级 | 可否回滚 |")
    out.append("|---|---|---|---|---|---|")
    for e in ledger.entries:
        rollback = "可回滚" if e.rollbackable else "⚠️ 不可回滚"
        out.append(
            f"| {e.action_id} | {e.method} {e.url} | {e.verdict} "
            f"| {e.action_class} | {e.risk} | {rollback} |"
        )
    out.append("")
    return out


def _render_conclusions(ledger: Ledger, findings: FindingRegistry | None) -> list[str]:
    out = ["## 结论"]
    if findings is None:
        out.append("- （无发现库）")
        out.append("")
        return out

    by_action = {e.action_id: e for e in ledger.entries}
    confirmed = [f for f in findings.list_findings() if f.state == CONFIRMED]
    if not confirmed:
        out.append("- （无已确认结论）")
        out.append("")
        return out

    for f in confirmed:
        # 找到把它推进到 confirmed 的那条迁移事件 → trigger_action_id → 流水证据
        ev = findings.confirm_event(f.id)
        entry = by_action.get(ev.trigger_action_id) if ev else None
        out.append(f"### {f.title}")
        out.append(f"- 状态：{f.state}")
        if entry is not None:
            out.append(
                f"- 来源：{entry.evidence_id}（{entry.action_id} · "
                f"{entry.method} {entry.url}）"
            )
        out.append(f"- 适用前提：{f.premise or '（未填写）'}")
        out.append("")
    return out


def _render_integrity(ledger: Ledger) -> list[str]:
    ok = ledger.verify()
    return [
        "## 流水完整性",
        f"- 哈希链校验：{'通过' if ok else '失败'}（共 {len(ledger.entries)} 条记录）",
        "",
    ]


__all__ = ["render_report"]
