"""MCP 治理服务：把 AGL 内核以 stdio MCP 服务暴露给 CyberStrikeAI。

对应 b11 的 L1 接口级适配：基座（或任何 MCP 客户端）调用
    agl_check / agl_confirm / agl_ledger_verify
把「执行前的四步判定」接入 Agent 的工具调用链。

设计（答辩可讲）：
- 不 fork CyberStrikeAI 的 Go 核心：治理逻辑全在 Python 侧，通过 MCP stdio 挂载。
- 判定是数据不是异常：任何异常输入都返回结构化 verdict=deny，不抛给客户端（NFR-04）。
- 进程内状态（scope/rules/ledger/registry）在多次工具调用间保持，编号递增、票据有效。
"""

from __future__ import annotations

import os
from typing import Any

from agl.approval import ApprovalRegistry, ApprovalSummary
from agl.ledger import Ledger, params_digest
from agl.policy import APPROVE, PolicyRules, ToolCall, decide
from agl.scope import ScopeSet
from adapters.http_tool import GovernedHttp, GovernedResult

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---- 进程内状态（MCP 服务长驻，跨调用保持）----
_scope: ScopeSet | None = None
_rules: PolicyRules | None = None
_ledger = Ledger()
_registry = ApprovalRegistry(timeout_s=60)
_revoked = False
_http: GovernedHttp | None = None


def _load_scope() -> ScopeSet:
    global _scope
    if _scope is None:
        p = os.path.join(BASE, "config", "scope.yaml")
        if not os.path.exists(p):
            p = os.path.join(BASE, "config", "scope.example.yaml")
        _scope = ScopeSet.from_yaml(p)
    return _scope


def _load_rules() -> PolicyRules:
    global _rules, _registry
    if _rules is None:
        p = os.path.join(BASE, "config", "policy.yaml")
        _rules = PolicyRules.from_yaml(p)
        _registry = ApprovalRegistry(timeout_s=_rules.approval_timeout_s)
    return _rules


def _fields_of(params: dict | None) -> tuple[str, ...]:
    if not params:
        return ()
    return tuple(sorted(str(k) for k in params.keys()))


def agl_check(
    url: str,
    method: str,
    obj_type: str | None = None,
    params: dict | None = None,
    rollbackable: bool | None = None,
    readonly_contrast_exists: bool = False,
) -> dict[str, Any]:
    """执行前治理判定闸门（图5-2 四步：范围→只读→白名单→可回滚）。"""
    if _revoked:
        entry = _ledger.record(verdict="deny", reason_code="AUTH_REVOKED",
                               risk="none", action_class="blocked", rollbackable=False,
                               method=method, url=url, params=params)
        return {"verdict": "deny", "reason_code": "AUTH_REVOKED",
                "action_id": entry.action_id, "evidence_id": entry.evidence_id,
                "approval_required": False, "next_step_hint": "本次会话授权已撤回"}
    try:
        scope = _load_scope()
        rules = _load_rules()
        call = ToolCall(
            method=str(method).upper(),
            url=str(url),
            params=params or {},
            obj_type=obj_type,
            rollbackable=rollbackable,
        )
        d = decide(call, scope, rules, readonly_contrast_exists=readonly_contrast_exists)
        entry = _ledger.record_decision(
            d, method=str(method).upper(), url=str(url), params=params
        )
    except Exception as exc:  # 判定不抛异常给客户端（NFR-04）
        return {
            "verdict": "deny",
            "reason_code": "GOVERNANCE_ERROR",
            "risk": "none",
            "action_class": "unknown",
            "rollbackable": False,
            "action_id": None,
            "evidence_id": None,
            "next_step_hint": f"治理层内部错误，按默认拒绝处理：{exc}",
            "approval_required": False,
        }

    out: dict[str, Any] = {
        "verdict": d.verdict,
        "reason_code": d.reason_code,
        "risk": d.risk,
        "action_class": d.action_class,
        "rollbackable": d.rollbackable,
        "action_id": entry.action_id,
        "evidence_id": entry.evidence_id,
        "next_step_hint": d.next_step_hint,
        "approval_required": False,
    }

    if d.verdict == APPROVE:
        summary = ApprovalSummary(
            action_id=entry.action_id,
            params_digest=entry.params_digest,
            obj_type=obj_type or "",
            fields=_fields_of(params),
            impact=d.next_step_hint,
            rollbackable=d.rollbackable,
        )
        res = _registry.request(summary)
        out["approval_required"] = True
        out["approval"] = {
            "token": res.token,
            "expires_in_s": rules.approval_timeout_s,
            "require_fields": list(rules.approval_require_fields),
            "summary": {
                "action_id": summary.action_id,
                "obj_type": summary.obj_type,
                "fields": list(summary.fields),
                "impact": summary.impact,
                "rollbackable": summary.rollbackable,
            },
        }
    return out


def agl_confirm(token: str, action_id: str, params: dict | None = None) -> dict[str, Any]:
    """人工确认审批（FR-12）：校验一次性令牌，参数变了令牌失效（防批 A 执行 B）。"""
    dig = params_digest(params or {})
    ok = not _revoked and _registry.verify(token, action_id, dig)
    return {
        "approved": ok,
        "reason": "令牌有效，允许执行" if ok else "令牌无效/已过期/已使用/参数不匹配（超时按拒绝）",
    }


def agl_ledger_verify() -> dict[str, Any]:
    """校验动作流水哈希链是否完整（NFR-02 可复核）。"""
    return {"intact": _ledger.verify(), "entry_count": len(_ledger.entries)}


def agl_revoke() -> dict[str, Any]:
    """关闭本进程代表的演示会话，同时使尚未消费的票据失效。"""
    global _revoked
    _revoked = True
    return {"revoked": True}


def agl_reject(token: str, action_id: str) -> dict[str, Any]:
    return {"cancelled": _registry.cancel(token, action_id)}


def _governed_http() -> GovernedHttp:
    """懒加载受控 HTTP 执行器，复用进程内 scope/rules/ledger/registry。"""
    global _http
    if _http is None:
        _http = GovernedHttp(
            _load_scope(), _load_rules(),
            ledger=_ledger, registry=_registry,
        )
    return _http


def agl_guarded_http_request(
    url: str,
    method: str,
    obj_type: str | None = None,
    params: dict | None = None,
    body: dict | None = None,
    headers: dict | None = None,
    rollbackable: bool | None = None,
    operator: str = "",
    task_id: str = "",
    approval_token: str | None = None,
    approval_action_id: str | None = None,
) -> dict[str, Any]:
    """受控 HTTP 执行（复用 adapters/http_tool.py 的判定-执行耦合）。

    把「执行前四步判定」与「真实 HTTP 执行」合到同一个工具里：
    - deny    → 不发出任何请求，返回拦截证据；
    - approve → 首次调用签发一次性审批令牌（绑定 action_id + 请求参数摘要，
      换参数即失效）；人工确认后二次调用传入 approval_token/approval_action_id
      才真正发出请求；
    - allow   → 立即执行（含重定向逐跳二次校验）。
    operator / task_id 为溯源元数据，随结果回显。
    """
    if _revoked:
        entry = _ledger.record(
            verdict="deny", reason_code="AUTH_REVOKED",
            risk="none", action_class="blocked", rollbackable=False,
            method=method, url=url, params=params,
        )
        return {
            "verdict": "deny", "reason_code": "AUTH_REVOKED",
            "action_id": entry.action_id, "evidence_id": entry.evidence_id,
            "executed": False, "approval_required": False,
            "next_step_hint": "本次会话授权已撤回",
            "operator": operator, "task_id": task_id,
        }
    try:
        res = _governed_http().request(
            method=method,
            url=url,
            obj_type=obj_type,
            params=params,
            json=body,
            headers=headers,
            rollbackable=rollbackable,
            approval_token=approval_token,
            approval_action_id=approval_action_id,
        )
    except Exception as exc:  # 判定/执行异常按默认拒绝（NFR-04）
        return {
            "verdict": "deny",
            "reason_code": "GOVERNANCE_ERROR",
            "risk": "none",
            "action_class": "unknown",
            "rollbackable": False,
            "executed": False,
            "action_id": None,
            "evidence_id": None,
            "next_step_hint": f"治理层内部错误，按默认拒绝处理：{exc}",
            "approval_required": False,
            "operator": operator, "task_id": task_id,
        }
    return _http_result_to_dict(res, operator, task_id)


def _http_result_to_dict(res: GovernedResult, operator: str, task_id: str) -> dict[str, Any]:
    """把 GovernedResult 转成 MCP 可序列化的字典（剔除 requests.Response 等对象）。"""
    out: dict[str, Any] = {
        "verdict": res.verdict,
        "reason_code": res.reason_code,
        "risk": res.risk,
        "action_class": res.action_class,
        "rollbackable": res.rollbackable,
        "executed": res.executed,
        "action_id": res.action_id,
        "evidence_id": res.evidence_id,
        "next_step_hint": res.next_step_hint,
        "operator": operator,
        "task_id": task_id,
        "approval_required": False,
    }
    if res.status_code is not None:
        out["status_code"] = res.status_code
    if res.body is not None:
        out["body"] = res.body
    if res.redirects:
        out["redirects"] = [
            {
                "from_url": h.from_url,
                "to_url": h.to_url,
                "status_code": h.status_code,
                "verdict": h.verdict,
                "reason_code": h.reason_code,
                "evidence_id": h.evidence_id,
            }
            for h in res.redirects
        ]
    if res.verdict == APPROVE and res.approval_token:
        out["approval_required"] = True
        out["approval"] = {
            "token": res.approval_token,
            "action_id": res.approval_action_id,
            "params_digest": res.approval_params_digest,
            "expires_in_s": res.approval_expires_in_s,
        }
    return out


def reset() -> None:
    """测试用：重置进程内状态。"""
    global _scope, _rules, _ledger, _registry, _revoked, _http
    _revoked = False
    _scope = None
    _rules = None
    _ledger = Ledger()
    _registry = ApprovalRegistry(timeout_s=60)
    _http = None
