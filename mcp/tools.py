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


def _binding_digest(method, url, params):
    return params_digest({"method": (method or "").upper(), "url": url, "params": params or {}})


BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---- 进程内状态（MCP 服务长驻，跨调用保持）----
_scope: ScopeSet | None = None
_rules: PolicyRules | None = None
_ledger = Ledger()
_registry = ApprovalRegistry(timeout_s=60)
_revoked = False

# action_id -> {"method","url","params"}：审批层绑定摘要的原始三元组，
# 供 agl_confirm 在只拿到 (token, action_id) 时重算绑定摘要。
_bindings: dict[str, dict[str, Any]] = {}


def _load_scope() -> ScopeSet:
    """加载授权范围。

    默认读 config/scope.yaml（缺失回退 scope.example.yaml）。
    设置环境变量 AGL_SCOPE 可指向另一份 scope 文件——这只改变「scope 从哪读」，
    不是跳过 scope 校验；用于验证重定向等场景下的临时授权范围。
    """
    global _scope
    if _scope is None:
        p = os.environ.get("AGL_SCOPE") or os.path.join(BASE, "config", "scope.yaml")
        if not os.path.isabs(p):
            p = os.path.join(BASE, p)
        if not os.path.exists(p):
            fallback = os.path.join(BASE, "config", "scope.example.yaml")
            if p != fallback:
                raise FileNotFoundError(f"AGL_SCOPE 指向的 scope 文件不存在: {p}")
            p = fallback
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
        # 审批层绑定摘要：method + url + params（与受控执行器保持同一口径），
        # 换方法/换 URL/换参数任一改动都会让令牌失效。
        binding = _binding_digest(str(method).upper(), str(url), params or {})
        _bindings[entry.action_id] = {
            "method": str(method).upper(),
            "url": str(url),
            "params": params or {},
        }
        summary = ApprovalSummary(
            action_id=entry.action_id,
            params_digest=binding,
            obj_type=obj_type or "",
            fields=_fields_of(params),
            impact=d.next_step_hint,
            rollbackable=d.rollbackable,
        )
        res = _registry.request(summary)
        out["approval_required"] = True
        out["approval"] = {
            "token": res.token,
            "params_digest": binding,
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
    """人工确认审批（FR-12）：校验一次性令牌，参数变了令牌失效（防批 A 执行 B）。

    令牌绑定的是「method + url + params」摘要。若该 action_id 由本进程签发过，
    用登记的原始三元组重算摘要；并额外校验调用方传入的 params 与登记值一致。
    """
    stored = _bindings.get(action_id)
    if stored is not None:
        if params is not None and params != stored["params"]:
            return {
                "approved": False,
                "reason": "参数与申请时不一致（批 A 执行 B），拒绝执行",
            }
        dig = _binding_digest(stored["method"], stored["url"], stored["params"])
    else:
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
