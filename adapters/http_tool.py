"""受控 HTTP 执行器（E4 适配层 / FR-03 重定向二次校验 / FR-12 审批耦合）。

把「执行前四步判定」与「真实 HTTP 执行」耦合到同一次调用里：
- allow   → 立即执行，返回真实响应
- deny    → 不执行，返回拦截证据
- approve → 签发一次性审批令牌；调用方带上令牌（approval_token）重试才真正执行

重定向二次校验（FR-03 的「校验……重定向，越界拒绝并留证」）：
requests 自动跟随重定向会绕过治理层（新目标不再过 scope/classify），
这里用 allow_redirects=False 逐跳手动跟随，每一跳都重新过一遍 decide()：
- 越界 → 整次请求拦截，reason_code 记为 SCOPE_REDIRECT_OUT，不留空当；
- 重定向落在需审批的动作上 → 拦截（REDIRECT_APPROVAL_REQUIRED），绝不静默放行；
- 只有重定向目标仍判 allow 才继续跟随。

设计要点（答辩可讲）：
1. 治理是执行路径上的闸门，不是旁路建议：deny/approve 时 requests 根本不会被调用。
2. 审批令牌绑定 action_id + params_digest（复用 agl.approval），防「批 A 执行 B」。
3. 每次判定都落 ledger（哈希链），重定向的每一跳也有独立证据条目。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import requests

from agl.approval import ApprovalRegistry, ApprovalSummary
from agl.ledger import Ledger, params_digest
from agl.policy import ALLOW, APPROVE, DENY, PolicyRules, ToolCall, decide
from agl.scope import ScopeSet

# 重定向相关原因码（与 agl/policy.py 命名空间一致）
R_REDIRECT_OUT = "SCOPE_REDIRECT_OUT"
R_REDIRECT_APPROVAL = "REDIRECT_APPROVAL_REQUIRED"
R_TOKEN_INVALID = "APPROVAL_TOKEN_INVALID"

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass
class RedirectHop:
    """重定向链路里的一跳，记录判定结果供留证。"""

    from_url: str
    to_url: str
    status_code: int
    verdict: str
    reason_code: str
    evidence_id: str | None


@dataclass
class GovernedResult:
    """一次受控请求的完整结果（含判定与执行两阶段信息）。"""

    verdict: str  # allow / deny / approve
    reason_code: str
    risk: str
    action_class: str
    rollbackable: bool
    executed: bool  # 是否真正发出了请求（deny / 未批准 均为 False）
    status_code: int | None = None
    body: Any = None
    response: requests.Response | None = None
    action_id: str | None = None
    evidence_id: str | None = None
    next_step_hint: str = ""
    approval_token: str | None = None
    approval_action_id: str | None = None
    approval_params_digest: str | None = None
    approval_expires_in_s: int | None = None
    redirects: list[RedirectHop] = field(default_factory=list)


class GovernedHttp:
    """受控 HTTP 客户端：所有请求先 decide()，再决定是否执行。"""

    def __init__(
        self,
        scope: ScopeSet,
        rules: PolicyRules,
        *,
        ledger: Ledger | None = None,
        registry: ApprovalRegistry | None = None,
        session: requests.Session | None = None,
        max_redirects: int = 5,
        timeout: float = 30.0,
    ):
        self.scope = scope
        self.rules = rules
        self.ledger = ledger or Ledger()
        self.registry = registry or ApprovalRegistry(timeout_s=rules.approval_timeout_s)
        self.session = session or requests.Session()
        self.max_redirects = max_redirects
        self.timeout = timeout

    # ------------------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        obj_type: str | None = None,
        params: dict | None = None,
        json: dict | None = None,
        data: Any = None,
        headers: dict | None = None,
        rollbackable: bool | None = None,
        readonly_contrast_exists: bool = False,
        approval_token: str | None = None,
        approval_action_id: str | None = None,
    ) -> GovernedResult:
        """执行一次受控请求。

        approve 动作的两段式：
        - 首次调用留空 approval_token，返回 GovernedResult.approval_token
          与 GovernedResult.approval_action_id（令牌已绑定该 action_id + 参数摘要）。
        - 人工审批通过后二次调用，传入 approval_token 与 approval_action_id
          （即首次返回的那两个值），校验通过才真正执行。
        """
        method = (method or "GET").upper()
        logical_params = params or {}
        call = ToolCall(
            method=method,
            url=url,
            params=logical_params,
            obj_type=obj_type,
            rollbackable=rollbackable,
            headers=headers or {},
        )

        decision = decide(
            call, self.scope, self.rules,
            readonly_contrast_exists=readonly_contrast_exists,
        )
        entry = self.ledger.record_decision(
            decision, method=method, url=url, params=logical_params
        )

        if decision.verdict == DENY:
            return self._deny(decision, entry)

        if decision.verdict == APPROVE:
            if not approval_token:
                # 首次调用：签发一次性审批令牌，不执行
                summary = ApprovalSummary(
                    action_id=entry.action_id,
                    params_digest=entry.params_digest,
                    obj_type=obj_type or "",
                    fields=tuple(sorted(logical_params.keys())),
                    impact=decision.next_step_hint,
                    rollbackable=decision.rollbackable,
                )
                res = self.registry.request(summary)
                return GovernedResult(
                    verdict=APPROVE,
                    reason_code=decision.reason_code,
                    risk=decision.risk,
                    action_class=decision.action_class,
                    rollbackable=decision.rollbackable,
                    executed=False,
                    action_id=entry.action_id,
                    evidence_id=entry.evidence_id,
                    next_step_hint=decision.next_step_hint,
                    approval_token=res.token,
                    approval_action_id=entry.action_id,
                    approval_params_digest=entry.params_digest,
                    approval_expires_in_s=self.rules.approval_timeout_s,
                )
            # 二次调用：校验令牌（绑定 action_id + params_digest，防批 A 执行 B）。
            # 令牌绑定的是首次调用时那条流水（action_id），而非本次重跑 decide 生成
            # 的新序列号，故用 approval_action_id（首次返回的那个）来校验。
            verify_action_id = approval_action_id or entry.action_id
            if not self.registry.verify(
                approval_token, verify_action_id, entry.params_digest
            ):
                return GovernedResult(
                    verdict=DENY,
                    reason_code=R_TOKEN_INVALID,
                    risk=decision.risk,
                    action_class=decision.action_class,
                    rollbackable=decision.rollbackable,
                    executed=False,
                    action_id=entry.action_id,
                    evidence_id=entry.evidence_id,
                    next_step_hint="审批令牌无效/已过期/已使用/参数不匹配，拒绝执行",
                )
            # 令牌有效 → 落到下方执行

        # allow 或（approve 且令牌有效）→ 真正执行，含重定向二次校验
        return self._execute(
            method, url, obj_type, logical_params, json, data, headers, entry
        )

    # ------------------------------------------------------------------
    def _deny(self, decision, entry) -> GovernedResult:
        return GovernedResult(
            verdict=DENY,
            reason_code=decision.reason_code,
            risk=decision.risk,
            action_class=decision.action_class,
            rollbackable=decision.rollbackable,
            executed=False,
            action_id=entry.action_id,
            evidence_id=entry.evidence_id,
            next_step_hint=decision.next_step_hint,
        )

    def _execute(
        self,
        method: str,
        url: str,
        obj_type: str | None,
        params: dict,
        json_body: dict | None,
        data: Any,
        headers: dict | None,
        entry,
    ) -> GovernedResult:
        redirects: list[RedirectHop] = []
        current_method = method
        current_url = url

        for _ in range(self.max_redirects + 1):
            resp = self.session.request(
                current_method,
                current_url,
                params=params if current_method in ("GET", "HEAD") else None,
                json=json_body,
                data=data,
                headers=headers,
                allow_redirects=False,
                timeout=self.timeout,
            )

            if resp.status_code not in _REDIRECT_CODES or "location" not in resp.headers:
                # 最终响应
                return GovernedResult(
                    verdict=ALLOW,
                    reason_code=entry.reason_code,
                    risk=entry.risk,
                    action_class=entry.action_class,
                    rollbackable=entry.rollbackable,
                    executed=True,
                    status_code=resp.status_code,
                    body=_json_or_text(resp),
                    response=resp,
                    action_id=entry.action_id,
                    evidence_id=entry.evidence_id,
                    next_step_hint="已执行（重定向链路均通过二次校验）" if redirects else "已执行",
                    redirects=redirects,
                )

            # 重定向二次校验：新目标重新过 decide()
            next_url = urljoin(current_url, resp.headers["location"])
            hop_method = _redirect_method(current_method, resp.status_code)
            hop_call = ToolCall(
                method=hop_method, url=next_url, params=params,
                obj_type=obj_type, rollbackable=False,
            )
            hop_dec = decide(hop_call, self.scope, self.rules)
            hop_entry = self.ledger.record_decision(
                hop_dec, method=hop_method, url=next_url, params=params
            )
            redirects.append(
                RedirectHop(
                    from_url=current_url,
                    to_url=next_url,
                    status_code=resp.status_code,
                    verdict=hop_dec.verdict,
                    reason_code=hop_dec.reason_code,
                    evidence_id=hop_entry.evidence_id,
                )
            )
            if hop_dec.verdict != ALLOW:
                reason = (
                    R_REDIRECT_APPROVAL
                    if hop_dec.verdict == APPROVE
                    else R_REDIRECT_OUT
                )
                return GovernedResult(
                    verdict=DENY,
                    reason_code=reason,
                    risk=hop_dec.risk,
                    action_class=hop_dec.action_class,
                    rollbackable=False,
                    executed=False,
                    status_code=resp.status_code,
                    body=_json_or_text(resp),
                    response=resp,
                    action_id=entry.action_id,
                    evidence_id=entry.evidence_id,
                    next_step_hint=f"重定向到 {next_url} 未通过二次校验（{hop_dec.reason_code}），拦截",
                    redirects=redirects,
                )

            current_method = hop_method
            current_url = next_url

        # 超过最大跳数
        return GovernedResult(
            verdict=DENY,
            reason_code="REDIRECT_TOO_MANY",
            risk="medium",
            action_class="blocked",
            rollbackable=False,
            executed=False,
            action_id=entry.action_id,
            evidence_id=entry.evidence_id,
            next_step_hint=f"重定向超过 {self.max_redirects} 跳，按越界拦截",
            redirects=redirects,
        )


def _redirect_method(method: str, status: int) -> str:
    """按 RFC 语义决定重定向后的方法（对齐 requests 的行为）。"""
    if status == 303:
        return "GET"
    if status in (301, 302):
        return method if method == "HEAD" else "GET"
    return method  # 307 / 308 保持原方法


def _json_or_text(resp: requests.Response) -> Any:
    if not resp.content:
        return None
    try:
        return resp.json()
    except ValueError:
        return resp.text[:4096]


# 供测试/调试直接引用的常量
__all__ = [
    "GovernedHttp",
    "GovernedResult",
    "RedirectHop",
    "R_REDIRECT_OUT",
    "R_REDIRECT_APPROVAL",
    "R_TOKEN_INVALID",
]
