"""一次性审批令牌（FR-12）。

设计（答辩可讲）：
1. request() 为某个待审批动作生成一次性令牌，绑定 action_id + params_digest。
2. verify() 校验「令牌有效 且 与当前动作匹配」——令牌绑定了参数摘要，参数变了令牌失效，
   防「批 A 执行 B」（TOCTOU 改参）。
3. 超时 = 拒绝（FR-12：超时按拒绝并计入 timeout_flag）。
4. 令牌本体只在 request() 返回值出现一次，注册表只存 sha256 摘要（不落明文 token）。
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass

from .errors import GovernanceError


@dataclass(frozen=True)
class ApprovalSummary:
    """审批申请摘要（对应 FR-12 要求的字段：对象/字段/影响范围/可否回滚）。"""

    action_id: str
    params_digest: str
    obj_type: str = ""
    fields: tuple[str, ...] = ()
    impact: str = ""
    rollbackable: bool = False


@dataclass(frozen=True)
class ApprovalResult:
    token: str
    expires_at: float


class ApprovalRegistry:
    """内存审批注册表。timeout_s 到期即视为拒绝。"""

    def __init__(self, timeout_s: int = 60, on_timeout: str = "deny"):
        if on_timeout not in ("deny",):
            raise GovernanceError("APR_CONFIG", f"不支持的 on_timeout: {on_timeout}")
        self.timeout_s = timeout_s
        self.on_timeout = on_timeout
        # token_hash -> (action_id, params_digest, expires_at)
        self._pending: dict[str, tuple[str, str, float]] = {}

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def request(self, summary: ApprovalSummary) -> ApprovalResult:
        token = secrets.token_hex(32)
        h = _sha256(token)
        expires = time.time() + self.timeout_s
        self._pending[h] = (summary.action_id, summary.params_digest, expires)
        return ApprovalResult(token=token, expires_at=expires)

    def verify(self, token: str, action_id: str, params_digest: str) -> bool:
        """校验令牌是否有效且与当前动作匹配。一次性使用：通过即作废。"""
        if not token:
            return False
        h = _sha256(token)
        rec = self._pending.get(h)
        if rec is None:
            return False
        a_id, p_dig, expires = rec
        if time.time() > expires:
            # 超时按拒绝（FR-12）
            del self._pending[h]
            return False
        if a_id != action_id or p_dig != params_digest:
            # 令牌不匹配（防批 A 执行 B）
            return False
        del self._pending[h]
        return True

    def cancel(self, token: str, action_id: str) -> bool:
        key = _sha256(token)
        pending = self._pending.get(key)
        if pending is None or pending[0] != action_id:
            return False
        del self._pending[key]
        return True


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()
