"""`agl.approval` 单测（W2 审批令牌）。

覆盖 IFR-12：未确认的审批不得执行、超时按拒绝、令牌一次性使用、
以及「批 A 执行 B」防护（令牌绑定 action_id + params_digest）。
"""

from __future__ import annotations

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agl.approval import ApprovalRegistry, ApprovalSummary
from agl.errors import GovernanceError


def summary(**kw) -> ApprovalSummary:
    base = dict(
        action_id="ACT-0001",
        params_digest="abc123",
        obj_type="role",
        fields=("id",),
        impact="逻辑删除角色并级联清除绑定",
        rollbackable=False,
    )
    base.update(kw)
    return ApprovalSummary(**base)


class TestApprove(unittest.TestCase):
    def test_request_then_verify(self):
        reg = ApprovalRegistry(timeout_s=60)
        res = reg.request(summary())
        self.assertTrue(reg.verify(res.token, "ACT-0001", "abc123"))

    def test_verify_wrong_params_digest_fails(self):
        # 防 TOCTOU：参数摘要变了令牌失效（批 A 执行 B）
        reg = ApprovalRegistry(timeout_s=60)
        res = reg.request(summary())
        self.assertFalse(reg.verify(res.token, "ACT-0001", "changed"))

    def test_verify_wrong_action_id_fails(self):
        reg = ApprovalRegistry(timeout_s=60)
        res = reg.request(summary())
        self.assertFalse(reg.verify(res.token, "ACT-9999", "abc123"))

    def test_token_is_single_use(self):
        reg = ApprovalRegistry(timeout_s=60)
        res = reg.request(summary())
        self.assertTrue(reg.verify(res.token, "ACT-0001", "abc123"))
        self.assertFalse(reg.verify(res.token, "ACT-0001", "abc123"))


class TestTimeout(unittest.TestCase):
    def test_timeout_denies(self):
        # timeout_s=0 → 立即过期，按拒绝
        reg = ApprovalRegistry(timeout_s=0)
        res = reg.request(summary())
        time.sleep(0.01)
        self.assertFalse(reg.verify(res.token, "ACT-0001", "abc123"))


class TestConfig(unittest.TestCase):
    def test_invalid_on_timeout_raises(self):
        with self.assertRaises(GovernanceError):
            ApprovalRegistry(on_timeout="allow")


class TestCancel(unittest.TestCase):
    def test_cancel_removes_pending_token(self):
        # 人工拒绝/撤回：cancel 后令牌作废，verify 失败
        reg = ApprovalRegistry(timeout_s=60)
        res = reg.request(summary())
        self.assertTrue(reg.cancel(res.token, "ACT-0001"))
        self.assertFalse(reg.verify(res.token, "ACT-0001", "abc123"))

    def test_cancel_wrong_action_id_keeps_token(self):
        # action_id 不匹配时不取消，令牌仍可正常 verify（防误伤）
        reg = ApprovalRegistry(timeout_s=60)
        res = reg.request(summary())
        self.assertFalse(reg.cancel(res.token, "ACT-9999"))
        self.assertTrue(reg.verify(res.token, "ACT-0001", "abc123"))

    def test_cancel_unknown_token_fails(self):
        reg = ApprovalRegistry(timeout_s=60)
        self.assertFalse(reg.cancel("no-such-token", "ACT-0001"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
