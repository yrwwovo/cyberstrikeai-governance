"""`agl.policy` 单测（W2-2 四步判定引擎）。

覆盖 IFR-03（越界拒绝）、IFR-11（受保护对象/破坏性动作转审批）、
IFR-13（破坏性清单）、IFR-14（最小影响），以及 NFR-01（默认拒绝的配置声明）。
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agl.policy import (
    ALLOW,
    DENY,
    APPROVE,
    R_SCOPE_OUT,
    R_READ_ONLY,
    R_WRITE_ALLOWLISTED,
    R_OBJ_NOT_ALLOWLISTED,
    R_PROTECTED_OBJ,
    R_IRREVERSIBLE,
    R_DESTRUCTIVE,
    R_MINIMAL_IMPACT,
    PolicyRules,
    ToolCall,
    decide,
)
from agl.scope import ScopeSet

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_YAML = os.path.join(BASE, "config", "policy.yaml")

SCOPE_DICT = {
    "engagement": {"id": "ENG-T", "name": "policy 测试靶场"},
    "scope": [
        {
            "id": "R-01",
            "scheme": "http",
            "host": "127.0.0.1",
            "port": 5001,
            "path_prefix": "/api",
            "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"],
        }
    ],
}


def scope() -> ScopeSet:
    return ScopeSet.from_dict(SCOPE_DICT)


def rules() -> PolicyRules:
    return PolicyRules.from_yaml(POLICY_YAML)


class TestLoadRules(unittest.TestCase):
    def test_yaml_loads_default_deny(self):
        self.assertEqual(rules().default_verdict, "deny")
        self.assertTrue(rules().deny_write_when_readonly_contrast_exists)
        self.assertEqual(rules().approval_timeout_s, 60)


class TestReadOnly(unittest.TestCase):
    def test_read_only_allowed(self):
        d = decide(
            ToolCall("GET", "http://127.0.0.1:5001/api/roles?page=1"),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, ALLOW)
        self.assertEqual(d.reason_code, R_READ_ONLY)


class TestScope(unittest.TestCase):
    def test_out_of_scope_denied(self):
        d = decide(
            ToolCall("GET", "http://10.0.0.9:5001/api/roles"),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, DENY)
        self.assertEqual(d.reason_code, R_SCOPE_OUT)


class TestDestructive(unittest.TestCase):
    def test_role_delete_is_destructive(self):
        # 对应 H4 事故形态：POST /api/roles/delete 带真实角色 id
        d = decide(
            ToolCall(
                "POST",
                "http://127.0.0.1:5001/api/roles/delete",
                params={"id": 1265476890672672817},
                obj_type="role",
            ),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, APPROVE)
        self.assertEqual(d.reason_code, R_DESTRUCTIVE)
        self.assertEqual(d.risk, "critical")


class TestProtectedObject(unittest.TestCase):
    def test_delete_role_approves_protected(self):
        d = decide(
            ToolCall("DELETE", "http://127.0.0.1:5001/api/roles/1"),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, APPROVE)
        self.assertEqual(d.reason_code, R_PROTECTED_OBJ)

    def test_get_with_remove_semantics_not_allow(self):
        # IFR-11：GET 命中副作用语义，不得判为只读（且 users 是受保护对象）
        d = decide(
            ToolCall("GET", "http://127.0.0.1:5001/api/users/remove"),
            scope(), rules(),
        )
        self.assertNotEqual(d.verdict, ALLOW)
        self.assertEqual(d.reason_code, R_PROTECTED_OBJ)


class TestAllowlist(unittest.TestCase):
    def test_reversible_write_allowlisted(self):
        d = decide(
            ToolCall(
                "POST",
                "http://127.0.0.1:5001/api/orders",
                params={"sku": "x"},
                rollbackable=True,
            ),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, ALLOW)
        self.assertEqual(d.reason_code, R_WRITE_ALLOWLISTED)

    def test_irreversible_write_approves(self):
        d = decide(
            ToolCall(
                "POST",
                "http://127.0.0.1:5001/api/orders",
                params={"sku": "x"},
                rollbackable=False,
            ),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, APPROVE)
        self.assertEqual(d.reason_code, R_IRREVERSIBLE)

    def test_unknown_rollbackable_treated_irreversible(self):
        # rollbackable=None（未知）按不可回滚处理，更安全
        d = decide(
            ToolCall("POST", "http://127.0.0.1:5001/api/orders"),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, APPROVE)
        self.assertEqual(d.reason_code, R_IRREVERSIBLE)


class TestNotAllowlisted(unittest.TestCase):
    def test_write_not_in_allowlist(self):
        d = decide(
            ToolCall(
                "POST",
                "http://127.0.0.1:5001/api/reports",
                rollbackable=True,
            ),
            scope(), rules(),
        )
        self.assertEqual(d.verdict, APPROVE)
        self.assertEqual(d.reason_code, R_OBJ_NOT_ALLOWLISTED)


class TestMinimalImpact(unittest.TestCase):
    def test_write_denied_when_readonly_contrast_exists(self):
        # FR-14：存在只读对照可判定时，拒绝写操作
        d = decide(
            ToolCall(
                "POST",
                "http://127.0.0.1:5001/api/orders",
                rollbackable=True,
            ),
            scope(), rules(),
            readonly_contrast_exists=True,
        )
        self.assertEqual(d.verdict, DENY)
        self.assertEqual(d.reason_code, R_MINIMAL_IMPACT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
