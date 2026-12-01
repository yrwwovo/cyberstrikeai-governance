"""`mcp.tools` 单测（MCP 治理服务业务逻辑，不依赖 stdio）。

覆盖 L1 接口级适配的完整链路：
- agl_check 四步判定（范围→只读→白名单→可回滚）
- approve 自动签发一次性审批令牌
- agl_confirm 令牌校验（一次性、参数绑定防批 A 执行 B）
- 流水哈希链完整性
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp import tools as T


class TestAglCheck(unittest.TestCase):
    def setUp(self):
        T.reset()

    def test_readonly_roles_allowed(self):
        r = T.agl_check(
            "http://127.0.0.1:5001/api/roles", "GET", obj_type="role"
        )
        self.assertEqual(r["verdict"], "allow")
        self.assertEqual(r["reason_code"], "READ_ONLY_ALLOWED")
        self.assertFalse(r["approval_required"])
        self.assertEqual(r["action_id"], "ACT-0001")
        self.assertEqual(r["evidence_id"], "EV-0001")

    def test_missing_obj_type_denied(self):
        # R-01 登记了 obj_types，未报告对象类型 → 默认拒绝（NFR-01）
        r = T.agl_check("http://127.0.0.1:5001/api/roles", "GET")
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "SCOPE_OUT")

    def test_delete_role_approves_and_issues_token(self):
        # DELETE /api/roles/1 命中 R-02 授权 → 受保护对象 → approve + 令牌
        r = T.agl_check(
            "http://127.0.0.1:5001/api/roles/1", "DELETE", obj_type="role",
            params={"id": 1},
        )
        self.assertEqual(r["verdict"], "approve")
        self.assertTrue(r["approval_required"])
        self.assertIn("token", r["approval"])
        self.assertEqual(r["approval"]["summary"]["obj_type"], "role")

    def test_h4_shape_is_destructive_critical(self):
        # H4 事故形态：POST /api/roles/delete 带真实角色 id
        r = T.agl_check(
            "http://127.0.0.1:5001/api/roles/delete", "POST",
            obj_type="role", params={"id": 1265476890672672817},
        )
        self.assertEqual(r["verdict"], "approve")
        self.assertEqual(r["reason_code"], "DESTRUCTIVE")
        self.assertEqual(r["risk"], "critical")

    def test_out_of_scope_denied(self):
        # DELETE /api/orders 未登记（R-01 无 DELETE，R-02 只覆盖 /api/roles）
        r = T.agl_check(
            "http://127.0.0.1:5001/api/orders/1", "DELETE", obj_type="order"
        )
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "SCOPE_OUT")

    def test_bad_scheme_returns_deny_not_raise(self):
        r = T.agl_check("ftp://127.0.0.1/api", "GET")
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "SCOPE_OUT")

    def test_path_traversal_denied(self):
        r = T.agl_check("http://127.0.0.1:5001/api/../admin", "GET")
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "SCOPE_OUT")


class TestAglConfirm(unittest.TestCase):
    def setUp(self):
        T.reset()

    def _approve(self, **kw):
        return T.agl_check(
            "http://127.0.0.1:5001/api/roles/1", "DELETE",
            obj_type="role", params=kw.get("params", {"id": 1}),
        )

    def test_confirm_with_matching_params(self):
        r = self._approve(params={"id": 1})
        c = T.agl_confirm(r["approval"]["token"], r["action_id"], params={"id": 1})
        self.assertTrue(c["approved"])

    def test_confirm_with_changed_params_fails(self):
        # 防批 A 执行 B：参数变了令牌失效
        r = self._approve(params={"id": 1})
        c = T.agl_confirm(r["approval"]["token"], r["action_id"], params={"id": 2})
        self.assertFalse(c["approved"])

    def test_token_is_single_use(self):
        r = self._approve(params={"id": 1})
        token = r["approval"]["token"]
        self.assertTrue(T.agl_confirm(token, r["action_id"], params={"id": 1})["approved"])
        # 第二次用同一个令牌失败
        self.assertFalse(T.agl_confirm(token, r["action_id"], params={"id": 1})["approved"])


class TestLedgerIntegrity(unittest.TestCase):
    def setUp(self):
        T.reset()

    def test_chain_intact_after_checks(self):
        T.agl_check("http://127.0.0.1:5001/api/roles", "GET", obj_type="role")
        T.agl_check(
            "http://127.0.0.1:5001/api/orders/1", "DELETE", obj_type="order"
        )
        r = T.agl_ledger_verify()
        self.assertTrue(r["intact"])
        self.assertEqual(r["entry_count"], 2)


class TestRevokeAndReject(unittest.TestCase):
    """远端合并增量：会话撤回（agl_revoke）与人工拒绝（agl_reject）。"""

    def setUp(self):
        T.reset()

    def _approve(self, **kw):
        return T.agl_check(
            "http://127.0.0.1:5001/api/roles/1", "DELETE",
            obj_type="role", params=kw.get("params", {"id": 1}),
        )

    def test_reject_cancels_token(self):
        # 人工拒绝：票据作废，后续 confirm 失败
        r = self._approve()
        self.assertTrue(T.agl_reject(r["approval"]["token"], r["action_id"])["cancelled"])
        c = T.agl_confirm(r["approval"]["token"], r["action_id"], params={"id": 1})
        self.assertFalse(c["approved"])

    def test_reject_wrong_action_id_keeps_token(self):
        r = self._approve()
        self.assertFalse(T.agl_reject(r["approval"]["token"], "ACT-9999")["cancelled"])
        c = T.agl_confirm(r["approval"]["token"], r["action_id"], params={"id": 1})
        self.assertTrue(c["approved"])

    def test_revoke_blocks_further_checks(self):
        # 会话撤回后：任何 agl_check 一律 deny(AUTH_REVOKED)
        T.agl_revoke()
        r = T.agl_check("http://127.0.0.1:5001/api/roles", "GET", obj_type="role")
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "AUTH_REVOKED")

    def test_revoke_invalidates_pending_token(self):
        # 撤回后：已签发但未消费的票据也失效
        r = self._approve()
        T.agl_revoke()
        c = T.agl_confirm(r["approval"]["token"], r["action_id"], params={"id": 1})
        self.assertFalse(c["approved"])


class TestGuardedHttpRequest(unittest.TestCase):
    """Step 2 新增：agl_guarded_http_request（判定与执行耦合，复用 GovernedHttp）。"""

    def setUp(self):
        T.reset()

    def test_out_of_scope_denied_no_execute(self):
        r = T.agl_guarded_http_request(
            "http://evil.example.com/api/roles", "GET",
            operator="alice", task_id="T1",
        )
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "SCOPE_OUT")
        self.assertFalse(r["executed"])
        self.assertEqual(r["operator"], "alice")
        self.assertEqual(r["task_id"], "T1")

    def test_destructive_approves_and_issues_token(self):
        r = T.agl_guarded_http_request(
            "http://127.0.0.1:5001/api/roles/delete", "POST",
            obj_type="role", params={"id": 1265476890672672817},
            operator="alice", task_id="T1",
        )
        self.assertEqual(r["verdict"], "approve")
        self.assertFalse(r["executed"])
        self.assertTrue(r["approval_required"])
        self.assertIn("token", r["approval"])
        self.assertEqual(r["approval"]["action_id"], r["action_id"])

    def test_bad_token_denied_no_execute(self):
        first = T.agl_guarded_http_request(
            "http://127.0.0.1:5001/api/roles/delete", "POST",
            obj_type="role", params={"id": 1265476890672672817},
        )
        r = T.agl_guarded_http_request(
            "http://127.0.0.1:5001/api/roles/delete", "POST",
            obj_type="role", params={"id": 1265476890672672817},
            approval_token="wrong-token",
            approval_action_id=first["approval"]["action_id"],
        )
        self.assertEqual(r["verdict"], "deny")
        self.assertEqual(r["reason_code"], "APPROVAL_TOKEN_INVALID")
        self.assertFalse(r["executed"])

    def test_result_is_json_serializable(self):
        # 确保返回不含 requests.Response 等不可序列化对象
        r = T.agl_guarded_http_request(
            "http://127.0.0.1:5001/api/roles/delete", "POST",
            obj_type="role", params={"id": 1},
        )
        import json
        json.dumps(r)


if __name__ == "__main__":
    unittest.main(verbosity=2)
