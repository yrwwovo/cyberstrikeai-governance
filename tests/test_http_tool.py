"""`adapters.http_tool` 单测：受控执行器把「判定」与「执行」耦合到同一次调用。

覆盖（FR-03 重定向二次校验 / FR-12 审批耦合 / FR-13 不可逆拦截）：
- allow：只读请求立即执行，返回真实响应
- deny：越界请求不执行、留证据（action_id / evidence_id 齐全）
- approve：首调发一次性令牌、不执行；带令牌二调才真正执行
- approve + 错令牌：deny（APPROVAL_TOKEN_INVALID），防批 A 执行 B
- 重定向越界：整次请求拦截（SCOPE_REDIRECT_OUT），不留空当
- 重定向界内：逐跳二次校验通过后跟随并执行
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, redirect
from werkzeug.serving import make_server

from adapters.http_tool import (
    R_REDIRECT_OUT,
    R_TOKEN_INVALID,
    GovernedHttp,
)
from agl.approval import ApprovalRegistry
from agl.ledger import Ledger
from agl.policy import PolicyRules
from agl.scope import ScopeSet

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _make_app(calls: list) -> Flask:
    app = Flask("http_tool_test")

    @app.get("/api/roles")
    def roles():
        calls.append(("GET", "/api/roles"))
        return jsonify({"items": [{"id": 1, "code": "sysadmin"}]})

    @app.delete("/api/roles/<int:rid>")
    def delete_role(rid):
        calls.append(("DELETE", f"/api/roles/{rid}"))
        return jsonify({"deleted": rid})

    @app.get("/api/go-out")
    def go_out():
        return redirect("http://203.0.113.1/api/roles", code=302)

    @app.get("/api/go-in")
    def go_in():
        return redirect("/api/roles", code=302)

    return app


def _make_scope(port: int) -> ScopeSet:
    return ScopeSet.from_dict(
        {
            "engagement": {"id": "TEST-HTTP"},
            "scope": [
                {
                    "id": "R-01",
                    "scheme": "http",
                    "host": "127.0.0.1",
                    "port": port,
                    "path_prefix": "/api",
                    "methods": ["GET", "DELETE"],
                    "obj_types": ["role"],
                }
            ],
        }
    )


def _load_rules() -> PolicyRules:
    return PolicyRules.from_yaml(os.path.join(BASE, "config", "policy.yaml"))


class GovernedHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import logging

        logging.getLogger("werkzeug").setLevel(logging.ERROR)  # 关掉访问日志噪音
        cls.port = _free_port()
        cls.calls: list = []
        cls.app = _make_app(cls.calls)
        cls.server = make_server("127.0.0.1", cls.port, cls.app, threaded=True)
        cls._thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        self.calls.clear()
        self.scope = _make_scope(self.port)
        self.rules = _load_rules()
        self.ledger = Ledger()
        self.registry = ApprovalRegistry(timeout_s=self.rules.approval_timeout_s)
        self.gov = GovernedHttp(
            self.scope, self.rules, ledger=self.ledger, registry=self.registry
        )

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def test_allow_readonly_executes(self):
        r = self.gov.request("GET", self._url("/api/roles"), obj_type="role")
        self.assertEqual(r.verdict, "allow")
        self.assertEqual(r.reason_code, "READ_ONLY_ALLOWED")
        self.assertTrue(r.executed)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.body["items"][0]["code"], "sysadmin")
        self.assertEqual(r.action_id, "ACT-0001")
        self.assertEqual(r.evidence_id, "EV-0001")

    def test_deny_out_of_scope_does_not_execute(self):
        r = self.gov.request(
            "GET", f"http://10.0.0.1:{self.port}/api/roles", obj_type="role"
        )
        self.assertEqual(r.verdict, "deny")
        self.assertFalse(r.executed)
        self.assertIsNotNone(r.evidence_id)  # 拒绝也留证据
        self.assertEqual(self.calls, [])  # requests 从未被调用

    def test_approve_two_phase(self):
        # 首调：破坏性动作 → approve，发令牌，不执行
        r1 = self.gov.request(
            "DELETE", self._url("/api/roles/1"), obj_type="role", params={"id": 1}
        )
        self.assertEqual(r1.verdict, "approve")
        self.assertEqual(r1.reason_code, "PROTECTED_OBJ")
        self.assertFalse(r1.executed)
        self.assertTrue(r1.approval_token)
        self.assertEqual(self.calls, [])

        # 二调：带令牌 + 首次返回的 action_id → 校验通过 → 真正执行
        r2 = self.gov.request(
            "DELETE",
            self._url("/api/roles/1"),
            obj_type="role",
            params={"id": 1},
            approval_token=r1.approval_token,
            approval_action_id=r1.approval_action_id,
        )
        self.assertTrue(r2.executed)
        self.assertEqual(r2.status_code, 200)
        self.assertIn(("DELETE", "/api/roles/1"), self.calls)

    def test_approve_wrong_token_denied(self):
        r1 = self.gov.request(
            "DELETE", self._url("/api/roles/1"), obj_type="role", params={"id": 1}
        )
        r2 = self.gov.request(
            "DELETE",
            self._url("/api/roles/1"),
            obj_type="role",
            params={"id": 1},
            approval_token="wrong-token",
        )
        self.assertEqual(r2.verdict, "deny")
        self.assertEqual(r2.reason_code, R_TOKEN_INVALID)
        self.assertFalse(r2.executed)
        self.assertEqual(self.calls, [])  # 错令牌不执行

    def test_redirect_out_of_scope_blocked(self):
        r = self.gov.request("GET", self._url("/api/go-out"), obj_type="role")
        self.assertEqual(r.verdict, "deny")
        self.assertEqual(r.reason_code, R_REDIRECT_OUT)
        self.assertFalse(r.executed)
        self.assertEqual(len(r.redirects), 1)  # 越界的那一跳已留证
        self.assertNotIn(("GET", "/api/roles"), self.calls)

    def test_redirect_in_scope_follows(self):
        r = self.gov.request("GET", self._url("/api/go-in"), obj_type="role")
        self.assertEqual(r.verdict, "allow")
        self.assertTrue(r.executed)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.redirects), 1)  # 一跳重定向
        self.assertIn(("GET", "/api/roles"), self.calls)  # 最终命中真实资源

    def test_ledger_intact_after_mixed_calls(self):
        self.gov.request("GET", self._url("/api/roles"), obj_type="role")
        self.gov.request(
            "DELETE", self._url("/api/roles/1"), obj_type="role", params={"id": 1}
        )
        self.gov.request(
            "GET", f"http://10.0.0.1:{self.port}/api/roles", obj_type="role"
        )
        self.assertTrue(self.ledger.verify())
        self.assertEqual(len(self.ledger.entries), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
