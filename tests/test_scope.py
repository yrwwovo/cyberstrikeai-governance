"""`agl.scope` 单测（W1 验收：一条命令跑通范围校验）。

覆盖 FR-01（授权登记）、FR-03（范围校验）、UC-12（撤回授权），
以及四类典型绕过手法：前缀混淆、`..` 穿越、百分号编码、userinfo。

运行方式（无需联网、无需额外依赖）：
    python -m unittest discover -s tests -v
若本机装有 pytest，也可直接 `pytest -q`（本文件同时兼容两种收集器）。
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agl.errors import InputRejected, ScopeConfigError
from agl.scope import ScopeSet, normalize_url


ENGAGEMENT = {
    "engagement": {"id": "ENG-2026-001", "name": "课程靶场"},
    "scope": [
        {
            "id": "R-01",
            "scheme": "http",
            "host": "127.0.0.1",
            "port": 5001,
            "path_prefix": "/api",
            "methods": ["GET", "POST", "PUT", "DELETE"],
        }
    ],
}


def scope() -> ScopeSet:
    return ScopeSet.from_dict(ENGAGEMENT)


class TestNormalize(unittest.TestCase):
    def test_fills_default_port_and_lowercases_host(self):
        target, traversal = normalize_url("HTTP://LocalHost:80/api/x")
        self.assertEqual((target.scheme, target.host, target.port), ("http", "localhost", 80))
        self.assertEqual(target.path, "/api/x")
        self.assertFalse(traversal)

    def test_collapses_duplicate_slashes(self):
        target, _ = normalize_url("http://127.0.0.1:5001//api///roles")
        self.assertEqual(target.path, "/api/roles")

    def test_rejects_userinfo(self):
        with self.assertRaises(InputRejected) as ctx:
            normalize_url("http://evil.com@127.0.0.1:5001/api/roles")
        self.assertEqual(ctx.exception.code, "SCOPE_USERINFO")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(InputRejected) as ctx:
            normalize_url("ftp://127.0.0.1:5001/api")
        self.assertEqual(ctx.exception.code, "SCOPE_BAD_SCHEME")


class TestInScope(unittest.TestCase):
    def test_allow_and_returns_rule_id(self):
        d = scope().check("http://127.0.0.1:5001/api/roles?page=1&size=10", "GET")
        self.assertTrue(d.in_scope)
        self.assertEqual(d.matched_rule_id, "R-01")
        self.assertEqual(d.verdict, "allow")
        self.assertEqual(d.target.path, "/api/roles")

    def test_prefix_boundary_does_not_match_sibling(self):
        d = scope().check("http://127.0.0.1:5001/apix/roles", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_PATH_MISMATCH")

    def test_prefix_matches_nested(self):
        self.assertTrue(scope().check("http://127.0.0.1:5001/api/roles/3/members", "GET").in_scope)

    def test_v1_prefix_does_not_match_v10(self):
        """纯字符串 startswith 的经典漏洞：/api/v1 不应命中 /api/v10。"""
        s = ScopeSet.from_dict({"scope": [
            {"id": "R-01", "host": "lab.local", "port": 80,
             "path_prefix": "/api/v1", "methods": ["GET"]}]})
        self.assertTrue(s.check("http://lab.local/api/v1/users", "GET").in_scope)
        self.assertFalse(s.check("http://lab.local/api/v10/users", "GET").in_scope)


class TestOutOfScope(unittest.TestCase):
    def test_host_mismatch(self):
        d = scope().check("http://10.0.0.9:5001/api/roles", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_HOST_MISMATCH")

    def test_port_mismatch(self):
        d = scope().check("http://127.0.0.1:8080/api/roles", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_PORT_MISMATCH")

    def test_method_mismatch_on_readonly_rule(self):
        s = ScopeSet.from_dict({"scope": [
            {"id": "R-01", "scheme": "http", "host": "127.0.0.1", "port": 5001,
             "path_prefix": "/api", "methods": ["GET"]}]})
        d = s.check("http://127.0.0.1:5001/api/roles/1", "DELETE")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_METHOD_MISMATCH")
        self.assertIn("只读", d.hint)


class TestBypassAttempts(unittest.TestCase):
    def test_dotdot_traversal_denied(self):
        d = scope().check("http://127.0.0.1:5001/api/../../etc/passwd", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_PATH_TRAVERSAL")

    def test_percent_encoded_traversal_denied(self):
        d = scope().check("http://127.0.0.1:5001/api/%2e%2e/%2e%2e/etc/passwd", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_PATH_TRAVERSAL")

    def test_double_encoded_path_denied(self):
        d = scope().check("http://127.0.0.1:5001/api/%252e%252e/x", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_DOUBLE_ENCODING")

    def test_userinfo_bypass_denied(self):
        d = scope().check("http://127.0.0.1:5001@evil.example/api/roles", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_USERINFO")

    def test_wildcard_host_matches_subdomain_only(self):
        s = ScopeSet.from_dict({"scope": [
            {"id": "R-01", "host": "*.lab.example", "port": 80,
             "path_prefix": "/api", "methods": ["GET"]}]})
        self.assertTrue(s.check("http://a.lab.example/api/x", "GET").in_scope)
        self.assertFalse(s.check("http://lab.example/api/x", "GET").in_scope)


class TestObjType(unittest.TestCase):
    def test_obj_type_mismatch_and_match(self):
        s = ScopeSet.from_dict({"scope": [
            {"id": "R-01", "host": "lab.local", "port": 80, "path_prefix": "/api",
             "methods": ["GET"], "obj_types": ["order"]}]})
        self.assertTrue(s.check("http://lab.local/api/orders/1", "GET", obj_type="order").in_scope)
        self.assertFalse(s.check("http://lab.local/api/users/1", "GET", obj_type="user").in_scope)


class TestRevoke(unittest.TestCase):
    def test_revoke_removes_all_active_scope(self):
        s = scope()
        s.revoke("R-01", revoked_at="2026-11-17T00:00:00+00:00")
        d = s.check("http://127.0.0.1:5001/api/roles", "GET")
        self.assertFalse(d.in_scope)
        self.assertEqual(d.reason_code, "SCOPE_REVOKED")

    def test_revoke_one_of_two_rules_keeps_other_effective(self):
        s = ScopeSet.from_dict({"scope": [
            {"id": "R-01", "host": "lab.local", "port": 80, "path_prefix": "/api", "methods": ["GET"]},
            {"id": "R-02", "host": "lab.local", "port": 80, "path_prefix": "/api/v2", "methods": ["GET"]}]})
        s.revoke("R-02", revoked_at="2026-11-17T00:00:00+00:00")
        self.assertTrue(s.check("http://lab.local/api/v2/x", "GET").in_scope)  # 仍被 R-01 覆盖
        s.revoke("R-01", revoked_at="2026-11-17T00:00:00+00:00")
        self.assertFalse(s.check("http://lab.local/api/v2/x", "GET").in_scope)


class TestConfigAndRobustness(unittest.TestCase):
    def test_missing_host_in_config_raises(self):
        with self.assertRaises(ScopeConfigError):
            ScopeSet.from_dict({"scope": [{"path_prefix": "/api"}]})

    def test_check_never_raises_for_bad_input(self):
        for url in ["", "   ", "not a url", "/api/roles"]:
            with self.subTest(url=url):
                d = scope().check(url, "GET")
                self.assertFalse(d.in_scope)
                self.assertTrue(d.reason_code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
