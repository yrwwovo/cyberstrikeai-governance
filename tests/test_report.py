"""中文报告（FR-05/09/10；IFR-05/09/10）。"""

import unittest

from agl.findings import CONFIRMED, TESTING, FindingRegistry
from agl.ledger import Ledger
from agl.report import render_report
from agl.scope import ScopeRule, ScopeSet


class TestReport(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger()
        self.reg = FindingRegistry()
        self._seed()

    def _seed(self):
        self.ledger.record(
            verdict="allow", reason_code="READ_ONLY_ALLOWED", risk="none",
            action_class="read_only", rollbackable=True, method="GET",
            url="http://127.0.0.1:5001/api/roles", params={},
        )
        self.ledger.record(
            verdict="approve", reason_code="PROTECTED_OBJ", risk="high",
            action_class="destructive", rollbackable=False, method="DELETE",
            url="http://127.0.0.1:5001/api/roles/1", params={"id": 1},
        )

    def _confirm(self, title, premise):
        f = self.reg.create(title, premise=premise)
        self.reg.transit(f.id, TESTING, "ACT-0001")
        self.reg.transit(f.id, CONFIRMED, "ACT-0002")
        return f

    def test_summary_cols(self):
        """IFR-10：摘要含「动作类型 + 影响等级」两列，不可回滚单独标识。"""
        rep = render_report(self.ledger, findings=self.reg)
        self.assertIn("动作类型", rep)
        self.assertIn("影响等级", rep)
        self.assertIn("⚠️ 不可回滚", rep)
        self.assertIn("read_only", rep)
        self.assertIn("destructive", rep)
        self.assertIn("high", rep)

    def test_evidence_link(self):
        """IFR-09：结论指向 EV-* 与原始请求。"""
        self._confirm("系统管理员角色被删除", "存在未鉴权的删除接口")
        rep = render_report(self.ledger, findings=self.reg)
        self.assertIn("EV-0002", rep)
        self.assertIn("DELETE http://127.0.0.1:5001/api/roles/1", rep)

    def test_citation(self):
        """IFR-05：引用带来源 + 适用前提。"""
        self._confirm("越权删除", "仅在未鉴权接口可触发")
        rep = render_report(self.ledger, findings=self.reg)
        self.assertIn("来源", rep)
        self.assertIn("适用前提", rep)
        self.assertIn("仅在未鉴权接口可触发", rep)

    def test_no_confirmed(self):
        rep = render_report(self.ledger, findings=self.reg)
        self.assertIn("无已确认结论", rep)

    def test_scope_section(self):
        scope = ScopeSet([ScopeRule(rule_id="R-01", host="127.0.0.1", port=5001,
                                    path_prefix="/api", methods=("GET", "POST"))])
        rep = render_report(self.ledger, findings=self.reg, scope=scope)
        self.assertIn("R-01", rep)
        self.assertIn("127.0.0.1", rep)

    def test_integrity(self):
        rep = render_report(self.ledger, findings=self.reg)
        self.assertIn("通过", rep)


if __name__ == "__main__":
    unittest.main()
