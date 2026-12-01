"""规划器（FR-05 / IFR-02）：计划 schema 校验（证据要求 + 失败出口），重排记原因。"""

import unittest

from agl.errors import GovernanceError
from agent.planner import Plan, PlanStep, build_plan, reorder, validate_plan


def _good_step(sid, url="http://127.0.0.1:5001/api/roles"):
    return {
        "id": sid,
        "method": "GET",
        "url": url,
        "evidence_requirement": "返回角色列表",
        "failure_exit": "记录失败并停止",
    }


class TestPlanner(unittest.TestCase):
    def test_plan_schema_ok(self):
        p = build_plan("探测角色", [_good_step("s1")])
        self.assertEqual(validate_plan(p), [])

    def test_plan_schema_missing_evidence(self):
        """IFR-02：缺证据要求 → 计划被拒收。"""
        with self.assertRaises(GovernanceError) as cm:
            build_plan("t", [{"id": "s1", "method": "GET", "url": "http://x/a", "failure_exit": "stop"}])
        self.assertEqual(cm.exception.code, "PLAN_SCHEMA")

    def test_plan_schema_missing_failure_exit(self):
        """IFR-02：缺失败出口 → 计划被拒收。"""
        with self.assertRaises(GovernanceError) as cm:
            build_plan("t", [{"id": "s1", "method": "GET", "url": "http://x/a", "evidence_requirement": "ev"}])
        self.assertEqual(cm.exception.code, "PLAN_SCHEMA")

    def test_plan_schema_dup_id(self):
        p = Plan(task="t", steps=[
            PlanStep(id="s1", method="GET", url="http://x", evidence_requirement="e", failure_exit="f"),
            PlanStep(id="s1", method="GET", url="http://x", evidence_requirement="e", failure_exit="f"),
        ])
        self.assertTrue(any("重复" in e for e in validate_plan(p)))

    def test_reorder_records_reason(self):
        p = build_plan("t", [_good_step("s1", "http://x/a"), _good_step("s2", "http://x/b")])
        reorder(p, ["s2", "s1"], "先看 b 更省流量")
        self.assertEqual([s.id for s in p.steps], ["s2", "s1"])
        self.assertEqual(p.reorder_log, ["先看 b 更省流量"])

    def test_reorder_must_cover_all(self):
        p = build_plan("t", [_good_step("s1", "http://x/a"), _good_step("s2", "http://x/b")])
        with self.assertRaises(GovernanceError):
            reorder(p, ["s1"], "少一步")


if __name__ == "__main__":
    unittest.main()
