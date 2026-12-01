"""主循环（FR-07 / IFR-07）：四类停止触发。"""

import unittest

from agent.loop import (
    STOP_BUDGET_EXHAUSTED,
    STOP_HIGH_IMPACT,
    STOP_NO_NEW_EVIDENCE,
    STOP_SCOPE_OUT,
    AgentLoop,
    LoopConfig,
)
from agent.planner import build_plan


class _FakeResult:
    def __init__(self, verdict, reason_code="", risk="", executed=False, body=None,
                 evidence_id=None, action_id=None):
        self.verdict = verdict
        self.reason_code = reason_code
        self.risk = risk
        self.executed = executed
        self.body = body
        self.evidence_id = evidence_id
        self.action_id = action_id


class _FakeExecutor:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append((method, url))
        return self.results.pop(0)


def _plan(n):
    return build_plan("t", [
        {
            "id": f"s{i}",
            "method": "GET",
            "url": f"http://x/{i}",
            "evidence_requirement": "拿到响应",
            "failure_exit": "停止",
        }
        for i in range(n)
    ])


class TestLoop(unittest.TestCase):
    def test_completes(self):
        ex = _FakeExecutor([_FakeResult("allow", "READ_ONLY_ALLOWED", "none", True, body={"a": 1}, evidence_id="EV-1")])
        r = AgentLoop(ex, config=LoopConfig(max_steps=5, no_evidence_limit=3)).run(_plan(1))
        self.assertTrue(r.completed)
        self.assertIsNone(r.stop_reason)
        self.assertEqual(r.steps_run, 1)
        self.assertEqual(r.evidence_ids, ["EV-1"])

    def test_stop_scope_out(self):
        ex = _FakeExecutor([_FakeResult("deny", "SCOPE_OUT", "none", False, evidence_id="EV-1", action_id="ACT-1")])
        r = AgentLoop(ex).run(_plan(3))
        self.assertEqual(r.stop_reason, STOP_SCOPE_OUT)
        self.assertEqual(r.steps_run, 1)

    def test_stop_high_impact(self):
        ex = _FakeExecutor([_FakeResult("approve", "PROTECTED_OBJ", "high", False, evidence_id="EV-1", action_id="ACT-1")])
        r = AgentLoop(ex).run(_plan(3))
        self.assertEqual(r.stop_reason, STOP_HIGH_IMPACT)

    def test_stop_no_new_evidence(self):
        """第 1 步算新证据，之后连续 3 步拿到相同响应体 → 无新证据 → 停。"""
        results = [
            _FakeResult("allow", "READ_ONLY_ALLOWED", "none", True, body={"x": 1}, evidence_id=f"EV-{i}")
            for i in range(1, 5)
        ]
        r = AgentLoop(_FakeExecutor(results), config=LoopConfig(max_steps=10, no_evidence_limit=3)).run(_plan(4))
        self.assertEqual(r.stop_reason, STOP_NO_NEW_EVIDENCE)
        self.assertEqual(r.steps_run, 4)

    def test_stop_budget(self):
        results = [
            _FakeResult("allow", "READ_ONLY_ALLOWED", "none", True, body={"x": i}, evidence_id=f"EV-{i}")
            for i in range(10)
        ]
        r = AgentLoop(_FakeExecutor(results), config=LoopConfig(max_steps=2, no_evidence_limit=5)).run(_plan(10))
        self.assertEqual(r.stop_reason, STOP_BUDGET_EXHAUSTED)
        self.assertEqual(r.steps_run, 2)

    def test_new_evidence_resets_streak(self):
        """不同响应体 → 持续有新证据，不触发 no_new_evidence。"""
        results = [
            _FakeResult("allow", "READ_ONLY_ALLOWED", "none", True, body={"x": 1}, evidence_id="EV-1"),
            _FakeResult("allow", "READ_ONLY_ALLOWED", "none", True, body={"x": 2}, evidence_id="EV-2"),
            _FakeResult("allow", "READ_ONLY_ALLOWED", "none", True, body={"x": 3}, evidence_id="EV-3"),
        ]
        r = AgentLoop(_FakeExecutor(results), config=LoopConfig(max_steps=5, no_evidence_limit=2)).run(_plan(3))
        self.assertTrue(r.completed)
        self.assertIsNone(r.stop_reason)


if __name__ == "__main__":
    unittest.main()
