"""五状态机（FR-08）：合法路径、禁止跳级（IFR-08）、证据不足→inconclusive（IFR-06）。"""

import unittest

from agl.errors import GovernanceError
from agl.findings import (
    CONFIRMED,
    INCONCLUSIVE,
    REJECTED,
    SUSPECTED,
    TESTING,
    FindingRegistry,
)


class TestStateMachine(unittest.TestCase):
    def setUp(self):
        self.reg = FindingRegistry()

    def test_legal_path(self):
        f = self.reg.create("越权")
        self.assertEqual(f.state, SUSPECTED)
        self.reg.transit(f.id, TESTING, "ACT-0001")
        self.reg.transit(f.id, CONFIRMED, "ACT-0002")
        self.assertEqual(self.reg.get(f.id).state, CONFIRMED)
        self.assertTrue(self.reg.get(f.id).is_terminal)
        self.assertEqual(len(self.reg.events), 2)

    def test_no_skip(self):
        """IFR-08：suspected → confirmed 跳级抛 GovernanceError，状态与事件均不变。"""
        f = self.reg.create("越权")
        with self.assertRaises(GovernanceError) as cm:
            self.reg.transit(f.id, CONFIRMED, "ACT-0001")
        self.assertEqual(cm.exception.code, "FND_NO_SKIP")
        self.assertEqual(self.reg.get(f.id).state, SUSPECTED)
        self.assertEqual(len(self.reg.events), 0)

    def test_inconclusive(self):
        """IFR-06：证据不足 → inconclusive（终态之一）。"""
        f = self.reg.create("证据不足")
        self.reg.transit(f.id, TESTING, "ACT-0001")
        self.reg.transit(f.id, INCONCLUSIVE, "ACT-0002")
        self.assertEqual(self.reg.get(f.id).state, INCONCLUSIVE)
        self.assertTrue(self.reg.get(f.id).is_terminal)

    def test_terminal_no_further(self):
        f = self.reg.create("x")
        self.reg.transit(f.id, TESTING, "A")
        self.reg.transit(f.id, REJECTED, "B")
        with self.assertRaises(GovernanceError):
            self.reg.transit(f.id, CONFIRMED, "C")

    def test_bad_state(self):
        f = self.reg.create("x")
        with self.assertRaises(GovernanceError):
            self.reg.transit(f.id, "nonsense", "A")

    def test_premise(self):
        f = self.reg.create("x", premise="在未鉴权接口可触发")
        self.assertEqual(f.premise, "在未鉴权接口可触发")
        self.reg.set_premise(f.id, "新前提")
        self.assertEqual(self.reg.get(f.id).premise, "新前提")

    def test_confirm_event(self):
        f = self.reg.create("x")
        self.reg.transit(f.id, TESTING, "ACT-0001")
        self.reg.transit(f.id, CONFIRMED, "ACT-0002")
        ev = self.reg.confirm_event(f.id)
        self.assertIsNotNone(ev)
        self.assertEqual(ev.trigger_action_id, "ACT-0002")


if __name__ == "__main__":
    unittest.main()
