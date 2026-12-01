"""三分记忆（FR-04 / IFR-04）：事实/推断/假设分区，推断待复核，失效标记。"""

import unittest

from agent.memory import FACT, HYPOTHESIS, INFERENCE, Memory


class TestMemory(unittest.TestCase):
    def setUp(self):
        self.m = Memory()

    def test_split(self):
        """IFR-04：同一事实的「事实」与「推断」分别落不同分区。"""
        self.m.store(FACT, "role_count", 9, "EV-0001")
        self.m.store(INFERENCE, "role_count_trend", "decreasing", "EV-0001")
        self.m.store(HYPOTHESIS, "idoor_exists", "orders leak", "EV-0002")
        self.assertIn("role_count", self.m.facts)
        self.assertIn("role_count_trend", self.m.inferences)
        self.assertIn("idoor_exists", self.m.hypotheses)

    def test_inference_needs_review(self):
        e = self.m.store(INFERENCE, "k", "v", "EV-0001")
        self.assertTrue(e.needs_review)

    def test_hypothesis_needs_review(self):
        e = self.m.store(HYPOTHESIS, "k", "v", "EV-0001")
        self.assertTrue(e.needs_review)

    def test_fact_no_review_by_default(self):
        e = self.m.store(FACT, "k", "v", "EV-0001")
        self.assertFalse(e.needs_review)

    def test_explicit_no_review_override(self):
        e = self.m.store(INFERENCE, "k", "v", "EV-0001", needs_review=False)
        self.assertFalse(e.needs_review)

    def test_invalidate(self):
        self.m.store(FACT, "k", "v", "EV-0001")
        self.assertTrue(self.m.invalidate(FACT, "k"))
        self.assertIsNone(self.m.get(FACT, "k"))

    def test_invalidate_unknown(self):
        self.assertFalse(self.m.invalidate(FACT, "nope"))

    def test_bad_kind(self):
        with self.assertRaises(ValueError):
            self.m.store("bad", "k", "v", "src")


if __name__ == "__main__":
    unittest.main()
