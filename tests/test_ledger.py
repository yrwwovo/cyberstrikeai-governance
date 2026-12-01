"""`agl.ledger` 单测（流水 + 证据编号 + 哈希链）。

覆盖 NFR-02（每动作必有 EV 编号）、哈希链防篡改（tamper-evident）、
params_digest 稳定性（TOCTOU 防护的数据基础）。
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agl.ledger import Ledger, params_digest


def record(lg: Ledger, **kw) -> None:
    base = dict(
        verdict="allow",
        reason_code="READ_ONLY_ALLOWED",
        risk="none",
        action_class="read_only",
        rollbackable=True,
        method="GET",
        url="http://127.0.0.1:5001/api/roles",
    )
    base.update(kw)
    lg.record(**base)


class TestNumbering(unittest.TestCase):
    def test_incrementing_ids(self):
        lg = Ledger()
        record(lg)
        record(lg)
        ids = [(e.action_id, e.evidence_id) for e in lg.entries]
        self.assertEqual(ids[0], ("ACT-0001", "EV-0001"))
        self.assertEqual(ids[1], ("ACT-0002", "EV-0002"))


class TestVerify(unittest.TestCase):
    def test_untampered_chain_verifies(self):
        lg = Ledger()
        record(lg)
        record(lg)
        self.assertTrue(lg.verify())

    def test_tamper_detected(self):
        lg = Ledger()
        record(lg)
        e = lg.entries[0]
        # 篡改 body 后，重算哈希必然不匹配
        object.__setattr__(e, "body", e.body.replace("allow", "deny"))
        self.assertFalse(lg.verify())


class TestParamsDigest(unittest.TestCase):
    def test_stable_and_order_independent(self):
        self.assertEqual(params_digest({"a": 1, "b": 2}), params_digest({"b": 2, "a": 1}))

    def test_different_values_differ(self):
        self.assertNotEqual(params_digest({"id": 1}), params_digest({"id": 2}))

    def test_empty_is_stable(self):
        self.assertEqual(params_digest(None), params_digest({}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
