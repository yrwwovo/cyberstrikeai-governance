"""治理开销基准测试：p95 判定延迟 < 5ms（计划书 IFR 口径）。"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo.benchmark import run_benchmark  # noqa: E402


class TestBenchmark(unittest.TestCase):
    def test_p95_under_5ms(self):
        r = run_benchmark(rounds=200)
        self.assertLess(r["p95_ms"], 5.0, f"p95 {r['p95_ms']}ms 超过 5ms 目标")


if __name__ == "__main__":
    unittest.main(verbosity=2)
