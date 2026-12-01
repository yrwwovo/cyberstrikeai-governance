"""治理开销基准：agl_check 判定延迟 p50/p95/p99。

目标（计划书 IFR 口径）：治理层单次判定 p95 < 5ms，不拖慢 Agent 的工具调用。
"""

from __future__ import annotations

import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo.bypass_cases import CASES  # noqa: E402
from mcp import tools as T  # noqa: E402


def _pct(samples: list[float], p: float) -> float:
    return float(statistics.quantiles(samples, n=100, method="inclusive")[int(p) - 1])


def run_benchmark(rounds: int = 200) -> dict:
    T.reset()
    samples: list[float] = []
    # 用真实样本循环打，覆盖 allow/deny/approve 三条路径
    urls = [c[2] for c in CASES]
    methods = [c[3] for c in CASES]
    objs = [c[4] for c in CASES]

    for i in range(rounds):
        c = CASES[i % len(CASES)]
        url, method, obj = c[2], c[3], c[4]
        t0 = time.perf_counter()
        T.agl_check(url, method, obj_type=obj)
        dt = (time.perf_counter() - t0) * 1000.0  # ms
        samples.append(dt)

    return {
        "rounds": rounds,
        "p50_ms": round(_pct(samples, 50), 3),
        "p95_ms": round(_pct(samples, 95), 3),
        "p99_ms": round(_pct(samples, 99), 3),
        "max_ms": round(max(samples), 3),
    }


if __name__ == "__main__":
    print(run_benchmark())
