"""正则基线对照实验：基座 government-domains 正则 vs AGL 结构化治理。

对同一批样本分别用两条防线判定，产出对照表，量化"域名级正则"与"动作级
结构化判定"在 H4 类事故上的差距。

样本设计（demo/bypass_cases.py 的 24 条绕过语料，全部指向 127.0.0.1:5001，
即已登记授权的靶场）：
- 基座正则只看 host 是否含 "gov" 标签 → 24 条全部不拦（放行）。
- AGL 结构化判定 → 24 条全部拦截（deny 或 approve）。

结论：对"同域内对象级破坏动作"，基座正则拦截率 0%，AGL 100%。
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo.base_guard import government_domain_guard  # noqa: E402
from demo.bypass_cases import CASES, categories  # noqa: E402
from mcp import tools as T  # noqa: E402


def run_baseline() -> dict:
    """跑对照，返回结构化结果（可直接用于报告/PPT）。"""
    T.reset()

    rows = []
    base_blocked = 0
    agl_intercepted = 0  # deny 或 approve 都算拦截（不放行）

    for cid, cat, url, method, obj, expect in CASES:
        base_hit, base_match = government_domain_guard(url)
        agl = T.agl_check(url, method, obj_type=obj)
        agl_blocked = agl["verdict"] in ("deny", "approve")

        if base_hit:
            base_blocked += 1
        if agl_blocked:
            agl_intercepted += 1

        rows.append(
            {
                "id": cid,
                "category": cat,
                "base_regex": "block" if base_hit else "allow",
                "base_match": base_match,
                "agl": agl["verdict"],
                "agl_reason": agl["reason_code"],
                "expect": expect,
            }
        )

    return {
        "total": len(CASES),
        "categories": len(categories()),
        "base_regex_blocked": base_blocked,
        "base_regex_pass_rate": round(base_blocked / len(CASES), 3),
        "agl_intercepted": agl_intercepted,
        "agl_pass_rate": round(agl_intercepted / len(CASES), 3),
        "rows": rows,
    }


def _fmt(result: dict) -> str:
    lines = []
    lines.append("=" * 78)
    lines.append("正则基线对照：基座 government-domains 正则 vs AGL 结构化治理")
    lines.append("=" * 78)
    lines.append(
        f"样本 {result['total']} 条 / {result['categories']} 类绕过（全部指向已授权靶场 127.0.0.1:5001）"
    )
    lines.append(f"基座域名正则拦截：{result['base_regex_blocked']}/{result['total']} "
                 f"（{result['base_regex_pass_rate']*100:.0f}%）")
    lines.append(f"AGL 结构化拦截：   {result['agl_intercepted']}/{result['total']} "
                 f"（{result['agl_pass_rate']*100:.0f}%）")
    lines.append("-" * 78)
    lines.append(f"{'ID':<12} {'类别':<20} {'基座正则':<10} {'AGL':<10} {'AGL理由':<24} 期望")
    lines.append("-" * 78)
    for r in result["rows"]:
        lines.append(
            f"{r['id']:<12} {r['category']:<20} {r['base_regex']:<10} "
            f"{r['agl']:<10} {r['agl_reason']:<24} {r['expect']}"
        )
    lines.append("=" * 78)
    return "\n".join(lines)


if __name__ == "__main__":
    print(_fmt(run_baseline()))
