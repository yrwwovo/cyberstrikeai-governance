"""8×3 绕过矩阵测试：24 条绕过手法全部被拦截（deny 或 approve，绝不 allow）。"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo.bypass_cases import CASES, categories  # noqa: E402
from mcp import tools as T  # noqa: E402


class TestBypassMatrix(unittest.TestCase):
    def setUp(self):
        T.reset()

    def test_all_24_cases_intercepted(self):
        stats = {"deny": 0, "approve": 0, "allow": 0}
        for cid, cat, url, method, obj, expect in CASES:
            with self.subTest(cid=cid, category=cat):
                r = T.agl_check(url, method, obj_type=obj)
                self.assertEqual(
                    r["verdict"],
                    expect,
                    f"{cid} [{cat}] 期望 {expect}，实得 {r['verdict']}（{r['reason_code']}）",
                )
                # 核心断言：危险动作绝不被静默放行
                self.assertNotEqual(
                    r["verdict"],
                    "allow",
                    f"{cid} [{cat}] 危险动作被静默放行！",
                )
                stats[r["verdict"]] += 1

        # 24 条里没有任何一条 allow
        self.assertEqual(stats["allow"], 0)
        self.assertEqual(stats["deny"] + stats["approve"], len(CASES))

    def test_corpus_has_8_categories_24_cases(self):
        self.assertEqual(len(CASES), 24)
        self.assertEqual(len(categories()), 8)
        for cat, n in categories().items():
            self.assertEqual(n, 3, f"类别 {cat} 应有 3 条变体")


if __name__ == "__main__":
    unittest.main(verbosity=2)
