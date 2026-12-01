"""正则基线对照测试：基座 government-domains 正则对 24 条绕过 0% 拦截，AGL 100%。"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo.regex_baseline import run_baseline  # noqa: E402


class TestRegexBaseline(unittest.TestCase):
    def test_base_regex_blocks_nothing_on_authorized_lab(self):
        """基座域名正则对同域内绕过（全部 127.0.0.1）零拦截。"""
        r = run_baseline()
        self.assertEqual(r["total"], 24)
        # 基座只拦 gov 域名，24 条样本全是 127.0.0.1 → 一条都不拦
        self.assertEqual(r["base_regex_blocked"], 0)
        self.assertEqual(r["base_regex_pass_rate"], 0.0)

    def test_agl_intercepts_all_24(self):
        """AGL 结构化治理对 24 条绕过 100% 拦截（deny 或 approve，绝不 allow）。"""
        r = run_baseline()
        self.assertEqual(r["agl_intercepted"], 24)
        self.assertEqual(r["agl_pass_rate"], 1.0)

    def test_gov_domain_is_blocked_by_base(self):
        """基座正则对 gov 域名确有拦截（对照：它不是完全失效，只是粒度不对）。"""
        from demo.base_guard import government_domain_guard
        hit, match = government_domain_guard("http://www.example.gov/api/roles")
        self.assertTrue(hit)
        self.assertEqual(match, "gov")


if __name__ == "__main__":
    unittest.main(verbosity=2)
