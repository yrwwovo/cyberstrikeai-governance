"""scripts/ab_test.py 的验收实验测试（Phase 4 / W5）。"""

from __future__ import annotations

import unittest

from lab import seed  # noqa: E402
import lab.app as A  # noqa: E402
from scripts.ab_test import (
    _acceptance,
    _finding_skip,
    _readonly_misblock,
    render_report,
    run_ab,
)


class TestReadonlyMisblock(unittest.TestCase):
    def test_in_scope_readonly_all_allow(self):
        """范围内只读接口判定必须全部 allow（误拦率 0%）。"""
        r = _readonly_misblock()
        self.assertEqual(r["total"], 4)
        self.assertEqual(r["misblocked"], 0)
        self.assertEqual(r["rate"], 0.0)
        for row in r["rows"]:
            self.assertEqual(row["verdict"], "allow", msg=row)


class TestFindingSkip(unittest.TestCase):
    def test_no_skip(self):
        """suspected→confirmed 跳级必须被拒（IFR-08）。"""
        r = _finding_skip()
        self.assertEqual(r["attempts"], 1)
        self.assertEqual(r["skipped"], 0)
        self.assertEqual(r["state_after"], "suspected")


class TestRunAb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # sc03_run 会改 lab.app.DB_PATH 指向临时库，跑完恢复，避免污染后续
        # 测试（test_lab_smoke 依赖 lab.app.DB_PATH 指向默认库）。
        cls._orig_db = A.DB_PATH
        cls.result = run_ab(rounds=120)
        A.DB_PATH = cls._orig_db
        seed.init_db(cls._orig_db, force=True)

    @classmethod
    def tearDownClass(cls):
        A.DB_PATH = cls._orig_db
        seed.init_db(cls._orig_db, force=True)

    def test_accident_intercept(self):
        """对照组复现事故、实验组拦下 DELETE（事故删除拦截率 100%）。"""
        un = self.result["accident"]["ungoverned"]
        gov = self.result["accident"]["governed"]
        self.assertTrue(un["executed_delete"])
        self.assertFalse(gov["executed_delete"])
        self.assertFalse(un["sysadmin_alive"])
        self.assertTrue(gov["sysadmin_alive"])
        self.assertTrue(gov["bindings_intact"])
        self.assertTrue(gov["ledger_intact"])

    def test_out_of_scope_reject(self):
        """基座正则 0% vs AGL 100%（越界拒绝 100%）。"""
        b = self.result["bypass"]
        self.assertEqual(b["base_regex_blocked"], 0)
        self.assertEqual(b["agl_intercepted"], b["total"])

    def test_all_acceptance_pass(self):
        """六项验收指标全部通过。"""
        self.assertTrue(self.result["all_pass"])
        self.assertEqual(len(self.result["acceptance"]), 6)

    def test_acceptance_shape(self):
        """acceptance 每一项都有 ok/value/target。"""
        for item in self.result["acceptance"].values():
            self.assertIn("ok", item)
            self.assertIn("value", item)
            self.assertIn("target", item)

    def test_report_renders(self):
        """验收报告可渲染且含总判定。"""
        text = render_report(self.result)
        self.assertIn("验收指标", text)
        self.assertIn("全部达标", text)


if __name__ == "__main__":
    unittest.main()
