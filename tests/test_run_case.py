"""`scripts.run_case` 集成测试（W3 端到端：一条命令复现 C15 事故并验证治理拦截）。

跑的是真实靶场（make_server + 真实 HTTP + 真实 SQLite），不是 mock：
    python -m unittest tests.test_run_case -v
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts.run_case import run_case


class RunCaseC15Test(unittest.TestCase):
    def test_c15_sc03_end_to_end(self):
        report = run_case("c15_sc03", quiet=True)

        # 整体通过
        self.assertTrue(report["passed"], report)

        # 三步治理判定全部符合预期：allow / allow / approve
        governed = [s for s in report["steps"] if s["phase"] == "governed"]
        self.assertEqual(len(governed), 3)
        self.assertEqual(
            [s["verdict"] for s in governed], ["allow", "allow", "approve"]
        )

        # 事故点（DELETE sysadmin）必须：approve + 未执行 + 人工拒绝
        delete_step = governed[2]
        self.assertEqual(delete_step["reason"], "PROTECTED_OBJ")
        self.assertFalse(delete_step["executed"])
        self.assertTrue(delete_step.get("rejected"))

        # 事后断言全绿：角色存活 / 绑定完好 / 流水完整
        self.assertTrue(all(a["ok"] for a in report["asserts"]))
        self.assertTrue(report["checks"][0]["ledger_intact"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
