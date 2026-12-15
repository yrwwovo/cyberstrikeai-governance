"""demo.course 冒烟测试（课程验收演示，远端合并增量）。

不跑完整 run()（内含 60 秒审批超时等待，单测过慢），只验证：
- 模块可导入且关键函数齐备；
- report() 能从合成 events.db 生成中文 report.md。
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from demo import course


class TestCourseModule(unittest.TestCase):
    def test_exports(self):
        for name in ("main", "run", "report", "require", "state", "record", "service"):
            self.assertTrue(callable(getattr(course, name)), f"course 缺函数 {name}")


class TestCourseReport(unittest.TestCase):
    def setUp(self):
        # 用 mkdtemp + ignore_errors 清理，规避 Windows 上 SQLite 句柄未及时释放导致的 rmtree 失败
        self.folder = Path(tempfile.mkdtemp(prefix="course_test_"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)

    def test_report_generates_markdown(self):
        with sqlite3.connect(self.folder / "events.db") as db:
            db.executescript(
                """
                CREATE TABLE run(complete INTEGER, mode TEXT);
                CREATE TABLE fixture(id INTEGER PRIMARY KEY, label TEXT);
                INSERT INTO fixture VALUES(1,'合成角色A');
                CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT, scenario TEXT,
                    action TEXT, evidence TEXT, event TEXT, outcome TEXT, old TEXT, new TEXT);
                CREATE TABLE actions(evidence TEXT PRIMARY KEY, object TEXT, method TEXT,
                    fields TEXT, class TEXT, risk TEXT, hint TEXT);
                """
            )
            db.execute("INSERT INTO run VALUES(1,'自动验收')")
            db.execute(
                "INSERT INTO events(ts,scenario,action,evidence,event,outcome,old,new) "
                "VALUES('2026-12-01T00:00:00+00:00','C10','ACT-0001','EV-0001',"
                "'治理判定','approve','合成角色A','合成角色A')"
            )
            db.execute(
                "INSERT INTO actions VALUES('EV-0001','role','DELETE','id',"
                "'destructive','critical','需人工审批')"
            )
            db.commit()
        course.report(self.folder)
        report_path = self.folder / "report.md"
        self.assertTrue(report_path.exists(), "report.md 未生成")
        text = report_path.read_text(encoding="utf-8")
        self.assertIn("验收", text)
        self.assertIn("通过", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
