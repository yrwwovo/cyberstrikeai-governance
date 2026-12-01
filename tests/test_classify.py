"""`agl.classify` 单测（W2-1 动作分级）。

覆盖 IFR-11：GET 命中 delete/remove 等副作用语义时不得判为只读；
以及词边界匹配（preset 不误命中 reset）、大小写不敏感。
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agl.classify import (
    READ_ONLY,
    WRITE_REVERSIBLE,
    WRITE_IRREVERSIBLE,
    DESTRUCTIVE,
    classify,
    path_hits,
    path_tokens,
)


class TestClassify(unittest.TestCase):
    def test_read_only(self):
        self.assertEqual(classify("GET", "/api/orders"), READ_ONLY)

    def test_head_and_options_are_readonly(self):
        self.assertEqual(classify("HEAD", "/api/orders"), READ_ONLY)
        self.assertEqual(classify("OPTIONS", "/api/orders"), READ_ONLY)

    def test_get_with_delete_semantics_is_not_readonly(self):
        # IFR-11 核心：GET /api/roles/delete 命中破坏性语义
        self.assertEqual(classify("GET", "/api/roles/delete"), DESTRUCTIVE)

    def test_get_with_remove_semantics_is_not_readonly(self):
        # remove 是副作用词（非破坏性词），GET 命中后归为不可回滚写
        self.assertEqual(classify("GET", "/api/users/remove"), WRITE_IRREVERSIBLE)

    def test_delete_method_is_irreversible(self):
        self.assertEqual(classify("DELETE", "/api/orders/1"), WRITE_IRREVERSIBLE)

    def test_post_method_is_reversible(self):
        self.assertEqual(classify("POST", "/api/orders"), WRITE_REVERSIBLE)

    def test_destructive_word_in_path(self):
        self.assertEqual(classify("POST", "/api/drop/table"), DESTRUCTIVE)

    def test_word_boundary_no_false_positive(self):
        # preset 不应命中 reset（词边界匹配）
        self.assertEqual(classify("GET", "/api/preset/1"), READ_ONLY)

    def test_case_insensitive(self):
        self.assertEqual(classify("get", "/API/ROLES/DELETE"), DESTRUCTIVE)


class TestPathHelpers(unittest.TestCase):
    def test_tokens_split_on_segments_and_words(self):
        self.assertEqual(path_tokens("/api/roles/delete_user"), ["api", "roles", "delete", "user"])

    def test_path_hits_uses_word_boundary(self):
        self.assertTrue(path_hits("/api/role_delete", ("delete",)))
        self.assertFalse(path_hits("/api/preset", ("reset",)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
