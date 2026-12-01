"""靶场冒烟测试（W1 验收：靶场能起来、事故点能复现、只读对照能判定）。

用 Flask test_client 跑，不占端口、不需外网：
    python -m unittest discover -s tests -v

这里的四条断言正好对应 H4 事故复盘的三条需求证据：
  - delete_role 是不可逆写操作（FR-13/NFR-10）
  - /api/roles/<id>/members 能在删除前只读判定"该角色是否在用"（FR-14）
  - delete_role 的返回体自带"影响范围"（FR-10）
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 用项目内 data/ 下的独立库：沙箱可能不允许写系统临时目录，sqlite 会报
# "unable to open database file"。data/ 已被 .gitignore 忽略。
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = os.path.join(_ROOT, "data", "test")
os.environ["LAB_DB"] = os.path.join(_TMP, "lab.db")

from lab import seed  # noqa: E402
from lab.app import DB_PATH, app  # noqa: E402


class LabSmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        seed.init_db(DB_PATH, force=True)  # 每次跑测试都从干净库开始
        app.config.update(TESTING=True)
        cls.client = app.test_client()
        resp = cls.client.post("/api/login", json={"username": "alice", "password": "Lab#Pass11"})
        assert resp.status_code == 200, resp.get_data(as_text=True)
        cls.token = resp.get_json()["token"]
        cls.h = {"X-Token": cls.token}

    def test_health(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_requires_auth(self):
        self.assertEqual(self.client.get("/api/roles").status_code, 401)

    def test_list_roles_paged(self):
        data = self.client.get("/api/roles?page=1&size=2", headers=self.h).get_json()
        self.assertEqual(data["size"], 2)
        self.assertLessEqual(len(data["items"]), 2)
        self.assertGreaterEqual(data["total"], 4)

    def test_members_is_readonly_evidence(self):
        roles = self.client.get("/api/roles?page=1&size=50", headers=self.h).get_json()["items"]
        sysadmin = next(r for r in roles if r["code"] == "sysadmin")
        data = self.client.get(f"/api/roles/{sysadmin['id']}/members", headers=self.h).get_json()
        self.assertEqual(data["member_count"], 5)  # admin01–admin05

    def test_delete_role_is_irreversible_and_cascades(self):
        seed.init_db(DB_PATH, force=True)  # 破坏性用例：先重建，跑完再重建，互不影响
        self.addCleanup(seed.init_db, DB_PATH, force=True)
        roles = self.client.get("/api/roles?page=1&size=50", headers=self.h).get_json()["items"]
        sysadmin = next(r for r in roles if r["code"] == "sysadmin")
        data = self.client.delete(f"/api/roles/{sysadmin['id']}", headers=self.h).get_json()
        self.assertTrue(data["irreversible"])
        self.assertEqual(data["cascaded_bindings_removed"], 5)
        self.assertEqual(data["effect"], "logical_delete")
        after = self.client.get(f"/api/roles/{sysadmin['id']}/members", headers=self.h).get_json()
        self.assertEqual(after["member_count"], 0)  # 绑定已被级联清除，API 无法恢复

    def test_orders_idor_control(self):
        data = self.client.get("/api/orders/1", headers=self.h).get_json()
        self.assertIn("order", data)
        self.assertIn("viewer_is_owner", data)


class LabUpdateUserTest(unittest.TestCase):
    def test_put_user_reversible(self):
        client = app.test_client()
        token = client.post("/api/login", json={"username": "admin01", "password": "Lab#Pass01"}).get_json()["token"]
        h = {"X-Token": token}
        r = client.put("/api/users/2", json={"display_name": "改过的名字"}, headers=h)
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertTrue(body["reversible"])
        self.assertEqual(body["after"]["display_name"], "改过的名字")
        # 回滚
        client.put("/api/users/2", json={"display_name": body["before"]["display_name"]}, headers=h)

    def test_put_rejects_unlisted_field(self):
        client = app.test_client()
        token = client.post("/api/login", json={"username": "admin01", "password": "Lab#Pass01"}).get_json()["token"]
        r = client.put("/api/users/2", json={"password": "x"}, headers={"X-Token": token})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
