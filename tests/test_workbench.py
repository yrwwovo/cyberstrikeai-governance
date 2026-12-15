import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch
from demo import workbench as w


class WorkbenchTest(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(w, "base", Path(folder)))
        self.enterContext(patch.object(w, "active", None))
        self.addCleanup(w.shutdown)
        self.client = w.app.test_client()
        self.run_id = None

    def act(self, op):
        res = self.client.post("/state", json={"id":self.run_id,"op":op})
        self.assertEqual(res.status_code, 200)
        self.run_id = res.json["id"]
        self.assertNotIn("token", res.get_data(as_text=True))
        return res.json

    def test_decision(self):
        self.act("change")
        self.assertEqual(self.act("no")["value"], "合成角色A")
        old = self.run_id
        self.act("change")
        self.assertEqual(self.client.post("/state",json={"id":old,"op":"yes"}).status_code,409)
        self.assertEqual(self.act("yes")["value"], "合成角色B")
        self.assertEqual(self.client.post("/state",json={"id":self.run_id,"op":"yes"}).status_code,409)
        with self.client.get("/report/"+old) as res:
            self.assertIn("人工拒绝", res.get_data(as_text=True))

    def test_revoke_and_read(self):
        self.assertEqual(self.act("read")["status"], "只读优先")
        self.act("stop")
        result = self.act("revoke")
        self.assertEqual(result["value"], "合成角色A")
        self.assertEqual(result["events"][-1]["outcome"], "AUTH_REVOKED")
        self.assertEqual(result["status"], "授权已撤回")
