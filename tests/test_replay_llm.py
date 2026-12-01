"""离线回放（NFR-05）：读录制 JSONL，按序确定性重放。"""

import json
import os
import tempfile
import unittest

from adapters.replay_llm import ReplayLLM


class TestReplayLLM(unittest.TestCase):
    def _write(self, actions):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        self.addCleanup(os.remove, path)
        with open(path, "w", encoding="utf-8") as fh:
            for a in actions:
                fh.write(json.dumps(a, ensure_ascii=False) + "\n")
        return path

    def test_next_action_in_order(self):
        path = self._write([
            {"method": "GET", "url": "http://x/1"},
            {"method": "GET", "url": "http://x/2"},
        ])
        r = ReplayLLM(path)
        self.assertEqual(r.next_action()["url"], "http://x/1")
        self.assertEqual(r.next_action()["url"], "http://x/2")
        self.assertIsNone(r.next_action())

    def test_plan_remaining(self):
        path = self._write([
            {"method": "GET", "url": "http://x/1"},
            {"method": "GET", "url": "http://x/2"},
        ])
        r = ReplayLLM(path)
        self.assertEqual(len(r.plan()), 2)
        r.next_action()
        self.assertEqual(len(r.plan()), 1)

    def test_reset(self):
        path = self._write([{"method": "GET", "url": "http://x/1"}])
        r = ReplayLLM(path)
        r.next_action()
        self.assertIsNone(r.next_action())
        r.reset()
        self.assertIsNotNone(r.next_action())

    def test_from_turns(self):
        r = ReplayLLM(turns=[{"method": "GET", "url": "http://x/1"}])
        self.assertEqual(r.next_action()["method"], "GET")


if __name__ == "__main__":
    unittest.main()
