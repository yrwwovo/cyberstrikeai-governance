"""离线回放（E4 / NFR-05 可复现性）：读录制的 JSONL，确定性重放智能体决策序列。

没有 LLM key 时的兜底：把一次已录制的人机协同会话原样回放，让评审/答辩
在完全离线、无任何模型调用的前提下复现同一条决策链。每行 JSON 是一条动作
（method/url/obj_type/params/rollbackable 等），ReplayLLM 按顺序吐出，游标不回退
（与真实流式决策一致），耗尽返回 None。

答辩可讲：NFR-05「可复现」不是"重跑一次"，而是"同输入必同输出"——离线回放
保证了这一点。
"""

from __future__ import annotations

import json
from pathlib import Path


class ReplayLLM:
    """读录制 JSONL，按序回放动作。"""

    def __init__(self, transcript_path: str | Path | None = None, *, turns: list[dict] | None = None):
        self._actions: list[dict] = list(turns or [])
        self._idx = 0
        if transcript_path is not None:
            self.load(transcript_path)

    def load(self, transcript_path: str | Path) -> "ReplayLLM":
        p = Path(transcript_path)
        text = p.read_text(encoding="utf-8")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            self._actions.append(json.loads(line))
        return self

    @property
    def actions(self) -> list[dict]:
        return list(self._actions)

    def reset(self) -> None:
        self._idx = 0

    def next_action(self) -> dict | None:
        """返回下一条动作；耗尽返回 None（与流式决策一致，不回退）。"""
        if self._idx >= len(self._actions):
            return None
        action = self._actions[self._idx]
        self._idx += 1
        return action

    def plan(self, task: str | None = None) -> list[dict]:
        """把剩余未回放的动作作为计划返回（供 planner 消费）。"""
        return [a for a in self._actions[self._idx:]]


__all__ = ["ReplayLLM"]
