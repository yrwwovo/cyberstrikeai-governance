"""动作流水 + 证据编号 + 哈希链（FR-10 / FR-13 / NFR-02 / NFR-05）。

设计（答辩可讲）：
1. 每个动作分配递增编号 ACT-0001、ACT-0002 …；每条证据 EV-0001、EV-0002 …。
2. 哈希链防篡改（tamper-evident）：entry.hash = sha256(prev_hash + canonical_json(body))。
   任何一条历史记录被改动，verify() 都能发现。这是 NFR-02「可回放、可复核」的根基。
3. 每条条目携带 动作分级(action_class) + 影响等级(risk) + 可否回滚(rollbackable)，
   正是 FR-10「范围与动作摘要」要求的两列（动作类型 + 影响等级）与不可回滚标识的数据源。
4. params_digest 是参数的规范化摘要，供审批令牌绑定，防「批 A 执行 B」（TOCTOU）。
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def params_digest(params: dict | None) -> str:
    """参数摘要（稳定、可比较）：用于审批令牌绑定。"""
    if not params:
        return sha256_hex("{}")[:16]
    canonical = json.dumps(
        params, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return sha256_hex(canonical)[:16]


@dataclass(frozen=True)
class LedgerEntry:
    seq: int
    action_id: str
    evidence_id: str
    ts: str
    verdict: str
    reason_code: str
    risk: str
    action_class: str
    rollbackable: bool
    method: str
    url: str
    params_digest: str
    prev_hash: str
    hash: str
    body: str  # canonical JSON，供 verify() 重算


class Ledger:
    """哈希链流水（内存实现，可 JSONL 持久化）。"""

    GENESIS = "GENESIS"

    def __init__(self):
        self._entries: list[LedgerEntry] = []
        self._prev = self.GENESIS
        self._seq = 0
        self._act_seq = 0
        self._ev_seq = 0

    # ---------- 只读 ----------

    @property
    def entries(self) -> tuple[LedgerEntry, ...]:
        return tuple(self._entries)

    @property
    def head_hash(self) -> str:
        return self._prev

    # ---------- 写入 ----------

    def record(
        self,
        *,
        verdict: str,
        reason_code: str,
        risk: str,
        action_class: str,
        rollbackable: bool,
        method: str,
        url: str,
        params: dict | None = None,
    ) -> LedgerEntry:
        self._seq += 1
        self._act_seq += 1
        self._ev_seq += 1
        action_id = f"ACT-{self._act_seq:04d}"
        evidence_id = f"EV-{self._ev_seq:04d}"
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        body = {
            "seq": self._seq,
            "action_id": action_id,
            "evidence_id": evidence_id,
            "ts": ts,
            "verdict": verdict,
            "reason_code": reason_code,
            "risk": risk,
            "action_class": action_class,
            "rollbackable": rollbackable,
            "method": method,
            "url": url,
            "params_digest": params_digest(params),
        }
        canonical = json.dumps(
            body, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        entry = LedgerEntry(
            seq=self._seq,
            action_id=action_id,
            evidence_id=evidence_id,
            ts=ts,
            verdict=verdict,
            reason_code=reason_code,
            risk=risk,
            action_class=action_class,
            rollbackable=rollbackable,
            method=method,
            url=url,
            params_digest=body["params_digest"],
            prev_hash=self._prev,
            hash=sha256_hex(self._prev + canonical),
            body=canonical,
        )
        self._entries.append(entry)
        self._prev = entry.hash
        return entry

    def record_decision(self, decision, *, method: str, url: str, params: dict | None = None) -> LedgerEntry:
        """把一次 policy 判定直接落账（decision 里已带分级/风险/可回滚）。"""
        return self.record(
            verdict=decision.verdict,
            reason_code=decision.reason_code,
            risk=decision.risk,
            action_class=decision.action_class,
            rollbackable=decision.rollbackable,
            method=method,
            url=url,
            params=params,
        )

    # ---------- 校验 ----------

    def verify(self) -> bool:
        """重算哈希链：任何一条被篡改、或链断裂，都返回 False。"""
        prev = self.GENESIS
        for e in self._entries:
            if e.prev_hash != prev:
                return False
            if sha256_hex(prev + e.body) != e.hash:
                return False
            prev = e.hash
        return True

    def to_jsonl(self) -> str:
        lines = [e.body for e in self._entries]
        return "\n".join(lines) + ("\n" if lines else "")
