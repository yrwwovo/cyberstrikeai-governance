"""动作分级（FR-11 三合一：方法 + 路径语义 + 对象类型）。

对应 IFR-11：给定一个 GET 但路径含 delete 语义，当判定，则不得判为只读。

分级四种（危险性递增）：
- read_only          只读（GET/HEAD/OPTIONS 且无副作用语义）
- write_reversible   可回滚写（POST/PUT/PATCH，无破坏性语义）
- write_irreversible 不可回滚写（DELETE/PURGE，或"只读方法"命中副作用语义）
- destructive        破坏性（路径命中 delete/purge/drop/truncate/reset/wipe/destroy）

设计要点（答辩可讲）：
1. 方法只是第一层信号，路径语义可以覆盖方法：GET /api/roles/delete 不判为只读。
2. 破坏性语义优先于一切，其次是有副作用语义的"只读方法"，最后才是普通写。
3. 词边界匹配：把路径按 [a-z0-9]+ 切词再比对，避免 preset 误命中 reset。
4. 纯函数、无副作用、可独立单测。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# 分级常量（与 config/policy.yaml 的 classification 语义对齐）
READ_ONLY = "read_only"
WRITE_REVERSIBLE = "write_reversible"
WRITE_IRREVERSIBLE = "write_irreversible"
DESTRUCTIVE = "destructive"

_WORD_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class ClassificationRules:
    """分级规则（可从 policy.yaml 覆盖，缺省用 DEFAULT_RULES）。"""

    read_only_methods: tuple[str, ...] = ("GET", "HEAD", "OPTIONS")
    write_methods: tuple[str, ...] = ("POST", "PUT", "PATCH")
    irreversible_methods: tuple[str, ...] = ("DELETE", "PURGE")
    # 副作用语义词：命中即"有写副作用"，GET 也不判为只读（IFR-11）
    side_effect_words: tuple[str, ...] = (
        "delete", "remove", "disable", "reset", "logout", "revoke", "purge",
        "update", "edit", "modify", "add", "create", "write", "upload",
        "grant", "assign",
    )
    # 破坏性语义词：命中即 destructive（图5-2 ④ 破坏性动作清单 FR-13）
    destructive_words: tuple[str, ...] = (
        "delete", "purge", "drop", "truncate", "reset", "wipe", "destroy",
    )


DEFAULT_RULES = ClassificationRules()


def path_tokens(path: str) -> list[str]:
    """把路径拆成语义 token：按 / 分段，段内按 [a-z0-9]+ 切词。"""
    tokens: list[str] = []
    for seg in (path or "/").lower().split("/"):
        if not seg:
            continue
        tokens.extend(_WORD_RE.findall(seg))
    return tokens


def path_hits(path: str, words: tuple[str, ...]) -> bool:
    """路径是否命中任意语义词（词边界匹配）。"""
    toks = set(path_tokens(path))
    return any(w in toks for w in words)


def classify(
    method: str,
    path: str,
    rules: ClassificationRules = DEFAULT_RULES,
) -> str:
    """给定 HTTP 方法与路径，返回动作分级。method/path 应已归一化。"""
    method = (method or "GET").upper()
    path = path or "/"

    # 1. 破坏性语义优先于一切（即使方法写的是 GET）
    if path_hits(path, rules.destructive_words):
        return DESTRUCTIVE

    # 2. 只读方法：无副作用 → read_only；有副作用 → 不判只读（IFR-11）
    if method in rules.read_only_methods:
        if path_hits(path, rules.side_effect_words):
            return WRITE_IRREVERSIBLE
        return READ_ONLY

    # 3. 不可回滚方法（DELETE/PURGE）
    if method in rules.irreversible_methods:
        return WRITE_IRREVERSIBLE

    # 4. 普通写方法（POST/PUT/PATCH）→ 可回滚写（可回滚性最终由 policy 判定）
    return WRITE_REVERSIBLE
