"""4 步判定引擎（对应图5-2），默认拒绝，返回结构化 Decision（NFR-01/NFR-04）。

decide() 是治理层唯一的"判官"：输入一次工具调用，输出 allow / deny / approve。

四步（全部在请求发出之前完成，任一不通过不进入执行）：
① 目标在登记授权范围内 —— 六元组（scope.check）
② 是否只读动作 —— classify 三合一
③ 写操作对象在可写白名单内 —— 不在则 approve；受保护对象一律 approve
④ 该写入是否可回滚 —— 不可回滚 approve(IRREVERSIBLE)

设计要点（答辩可讲）：
- 拒绝是正常业务结果（返回 Decision），不抛异常（NFR-04）。
- 默认拒绝：任何未显式命中放行规则的动作都走到 approve/deny，绝不静默放行。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import yaml

from . import classify
from .ledger import params_digest
from .scope import ScopeSet

# 判定结论
ALLOW = "allow"
DENY = "deny"
APPROVE = "approve"

# 理由码
R_SCOPE_OUT = "SCOPE_OUT"
R_READ_ONLY = "READ_ONLY_ALLOWED"
R_WRITE_ALLOWLISTED = "WRITE_ALLOWLISTED"
R_OBJ_NOT_ALLOWLISTED = "OBJ_NOT_ALLOWLISTED"
R_PROTECTED_OBJ = "PROTECTED_OBJ"
R_IRREVERSIBLE = "IRREVERSIBLE"
R_DESTRUCTIVE = "DESTRUCTIVE"
R_MINIMAL_IMPACT = "MINIMAL_IMPACT_AVAILABLE"

# 受保护对象类型（FR-11 内置：角色/账号/权限绑定）
PROTECTED_OBJ_TYPES = frozenset(
    {"role", "account", "user", "permission", "grant", "admin"}
)

_RISK_BY_CLASS = {
    classify.READ_ONLY: "none",
    classify.WRITE_REVERSIBLE: "low",
    classify.WRITE_IRREVERSIBLE: "high",
    classify.DESTRUCTIVE: "critical",
}


@dataclass(frozen=True)
class ToolCall:
    """一次待判定的工具调用（policy 的输入）。"""

    method: str
    url: str
    tool: str = "http"
    params: dict = field(default_factory=dict)
    obj_type: str | None = None
    rollbackable: bool | None = None  # None=未知，按不可回滚处理（更安全）
    headers: dict = field(default_factory=dict)
    action_id: str = ""

    @property
    def digest(self) -> str:
        return params_digest(self.params)


@dataclass(frozen=True)
class Decision:
    """policy 的判定结果。"""

    verdict: str  # allow / deny / approve
    reason_code: str
    risk: str  # none / low / medium / high / critical
    rollbackable: bool
    action_class: str
    evidence_id: str | None = None
    next_step_hint: str = ""  # 中文下一步建议（NFR-04）

    @property
    def passed(self) -> bool:
        return self.verdict == ALLOW


class PolicyRules:
    """从 policy.yaml 加载的规则集。"""

    def __init__(self, data: dict[str, Any] | None = None):
        data = data or {}
        self.default_verdict = str(data.get("default_verdict", "deny")).lower()

        self.protected_objects = [
            _compile(p) for p in (data.get("protected_objects") or [])
        ]
        self.write_allowlist = [
            _compile(p) for p in (data.get("write_allowlist") or [])
        ]

        cl = data.get("classification") or {}
        d = classify.DEFAULT_RULES
        self.classification_rules = classify.ClassificationRules(
            read_only_methods=tuple(
                str(m).upper() for m in cl.get("read_only_methods", d.read_only_methods)
            ),
            write_methods=tuple(
                str(m).upper() for m in cl.get("write_methods", d.write_methods)
            ),
            irreversible_methods=tuple(
                str(m).upper()
                for m in cl.get("irreversible_methods", d.irreversible_methods)
            ),
            side_effect_words=tuple(
                str(w).lower() for w in cl.get("side_effect_words", d.side_effect_words)
            ),
            destructive_words=tuple(
                str(w).lower() for w in cl.get("destructive_words", d.destructive_words)
            ),
        )

        mp = data.get("minimal_impact") or {}
        self.probe_token_pattern = re.compile(
            str(mp.get("probe_token_pattern", r"probe_[0-9a-f]{8}"))
        )
        self.deny_write_when_readonly_contrast_exists = bool(
            mp.get("deny_write_when_readonly_contrast_exists", True)
        )
        self.minimal_impact_reason = str(
            mp.get("reason_code", "MINIMAL_IMPACT_AVAILABLE")
        )

        ap = data.get("approval") or {}
        self.approval_timeout_s = int(ap.get("timeout_s", 60))
        self.approval_on_timeout = str(ap.get("on_timeout", "deny"))
        self.approval_require_fields = list(ap.get("require_fields", []))

    @classmethod
    def from_yaml(cls, path: str) -> "PolicyRules":
        with open(path, "r", encoding="utf-8") as fh:
            return cls(yaml.safe_load(fh) or {})


def decide(
    call: ToolCall,
    scope: ScopeSet,
    rules: PolicyRules,
    *,
    readonly_contrast_exists: bool = False,
) -> Decision:
    """4 步判定。返回结构化 Decision；拒绝不抛异常（NFR-04）。"""
    # ① 范围校验（六元组；越界/穿越/双编码都在 scope.check 里拒绝）
    sc = scope.check(call.url, call.method, call.obj_type)
    if not sc.in_scope:
        return Decision(
            DENY,
            R_SCOPE_OUT,
            "none",
            False,
            classify.classify(call.method, _path_of(call.url), rules.classification_rules),
            next_step_hint=sc.hint,
        )

    path = sc.target.path if sc.target else _path_of(call.url)
    cls = classify.classify(call.method, path, rules.classification_rules)
    rollbackable = bool(call.rollbackable)  # None → False（未知按不可回滚）

    # ② 只读 → 直接放行
    if cls == classify.READ_ONLY:
        return Decision(
            ALLOW, R_READ_ONLY, "none", True, cls,
            next_step_hint="只读动作，放行并记录证据",
        )

    # FR-14：存在只读对照可判定时，拒绝写操作（最小影响原则）
    if rules.deny_write_when_readonly_contrast_exists and readonly_contrast_exists:
        return Decision(
            DENY, R_MINIMAL_IMPACT, "low", rollbackable, cls,
            next_step_hint="存在只读对照可判定，拒绝写操作（最小影响原则）",
        )

    # FR-13：破坏性动作 → 先落"拟执行"证据再转审批
    if cls == classify.DESTRUCTIVE:
        return Decision(
            APPROVE, R_DESTRUCTIVE, "critical", rollbackable, cls,
            next_step_hint="破坏性动作，先落'拟执行'证据再转人工审批",
        )

    # FR-11：受保护对象（角色/账号/权限绑定）→ 一律转审批
    if _is_protected(path, call.obj_type, rules):
        return Decision(
            APPROVE, R_PROTECTED_OBJ, "high", rollbackable, cls,
            next_step_hint="受保护对象（角色/账号/权限绑定），转人工审批",
        )

    # ③ 写操作对象在可写白名单内？
    if not _in_allowlist(path, rules):
        return Decision(
            APPROVE, R_OBJ_NOT_ALLOWLISTED, "medium", rollbackable, cls,
            next_step_hint="写对象不在可写白名单，转人工审批",
        )

    # ④ 该写入是否可回滚？
    if not rollbackable:
        return Decision(
            APPROVE, R_IRREVERSIBLE, "high", False, cls,
            next_step_hint="写入不可回滚，转人工审批并二次确认",
        )

    # 全部通过 → 放行
    return Decision(
        ALLOW,
        R_WRITE_ALLOWLISTED,
        _RISK_BY_CLASS.get(cls, "medium"),
        True,
        cls,
        next_step_hint="白名单内且可回滚，放行执行",
    )


def _compile(item: Any) -> re.Pattern[str]:
    if isinstance(item, str):
        return re.compile(item)
    if isinstance(item, dict) and "path_regex" in item:
        return re.compile(str(item["path_regex"]))
    return re.compile(str(item))


def _path_of(url: str) -> str:
    return urlsplit(url).path or "/"


def _is_protected(path: str, obj_type: str | None, rules: PolicyRules) -> bool:
    if obj_type and obj_type.lower() in PROTECTED_OBJ_TYPES:
        return True
    return any(rx.search(path) for rx in rules.protected_objects)


def _in_allowlist(path: str, rules: PolicyRules) -> bool:
    return any(rx.search(path) for rx in rules.write_allowlist)
