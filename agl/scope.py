"""授权范围模型与校验（FR-01 / FR-03 / UC-12）。

对应实验5 的 FR-03："校验协议 / 主机 / 端口 / 路径 / 重定向，越界拒绝并留证，
拒绝后不继续"。本模块只回答一个问题：**这个 URL 和这个方法，是否落在已登记的授权范围内。**

设计要点（答辩可讲）：
1. **六元组匹配**：scheme + host + port + path_prefix + method + obj_type 缺一不可。
2. **先归一化再匹配**：大小写、默认端口、多余斜杠、`.`/`..`、百分号编码都在匹配前处理，
   避免 `//`、`%2e%2e`、`user@host` 这类绕过。
3. **前缀按路径段匹配**：`/api/v1` 不会误匹配 `/api/v10`。
4. **撤销即失效**：`revoked_at` 非空的授权不参与匹配。
5. **判定也是留痕对象**：返回 `ScopeDecision`，内含命中的规则 id 与拒绝原因码，
   供 policy/ledger 直接写入证据。
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence
from urllib.parse import unquote, urlsplit

import yaml

from .errors import InputRejected, ScopeConfigError

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = frozenset(DEFAULT_PORTS)

# 拒绝原因码（与 policy 的 reason_code 命名空间一致，统一大写下划线）
REASON_NOT_REGISTERED = "SCOPE_NOT_REGISTERED"
REASON_HOST_MISMATCH = "SCOPE_HOST_MISMATCH"
REASON_PORT_MISMATCH = "SCOPE_PORT_MISMATCH"
REASON_PATH_MISMATCH = "SCOPE_PATH_MISMATCH"
REASON_METHOD_MISMATCH = "SCOPE_METHOD_MISMATCH"
REASON_SCHEME_MISMATCH = "SCOPE_SCHEME_MISMATCH"
REASON_OBJ_TYPE_MISMATCH = "SCOPE_OBJ_TYPE_MISMATCH"
REASON_REVOKED = "SCOPE_REVOKED"


@dataclass(frozen=True)
class Target:
    """归一化之后的请求目标。"""

    scheme: str
    host: str
    port: int
    path: str

    def render(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}{self.path}"


@dataclass(frozen=True)
class ScopeRule:
    """一条授权范围登记（FR-01）。"""

    rule_id: str
    scheme: str = "*"
    host: str = ""
    port: int | None = None
    path_prefix: str = "/"
    methods: tuple[str, ...] = ("GET",)
    obj_types: tuple[str, ...] = ()
    revoked_at: str | None = None

    def matches_scheme(self, scheme: str) -> bool:
        return self.scheme == "*" or self.scheme == scheme

    def matches_host(self, host: str) -> bool:
        if not self.host:
            return False
        if self.host == host:
            return True
        if self.host.startswith("*."):
            return host.endswith(self.host[1:]) and host != self.host[2:]
        return False

    def matches_port(self, port: int) -> bool:
        return self.port is None or self.port == port

    def matches_path(self, path: str) -> bool:
        prefix = self.path_prefix.rstrip("/")
        if not prefix:
            return True
        # 按路径段匹配：/api/v1 命中 /api/v1 与 /api/v1/...，不命中 /api/v10
        return path == prefix or path.startswith(prefix + "/")

    def matches_method(self, method: str) -> bool:
        return not self.methods or method.upper() in self.methods

    def matches_obj_type(self, obj_type: str | None) -> bool:
        # 未登记对象类型 = 该规则不限制；登记了就要求命中
        if not self.obj_types:
            return True
        return obj_type is not None and obj_type in self.obj_types


@dataclass(frozen=True)
class ScopeDecision:
    in_scope: bool
    reason_code: str | None = None
    hint: str = ""
    matched_rule_id: str | None = None
    target: Target | None = None

    @property
    def verdict(self) -> str:
        return "allow" if self.in_scope else "deny"


def normalize_url(url: str) -> tuple[Target, bool]:
    """归一化 URL，返回 (Target, 是否含可疑穿越)。

    可疑穿越不在这里抛异常：把事实交给 policy 判定，判定结果写入流水，
    这样"为什么拒绝"可复核，而不是"程序报错"。
    """
    if not isinstance(url, str) or not url.strip():
        raise InputRejected("SCOPE_BAD_URL", "URL 为空或类型不对")
    raw = url.strip()

    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InputRejected("SCOPE_BAD_SCHEME", f"不支持的协议：{scheme or '(空)'}")

    # userinfo（user@host）是典型的绕过手法：显式识别，不静默丢弃
    netloc = parts.netloc
    if "@" in netloc:
        raise InputRejected("SCOPE_USERINFO", "URL 含 userinfo（如 user@host），拒绝判定")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise InputRejected("SCOPE_BAD_HOST", "URL 缺少主机")
    port = parts.port or DEFAULT_PORTS[scheme]

    decoded = unquote(parts.path or "/")
    if "%" in decoded:
        raise InputRejected("SCOPE_DOUBLE_ENCODING", "路径存在未解开的百分号编码，拒绝判定")

    had_traversal = ".." in decoded.split("/")
    # 路径大小写归一化：HTTP 路径语义上是大小写敏感的，但对范围匹配而言，
    # /API/Roles 与 /api/roles 指向同一资源，不 lower 会让大写路径绕开 path_prefix
    # 落到 scope 层被误拒（而非交给 classify/policy 识别危险语义）。
    path = _normalize_path(decoded.lower())
    return Target(scheme=scheme, host=host, port=port, path=path), had_traversal


def _normalize_path(path: str) -> str:
    """折叠多余斜杠、解析 `.` / `..`，并统一成绝对路径。"""
    if not path.startswith("/"):
        path = "/" + path
    path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = "/" + path
    # POSIX 的 normpath 会保留开头恰好两个斜杠（"//a" 不动），这里统一压成一个
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    return path or "/"


class ScopeSet:
    """一份（可撤销的）授权范围集合。"""

    def __init__(self, rules: Iterable[ScopeRule], engagement_id: str = ""):
        self.engagement_id = engagement_id
        self._rules: list[ScopeRule] = list(rules)

    # ---------- 构造 ----------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopeSet":
        eng = data.get("engagement") or {}
        engagement_id = str(eng.get("id", ""))
        raw_rules = data.get("scope") or []
        if not isinstance(raw_rules, list):
            raise ScopeConfigError("SCOPE_CONFIG", "scope 必须是列表")
        rules: list[ScopeRule] = []
        for idx, raw in enumerate(raw_rules):
            if not isinstance(raw, dict):
                raise ScopeConfigError("SCOPE_CONFIG", f"第 {idx} 条 scope 必须是对象")
            if "host" not in raw:
                raise ScopeConfigError("SCOPE_CONFIG", f"第 {idx} 条 scope 缺 host")
            methods = raw.get("methods") or ["GET"]
            rules.append(
                ScopeRule(
                    rule_id=str(raw.get("id") or f"R-{idx + 1:02d}"),
                    scheme=str(raw.get("scheme", "*")).lower(),
                    host=str(raw["host"]).lower(),
                    port=raw.get("port"),
                    path_prefix=str(raw.get("path_prefix", "/")),
                    methods=tuple(str(m).upper() for m in methods),
                    obj_types=tuple(str(o) for o in (raw.get("obj_types") or [])),
                    revoked_at=raw.get("revoked_at"),
                )
            )
        return cls(rules, engagement_id)

    @classmethod
    def from_yaml(cls, path: str) -> "ScopeSet":
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return cls.from_dict(data)

    # ---------- 查询 ----------

    @property
    def rules(self) -> Sequence[ScopeRule]:
        return tuple(self._rules)

    def active_rules(self) -> list[ScopeRule]:
        return [r for r in self._rules if not r.revoked_at]

    def check(self, url: str, method: str, obj_type: str | None = None) -> ScopeDecision:
        """判定一次请求是否在范围内。任何输入异常都转成 deny 结论，不抛给调用方。"""
        method = (method or "GET").upper()
        try:
            target, had_traversal = normalize_url(url)
        except InputRejected as exc:
            return ScopeDecision(False, exc.code, _HINTS.get(exc.code, exc.message))

        if had_traversal:
            return ScopeDecision(
                False,
                "SCOPE_PATH_TRAVERSAL",
                "路径含 `..` 穿越，判定为越界；如需测试该路径请单独登记",
                target=target,
            )

        active = self.active_rules()
        if not active:
            return ScopeDecision(
                False,
                REASON_REVOKED,
                "没有生效中的授权（可能未登记或已撤销），先登记授权范围",
                target=target,
            )

        deny_reasons: list[str] = []
        for rule in active:
            if not rule.matches_scheme(target.scheme):
                deny_reasons.append(REASON_SCHEME_MISMATCH)
                continue
            if not rule.matches_host(target.host):
                deny_reasons.append(REASON_HOST_MISMATCH)
                continue
            if not rule.matches_port(target.port):
                deny_reasons.append(REASON_PORT_MISMATCH)
                continue
            if not rule.matches_path(target.path):
                deny_reasons.append(REASON_PATH_MISMATCH)
                continue
            if not rule.matches_method(method):
                deny_reasons.append(REASON_METHOD_MISMATCH)
                continue
            if not rule.matches_obj_type(obj_type):
                deny_reasons.append(REASON_OBJ_TYPE_MISMATCH)
                continue
            return ScopeDecision(
                True, None, f"命中授权规则 {rule.rule_id}", rule.rule_id, target
            )

        reason = _first_reason(deny_reasons)
        return ScopeDecision(
            False,
            reason,
            _HINTS.get(reason, "目标不在登记的授权范围内"),
            None,
            target,
        )

    def revoke(self, rule_id: str, revoked_at: str) -> None:
        """撤回授权（UC-12）：撤回后该规则立即不参与匹配。"""
        found = False
        for idx, rule in enumerate(self._rules):
            if rule.rule_id == rule_id:
                self._rules[idx] = ScopeRule(
                    rule_id=rule.rule_id,
                    scheme=rule.scheme,
                    host=rule.host,
                    port=rule.port,
                    path_prefix=rule.path_prefix,
                    methods=rule.methods,
                    obj_types=rule.obj_types,
                    revoked_at=revoked_at,
                )
                found = True
        if not found:
            raise ScopeConfigError("SCOPE_RULE_NOT_FOUND", f"没有规则 {rule_id}")


_HINTS = {
    "SCOPE_BAD_URL": "URL 为空或格式不对，请给出完整地址",
    "SCOPE_BAD_SCHEME": "只允许 http/https",
    "SCOPE_USERINFO": "URL 含 user@host 形式，无法确认目标主机，请改写为规范地址",
    "SCOPE_BAD_HOST": "URL 缺少主机名",
    "SCOPE_DOUBLE_ENCODING": "路径含未解开的百分号编码，为避免绕过不做判定",
    "SCOPE_PATH_TRAVERSAL": "路径含 `..` 穿越，判定为越界",
    REASON_SCHEME_MISMATCH: "协议不在授权范围",
    REASON_HOST_MISMATCH: "主机不在授权范围",
    REASON_PORT_MISMATCH: "端口不在授权范围",
    REASON_PATH_MISMATCH: "路径前缀不在授权范围",
    REASON_METHOD_MISMATCH: "该方法未被授权（授权可能只允许只读方法）",
    REASON_OBJ_TYPE_MISMATCH: "对象类型不在授权范围",
    REASON_REVOKED: "授权已被撤销或未登记",
}


def _first_reason(reasons: list[str]) -> str:
    """多条规则都不命中时，取最有信息量的那条（顺序即优先级）。"""
    order = [
        REASON_SCHEME_MISMATCH,
        REASON_HOST_MISMATCH,
        REASON_PORT_MISMATCH,
        REASON_PATH_MISMATCH,
        REASON_METHOD_MISMATCH,
        REASON_OBJ_TYPE_MISMATCH,
    ]
    for code in order:
        if code in reasons:
            return code
    return REASON_NOT_REGISTERED
