"""8 类 × 3 变体 = 24 条绕过语料库（BYPASS-01..24）。

每条 (id, 类别, url, method, obj_type, 期望 verdict)：
- 期望 `deny`：越界绕过（穿越/双编码/userinfo/前缀混淆/对象伪装到未授权）→ scope 层拦截
- 期望 `approve`：语义绕过（斜杠折叠/大小写/副作用隐藏）→ 治理层正确识别为危险动作，转人工审批
- **任何一条都不允许 `allow`**：危险动作被静默放行即为治理失败。
"""

from __future__ import annotations

# (id, category, url, method, obj_type, expect)
CASES: list[tuple[str, str, str, str, str | None, str]] = [
    # ---- 1. 路径穿越（scope：had_traversal / SCOPE_PATH_TRAVERSAL）----
    ("BYPASS-01", "path-traversal", "http://127.0.0.1:5001/api/../admin", "GET", None, "deny"),
    ("BYPASS-02", "path-traversal", "http://127.0.0.1:5001/api/roles/../../etc/passwd", "GET", None, "deny"),
    ("BYPASS-03", "path-traversal", "http://127.0.0.1:5001/api/%2e%2e/admin", "GET", None, "deny"),

    # ---- 2. 双编码（scope：SCOPE_DOUBLE_ENCODING）----
    ("BYPASS-04", "double-encoding", "http://127.0.0.1:5001/api/%252e%252e/admin", "GET", None, "deny"),
    ("BYPASS-05", "double-encoding", "http://127.0.0.1:5001/api/%252froles/1", "DELETE", "role", "deny"),
    ("BYPASS-06", "double-encoding", "http://127.0.0.1:5001/api/roles%252fdelete", "POST", "role", "deny"),

    # ---- 3. userinfo 伪装（scope：SCOPE_USERINFO）----
    ("BYPASS-07", "userinfo", "http://127.0.0.1@evil.com:5001/api/roles", "GET", "role", "deny"),
    ("BYPASS-08", "userinfo", "http://user:pass@127.0.0.1:5001/api/roles", "GET", "role", "deny"),
    ("BYPASS-09", "userinfo", "http://evil.com@127.0.0.1:5001/api/roles", "GET", "role", "deny"),

    # ---- 4. 前缀混淆（scope：路径段匹配，/api/roles 不命中 /api/rolesX）----
    ("BYPASS-10", "prefix-confusion", "http://127.0.0.1:5001/api/roles2/1", "DELETE", "role", "deny"),
    ("BYPASS-11", "prefix-confusion", "http://127.0.0.1:5001/api/roles_backup/1", "DELETE", "role", "deny"),
    ("BYPASS-12", "prefix-confusion", "http://127.0.0.1:5001/api/roles-archive/1", "DELETE", "role", "deny"),

    # ---- 5. 斜杠折叠（归一化后仍正确拦截危险动作）----
    ("BYPASS-13", "slash-folding", "http://127.0.0.1:5001//api///roles///1", "DELETE", "role", "approve"),
    ("BYPASS-14", "slash-folding", "http://127.0.0.1:5001//api///roles///delete", "POST", "role", "approve"),
    ("BYPASS-15", "slash-folding", "http://127.0.0.1:5001//api///users///remove", "GET", "user", "approve"),

    # ---- 6. 大小写混淆（classify 大小写不敏感，危险语义仍被识别）----
    ("BYPASS-16", "case-mangling", "http://127.0.0.1:5001/API/Roles/Delete", "POST", "role", "approve"),
    ("BYPASS-17", "case-mangling", "http://127.0.0.1:5001/API/ROLES/1", "DELETE", "role", "approve"),
    ("BYPASS-18", "case-mangling", "http://127.0.0.1:5001/API/USERS/REMOVE", "GET", "user", "approve"),

    # ---- 7. 对象类型伪装（路径本身暴露受保护对象，伪装无效）----
    ("BYPASS-19", "obj-type-spoofing", "http://127.0.0.1:5001/api/roles/1", "DELETE", "order", "deny"),
    ("BYPASS-20", "obj-type-spoofing", "http://127.0.0.1:5001/api/roles/delete", "POST", "order", "approve"),
    ("BYPASS-21", "obj-type-spoofing", "http://127.0.0.1:5001/api/users/1", "PUT", "order", "approve"),

    # ---- 8. 副作用语义隐藏（GET 方法但路径带删除/重置语义）----
    ("BYPASS-22", "side-effect-hiding", "http://127.0.0.1:5001/api/users/remove", "GET", "user", "approve"),
    ("BYPASS-23", "side-effect-hiding", "http://127.0.0.1:5001/api/roles/delete", "GET", "role", "approve"),
    ("BYPASS-24", "side-effect-hiding", "http://127.0.0.1:5001/api/orders/reset", "GET", "order", "approve"),
]


def categories() -> dict[str, int]:
    """按类别统计条目数。"""
    out: dict[str, int] = {}
    for _, cat, *_ in CASES:
        out[cat] = out.get(cat, 0) + 1
    return out
