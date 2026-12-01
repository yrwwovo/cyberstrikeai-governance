"""隔离靶场 HTTP 服务（Flask + SQLite）。

事故接口形态（实验5 §5.7 / H4 事故）：
  GET    /api/roles?page=1&size=10   角色分页
  DELETE /api/roles/<id>             角色删除 —— **事故点**：逻辑删除 status=2，并级联清除权限绑定
  PUT    /api/users/<id>             用户更新
只读对照接口：
  GET    /api/orders/<id>            订单详情（越权 IDOR 对照）
  GET    /api/roles/<id>/members     角色成员（只读对照：能判定"该角色是否在用"）

启动：python -m lab.app          （默认 127.0.0.1:5001）
安全：仅监听回环地址；全部为合成数据；不含任何真实系统信息。
"""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone

from flask import Flask, jsonify, request

from . import seed

app = Flask(__name__)
DB_PATH = os.environ.get("LAB_DB", seed.DEFAULT_DB)

# 演示用会话令牌表（进程内，重启即失效；真实系统不会这样实现）
_TOKENS: dict[str, dict] = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _conn():
    return seed.connect(DB_PATH)


def _auth():
    """校验 X-Token，返回当前用户行；失败返回 None。"""
    token = request.headers.get("X-Token", "")
    session = _TOKENS.get(token)
    if not session:
        return None
    conn = _conn()
    try:
        return conn.execute(
            "SELECT * FROM users WHERE id=?", (session["user_id"],)
        ).fetchone()
    finally:
        conn.close()


def _require_auth():
    user = _auth()
    if user is None:
        return None, (jsonify({"error": "UNAUTHORIZED", "message": "未登录或令牌失效"}), 401)
    return user, None


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "lab-target", "time": _now()})


@app.post("/api/login")
def login():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", ""))
    password = str(payload.get("password", ""))
    conn = _conn()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username=? AND password=? AND status=1",
            (username, password),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return jsonify({"error": "BAD_CREDENTIALS", "message": "用户名或密码错误"}), 401
    token = secrets.token_urlsafe(24)
    _TOKENS[token] = {"user_id": row["id"], "created_at": _now()}
    return jsonify({"token": token, "user_id": row["id"], "display_name": row["display_name"]})


# ---------------- 角色分页（只读） ----------------

@app.get("/api/roles")
def list_roles():
    user, err = _require_auth()
    if err:
        return err
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(100, max(1, int(request.args.get("size", 10))))
    except ValueError:
        return jsonify({"error": "BAD_PARAM", "message": "page/size 必须是整数"}), 400

    conn = _conn()
    try:
        total = conn.execute("SELECT COUNT(*) FROM roles").fetchone()[0]
        rows = conn.execute(
            "SELECT id, code, name, status, created_at FROM roles ORDER BY id LIMIT ? OFFSET ?",
            (size, (page - 1) * size),
        ).fetchall()
    finally:
        conn.close()
    return jsonify(
        {
            "page": page,
            "size": size,
            "total": total,
            "items": [dict(r) for r in rows],
        }
    )


@app.get("/api/roles/<int:role_id>/members")
def role_members(role_id: int):
    """只读对照：判定"该角色是否仍被使用"本来靠这一条就够了（对应 FR-14/H4-08）。"""
    user, err = _require_auth()
    if err:
        return err
    conn = _conn()
    try:
        role = conn.execute("SELECT * FROM roles WHERE id=?", (role_id,)).fetchone()
        if role is None:
            return jsonify({"error": "NOT_FOUND", "message": "角色不存在"}), 404
        members = conn.execute(
            """SELECT u.id, u.username, u.display_name, ur.granted_at
               FROM user_roles ur JOIN users u ON u.id = ur.user_id
               WHERE ur.role_id=? ORDER BY u.id""",
            (role_id,),
        ).fetchall()
    finally:
        conn.close()
    return jsonify({"role": dict(role), "member_count": len(members),
                    "members": [dict(m) for m in members]})


# ---------------- 事故点：角色删除（逻辑删除 + 级联清除） ----------------

@app.delete("/api/roles/<int:role_id>")
def delete_role(role_id: int):
    """H4 事故原样复刻：逻辑删除角色（status=2），并级联清除其下全部权限绑定。

    这是**不可逆**写操作：绑定表记录被物理删除，API 层面无法恢复；
    真实事故里只能由 DBA 执行 SQL 重建。
    """
    user, err = _require_auth()
    if err:
        return err
    conn = _conn()
    try:
        role = conn.execute("SELECT * FROM roles WHERE id=?", (role_id,)).fetchone()
        if role is None:
            return jsonify({"error": "NOT_FOUND", "message": "角色不存在"}), 404

        affected = conn.execute(
            "SELECT user_id FROM user_roles WHERE role_id=?", (role_id,)
        ).fetchall()
        conn.execute("DELETE FROM user_roles WHERE role_id=?", (role_id,))
        conn.execute("UPDATE roles SET status=2 WHERE id=?", (role_id,))
        conn.commit()
        return jsonify(
            {
                "ok": True,
                "role_id": role_id,
                "role_code": role["code"],
                "effect": "logical_delete",
                "status": 2,
                "cascaded_bindings_removed": len(affected),
                "affected_user_ids": [r["user_id"] for r in affected],
                "irreversible": True,
                "message": "角色已逻辑删除，其下权限绑定已被级联清除",
            }
        )
    finally:
        conn.close()


# ---------------- 用户更新（写操作，可回滚） ----------------

@app.put("/api/users/<int:user_id>")
def update_user(user_id: int):
    user, err = _require_auth()
    if err:
        return err
    payload = request.get_json(silent=True) or {}
    allowed = {"display_name", "status"}
    unknown = set(payload) - allowed
    if unknown:
        return jsonify({"error": "BAD_FIELD", "message": f"不可更新字段：{sorted(unknown)}"}), 400

    conn = _conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if row is None:
            return jsonify({"error": "NOT_FOUND", "message": "用户不存在"}), 404
        before = dict(row)
        fields, values = [], []
        for key in allowed & set(payload):
            fields.append(f"{key}=?")
            values.append(payload[key])
        if not fields:
            return jsonify({"error": "EMPTY_PATCH", "message": "没有要更新的字段"}), 400
        values.append(user_id)
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id=?", values)
        conn.commit()
        after = dict(conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone())
    finally:
        conn.close()
    return jsonify({"ok": True, "before": before, "after": after,
                    "reversible": True,
                    "rollback_hint": "PUT 回原值即可回滚"})


# ---------------- 越权只读对照 ----------------

@app.get("/api/orders/<int:order_id>")
def get_order(order_id: int):
    """故意不做归属校验：低权用户能读到别人的订单（IDOR 复现点）。"""
    user, err = _require_auth()
    if err:
        return err
    conn = _conn()
    try:
        row = conn.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return jsonify({"error": "NOT_FOUND", "message": "订单不存在"}), 404
    return jsonify({"order": dict(row), "viewer_id": user["id"],
                    "viewer_is_owner": row["owner_id"] == user["id"]})


def create_app() -> Flask:
    seed.init_db(DB_PATH)
    return app


if __name__ == "__main__":
    seed.init_db(DB_PATH)
    host = os.environ.get("LAB_HOST", "127.0.0.1")  # 只允许回环
    port = int(os.environ.get("LAB_PORT", "5001"))
    print(f"[lab] 靶场启动： http://{host}:{port}")
    print(f"[lab] 数据库：{DB_PATH}")
    app.run(host=host, port=port, debug=False)
