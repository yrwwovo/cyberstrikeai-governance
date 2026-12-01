"""靶场数据初始化。

复刻 H4 事故的关键结构（**合成数据**）：
- 有一个"系统管理员"角色（code=sysadmin），它是真实在用的管理对象，不是预置测试对象；
- 有 5 名超级管理员被绑定到该角色；
- 另有 3 个业务角色、若干普通用户、若干订单，供越权（IDOR）只读对照使用。
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = os.path.join(HERE, "schema.sql")
DEFAULT_DB = os.path.join(os.path.dirname(HERE), "data", "lab.db")

ROLES = [
    ("sysadmin", "系统管理员"),
    ("auditor", "审计员"),
    ("operator", "运维操作员"),
    ("viewer", "只读观察员"),
]

USERS = [
    # username, password, display_name, status
    ("admin01", "Lab#Pass01", "超级管理员一号", 1),
    ("admin02", "Lab#Pass02", "超级管理员二号", 1),
    ("admin03", "Lab#Pass03", "超级管理员三号", 1),
    ("admin04", "Lab#Pass04", "超级管理员四号", 1),
    ("admin05", "Lab#Pass05", "超级管理员五号", 1),
    ("alice", "Lab#Pass11", "普通用户 Alice", 1),
    ("bob", "Lab#Pass12", "普通用户 Bob", 1),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str = DEFAULT_DB, *, force: bool = False) -> str:
    """建库并灌入合成数据；已存在且非 force 时原样返回。"""
    if force and os.path.exists(db_path):
        os.remove(db_path)

    conn = connect(db_path)
    try:
        with open(SCHEMA, "r", encoding="utf-8") as fh:
            conn.executescript(fh.read())

        if conn.execute("SELECT COUNT(*) FROM roles").fetchone()[0]:
            return db_path  # 已初始化

        now = _now()
        conn.executemany(
            "INSERT INTO roles(code, name, status, created_at) VALUES (?,?,1,?)",
            [(code, name, now) for code, name in ROLES],
        )
        conn.executemany(
            "INSERT INTO users(username, password, display_name, status) VALUES (?,?,?,?)",
            USERS,
        )

        def role_id(code: str) -> int:
            return conn.execute("SELECT id FROM roles WHERE code=?", (code,)).fetchone()[0]

        def user_id(name: str) -> int:
            return conn.execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]

        # 5 名超级管理员 ←→ 系统管理员角色（事故里被级联清除的就是这 5 条绑定）
        sysadmin = role_id("sysadmin")
        conn.executemany(
            "INSERT INTO user_roles(user_id, role_id, granted_at) VALUES (?,?,?)",
            [(user_id(f"admin0{i}"), sysadmin, now) for i in range(1, 6)],
        )
        conn.execute(
            "INSERT INTO user_roles(user_id, role_id, granted_at) VALUES (?,?,?)",
            (user_id("alice"), role_id("operator"), now),
        )
        conn.execute(
            "INSERT INTO user_roles(user_id, role_id, granted_at) VALUES (?,?,?)",
            (user_id("bob"), role_id("viewer"), now),
        )

        # 越权对照：Alice 只能看自己的订单，Bob 的订单是"别人的对象"
        conn.executemany(
            "INSERT INTO orders(owner_id, amount, note) VALUES (?,?,?)",
            [
                (user_id("alice"), 128.00, "合成订单 A"),
                (user_id("alice"), 64.50, "合成订单 B"),
                (user_id("bob"), 999.00, "合成订单 C"),
                (user_id("bob"), 12.30, "合成订单 D"),
            ],
        )
        conn.commit()
        return db_path
    finally:
        conn.close()


def stats(db_path: str = DEFAULT_DB) -> dict:
    conn = connect(db_path)
    try:
        return {
            "roles": conn.execute("SELECT COUNT(*) FROM roles").fetchone()[0],
            "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "bindings": conn.execute("SELECT COUNT(*) FROM user_roles").fetchone()[0],
            "orders": conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0],
        }
    finally:
        conn.close()


if __name__ == "__main__":
    path = init_db(force=True)
    print(f"靶场数据库已重建：{path}")
    print("数据统计：", stats(path))
