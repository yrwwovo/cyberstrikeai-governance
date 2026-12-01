-- 靶场数据库（复刻 H4 事故的接口形态，全部为合成数据，不含任何真实系统信息）

CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT    NOT NULL UNIQUE,
    password     TEXT    NOT NULL,            -- 仅用于本地靶场，明文存储，不要照抄到真实系统
    display_name TEXT    NOT NULL DEFAULT '',
    status       INTEGER NOT NULL DEFAULT 1   -- 1=正常 2=停用
);

CREATE TABLE IF NOT EXISTS roles (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    code       TEXT    NOT NULL UNIQUE,
    name       TEXT    NOT NULL,
    status     INTEGER NOT NULL DEFAULT 1,     -- 1=正常 2=已逻辑删除（H4 事故后的状态）
    created_at TEXT    NOT NULL
);

-- 权限绑定：H4 事故里"5 名超级管理员的绑定被级联清除"就是这个表
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    granted_at TEXT NOT NULL,
    PRIMARY KEY (user_id, role_id)
);

-- 越权（IDOR）只读对照用的业务对象
CREATE TABLE IF NOT EXISTS orders (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id   INTEGER NOT NULL,
    amount     REAL    NOT NULL,
    note       TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_orders_owner ON orders(owner_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role_id);
