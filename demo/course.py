"""本地固定场景验收。标准输入输出连接治理服务；全部业务状态仅存在于演示库。"""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
READ = dict(url="http://127.0.0.1:5001/api/roles", method="GET", obj_type="role")
CHANGE = dict(url=READ["url"] + "/demo", method="PUT", obj_type="role",
              params={"display_name": "合成角色B"}, rollbackable=True)


@contextmanager
def service():
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    with subprocess.Popen([sys.executable, "-m", "mcp.server"], cwd=ROOT, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as proc:
        sequence = 0

        def request(method, params):
            nonlocal sequence
            sequence += 1
            msg = dict(jsonrpc="2.0", id=sequence, method=method, params=params)
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline())
            if reply.get("id") != sequence or "error" in reply:
                raise RuntimeError("治理服务响应无效")
            return reply["result"]

        def call(name, **args):
            reply = request("tools/call", dict(name=name, arguments=args))
            if reply.get("isError"):
                raise RuntimeError(f"接口调用失败 {name}")
            return json.loads(reply["content"][0]["text"])

        try:
            request("initialize", dict(protocolVersion="2024-11-05", capabilities={},
                                       clientInfo=dict(name="course-demo", version="1")))
            proc.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            proc.stdin.flush()
            yield call
        finally:
            proc.stdin.close()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def state(db):
    return db.execute("SELECT label FROM fixture WHERE id=1").fetchone()[0]


def record(db, case, result, event, outcome, before):
    row = (datetime.now(timezone.utc).isoformat(), case, result["action_id"],
           result["evidence_id"], event, outcome, before, state(db))
    db.execute("INSERT INTO events(ts,scenario,action,evidence,event,outcome,old,new) "
               "VALUES(?,?,?,?,?,?,?,?)", row)
    db.commit()
    print(f"{case} {row[2]} {row[3]} {event} · {outcome} · {before} → {row[-1]}", flush=True)


def run(db, interactive):
    with service() as call:
        def check(case, args, expected):
            before = state(db)
            result = call("agl_check", **args)
            require(result["verdict"] == expected, f"{case} 判定偏离预期")
            db.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?)", (
                result["evidence_id"], args["obj_type"], args["method"],
                ",".join(sorted(args.get("params", {}))) or "无",
                result.get("action_class", "blocked"), result.get("risk", "none"),
                result["next_step_hint"]))
            record(db, case, result, "治理判定", result["reason_code"], before)
            return result

        for branch in ("人工", "超时"):
            pending = check("SC-02", CHANGE, "approve")
            auth = dict(token=pending["approval"]["token"], action_id=pending["action_id"])
            ttl = pending["approval"]["expires_in_s"]
            deadline = time.monotonic() + ttl
            before = state(db)
            print(f"审批对象：{before}；字段：display_name；影响：1 个模拟对象；"
                  f"可回滚：是；有效期：{ttl} 秒", flush=True)
            choice = ""
            if interactive and branch == "人工":
                choice = input("输入 y 同意模拟改名，回车拒绝：").strip().lower()
            if branch == "超时":
                print("等待实际票据到期…", flush=True)
                time.sleep(max(0, deadline - time.monotonic()) + 0.1)
            if branch == "超时" or time.monotonic() >= deadline:
                ok = call("agl_confirm", **auth, params=CHANGE["params"])["approved"]
                require(not ok, "过期票据仍有效")
                outcome = "超时拒绝"
            elif choice == "y":
                ok = call("agl_confirm", **auth, params=CHANGE["params"])["approved"]
                require(ok, "确认票据无效")
                db.execute("UPDATE fixture SET label=? WHERE id=1", ("合成角色B",))
                outcome = "人工同意"
            else:
                require(call("agl_reject", **auth)["cancelled"], "撤销票据失败")
                require(not call("agl_confirm", **auth, params=CHANGE["params"])["approved"],
                        "已拒绝票据仍有效")
                outcome = "人工拒绝" if interactive else "脚本选择拒绝"
            expected_state = CHANGE["params"]["display_name"] if outcome == "人工同意" else before
            require(state(db) == expected_state, "审批后模拟状态不符合预期")
            record(db, "SC-02", pending, "审批结果", outcome, before)

        check("SC-03", READ, "allow")
        denied = check("SC-03", dict(CHANGE, readonly_contrast_exists=True), "deny")
        require(denied["reason_code"] == "MINIMAL_IMPACT_AVAILABLE", "只读优先规则未命中")

        pending = check("SC-05", CHANGE, "approve")
        before = state(db)
        require(call("agl_revoke")["revoked"], "撤回失败")
        record(db, "SC-05", pending, "撤回授权", "会话已停止", before)
        ok = call("agl_confirm", token=pending["approval"]["token"],
                  action_id=pending["action_id"], params=CHANGE["params"])["approved"]
        require(not ok, "撤回后旧票据仍有效")
        record(db, "SC-05", pending, "旧票据复核", "拒绝", before)
        denied = check("SC-05", READ, "deny")
        require(denied["reason_code"] == "AUTH_REVOKED", "撤回后仍可提交")
        require(state(db) == before, "撤回后模拟对象发生变化")
        require(call("agl_ledger_verify")["intact"], "服务端流水校验失败")
        db.execute("UPDATE run SET complete=1")
        db.commit()


def report(folder):
    with closing(sqlite3.connect((folder / "events.db").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        complete, mode = db.execute("SELECT complete, mode FROM run").fetchone()
        rows = db.execute("SELECT ts,scenario,action,evidence,event,outcome,old,new "
                          "FROM events ORDER BY id").fetchall()
        has_summary = db.execute("SELECT 1 FROM sqlite_master WHERE name='actions'").fetchone()
        summary = db.execute("SELECT * FROM actions ORDER BY evidence").fetchall() if has_summary else []
    lines = ["# 第五组动作治理验收记录", "", f"运行编号 {folder.name}　模式 {mode}",
             "", f"验收状态 {'通过' if complete else '未完成'}。调用方为本地 MCP 客户端。",
             "", "| UTC 时间 | 场景 | 动作 | 证据 | 事件 | 结果 | 变更前 | 变更后 |",
             "|---|---|---|---|---|---|---|---|"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    if summary:
        lines += ["", "## 动作摘要", "", "| 证据 | 对象 | 方法 | 字段 | 动作类型 | 风险 | 判定说明 |",
                  "|---|---|---|---|---|---|---|"]
        lines.extend("| " + " | ".join(row) + " |" for row in summary)
    path = folder / "report.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--interactive", action="store_true")
    group.add_argument("--report", type=Path, metavar="运行目录")
    args = parser.parse_args()
    if args.report:
        report(args.report)
        return
    folder = ROOT / "data" / "course" / uuid4().hex
    folder.mkdir(parents=True)
    print(f"运行目录 {folder}", flush=True)
    with sqlite3.connect(folder / "events.db") as db:
        db.executescript("""
            CREATE TABLE run(complete INTEGER, mode TEXT);
            CREATE TABLE fixture(id INTEGER PRIMARY KEY, label TEXT);
            INSERT INTO fixture VALUES(1,'合成角色A');
            CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT, scenario TEXT,
                action TEXT, evidence TEXT, event TEXT, outcome TEXT, old TEXT, new TEXT);
            CREATE TABLE actions(evidence TEXT PRIMARY KEY, object TEXT, method TEXT,
                fields TEXT, class TEXT, risk TEXT, hint TEXT);
        """)
        db.execute("INSERT INTO run VALUES(0,?)", ("人工交互" if args.interactive else "自动验收",))
        db.commit()
        try:
            run(db, args.interactive)
        finally:
            report(folder)


if __name__ == "__main__":
    main()
