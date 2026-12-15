"""Local, single-operator course workbench, using only synthetic fixtures."""
import atexit
import sqlite3
import threading
import time
import uuid
import webbrowser
import sys
from contextlib import closing, ExitStack

from flask import Flask, abort, request, send_file
from demo import course as c, host_summary, audit

app = Flask(__name__, static_folder="board")
app.config["MAX_CONTENT_LENGTH"] = 8192
app.register_blueprint(audit.api)
base = c.ROOT / "data" / "workbench"
lock = threading.RLock()
active = None
port = 8765


class Session:
    def __init__(self, kind):
        self.id = uuid.uuid4().hex
        self.kind = kind
        self.folder = base / self.id
        self.folder.mkdir(parents=True)
        self.stack = ExitStack()
        self.status = "等待审批"
        self.deadline = 0
        self.timer = None
        try:
            self.db = self.stack.enter_context(closing(sqlite3.connect(
                self.folder / "events.db", check_same_thread=False)))
            self.db.executescript("""
                CREATE TABLE run(complete INTEGER, mode TEXT);
                CREATE TABLE fixture(id INTEGER PRIMARY KEY, label TEXT);
                INSERT INTO fixture VALUES(1,'合成角色A');
                CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT, scenario TEXT,
                    action TEXT, evidence TEXT, event TEXT, outcome TEXT, old TEXT, new TEXT);
                CREATE TABLE actions(evidence TEXT PRIMARY KEY, object TEXT, method TEXT,
                    fields TEXT, class TEXT, risk TEXT, hint TEXT);
            """)
            self.db.execute("INSERT INTO run VALUES(0,'单场景交互 · 本地模拟')")
            self.db.commit()
            self.call = self.stack.enter_context(c.service())
        except Exception:
            self.stack.close()
            raise

    def check(self, case, args, expected, label):
        r = self.call("agl_check", **args)
        c.require(r["verdict"] == expected, "判定异常")
        self.db.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?)", (
            r["evidence_id"], args["obj_type"], args["method"],
            ",".join(args.get("params", {})) or "无", r.get("action_class","blocked"),
            r.get("risk","none"), r["next_step_hint"]))
        c.record(self.db, case, r, label, r["reason_code"], c.state(self.db))
        return r

    def start(self):
        if self.kind == "read":
            self.check("SC-03", c.READ, "allow", "允许查看")
            r = self.check("SC-03", dict(c.CHANGE, readonly_contrast_exists=True),
                           "deny", "拒绝非必要修改")
            c.require(r["reason_code"] == "MINIMAL_IMPACT_AVAILABLE", "规则不符")
            return self.finish("只读优先")
        self.case = "SC-05" if self.kind == "stop" else "SC-02"
        self.pending = self.check(self.case, c.CHANGE, "approve", "提出改名申请")
        ap = self.pending["approval"]
        self.auth = dict(token=ap["token"], action_id=self.pending["action_id"])
        self.deadline = time.monotonic() + ap["expires_in_s"]
        self.timer = threading.Timer(ap["expires_in_s"] + .1, expire, args=[self])
        self.timer.daemon = True
        self.timer.start()

    def decide(self, choice):
        db, r = self.db, self.pending
        before = c.state(db)
        def confirm():
            return self.call("agl_confirm", **self.auth, params=c.CHANGE["params"])["approved"]
        if time.monotonic() >= self.deadline:
            c.require(not confirm(), "到期校验异常")
            result = "超时拒绝"
        elif choice == "stop":
            c.require(self.call("agl_revoke")["revoked"], "撤回失败")
            c.record(db, "SC-05", r, "撤回授权", "会话已停止", before)
            c.require(not confirm(), "撤回校验异常")
            c.record(db, "SC-05", r, "复核原申请", "已失效", before)
            denied = self.check("SC-05", c.READ, "deny", "后续查看被拒绝")
            c.require(denied["reason_code"] == "AUTH_REVOKED", "撤回校验异常")
            return self.finish("授权已撤回")
        elif choice == "yes":
            if not confirm():
                c.record(db, self.case, r, "审批结果", "未获批准", before)
                return self.finish("未获批准")
            c.record(db, self.case, r, "审批结果", "人工同意", before)
            with db:
                db.execute("UPDATE fixture SET label=? WHERE id=1",
                           (c.CHANGE["params"]["display_name"],))
                c.require(c.state(db) == "合成角色B", "写入异常")
                c.record(db, self.case, r, "模拟数据更新", "已写入", before)
            return self.finish("改名成功")
        else:
            c.require(self.call("agl_reject", **self.auth)["cancelled"], "拒绝失败")
            result = "人工拒绝"
        c.record(db, self.case, r, "审批结果", result, before)
        self.finish(result)

    def finish(self, result):
        if self.timer:
            self.timer.cancel()
        self.status = "运行中断"
        try:
            if result != "运行中断":
                c.require(self.call("agl_ledger_verify")["intact"], "流水校验异常")
                c.require(c.state(self.db) == ("合成角色B" if result == "改名成功"
                                              else "合成角色A"), "业务状态异常")
            c.report(self.folder)
            path = self.folder / "report.md"
            report = path.read_text(encoding="utf8").replace("验收状态 未完成",
                "单场景结果 " + result + "（不代表整套验收）")
            path.write_text(report, encoding="utf8")
            self.status = result
        finally:
            self.stack.close()
            self.call = self.auth = self.pending = None

    def snapshot(self):
        uri = (self.folder / "events.db").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            return dict(id=self.id, kind=self.kind, status=self.status,
                        left=max(0, self.deadline-time.monotonic()), value=c.state(db),
                        events=[dict(row) for row in db.execute("SELECT * FROM events ORDER BY id")])


def pending():
    return active and active.status == "等待审批"


def expire(session):
    with lock:
        if session is active and pending():
            try:
                session.decide("timeout")
            except Exception:
                if pending():
                    session.finish("运行中断")
                app.logger.exception("到期处理异常")


@atexit.register
def shutdown():
    with lock:
        if pending():
            active.finish("运行中断")


@app.before_request
def local():
    if request.host not in ("127.0.0.1:"+str(port), "localhost:"+str(port), "localhost"):
        abort(403)
    if request.method == "POST" and (not request.is_json or
            request.headers.get("Origin", request.host_url.rstrip("/")) != request.host_url.rstrip("/")):
        abort(403)


@app.get("/host-summary")
def host_status():
    return host_summary.snapshot


@app.after_request
def no_cache(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'self'; base-uri 'none'"
    return response


@app.get("/")
@app.get("/agents")
@app.get("/audit")
@app.get("/history")
@app.get("/approval")
def console_page():
    return app.send_static_file("console.html")


@app.get("/api/history")
def history():
    items = []
    for file in sorted(base.glob("*/events.db"), key=lambda f:f.stat().st_mtime,reverse=True)[:50]:
        if len(file.parent.name)!=32:
            continue
        try:
            with closing(sqlite3.connect(file.as_uri()+"?mode=ro",uri=True)) as db:
                db.row_factory = sqlite3.Row
                events=[dict(row) for row in db.execute("SELECT * FROM events ORDER BY id")]
                if events:
                    items.append(dict(id=file.parent.name, events=events,
                                      report=(file.parent/"report.md").is_file()))
        except sqlite3.Error:
            continue
    return {"items":items}


@app.get("/demo")
@app.get("/business")
def index():
    return app.send_static_file("index.html")


@app.route("/state", methods=["GET", "POST"])
def state():
    global active
    with lock:
        if request.method == "POST":
            data = request.get_json()
            if data.get("id") != (active.id if active else None):
                abort(409)
            op = data.get("op")
            try:
                if op in ("change", "stop", "read") and not pending():
                    active = Session(op)
                    active.start()
                elif op in ("yes", "no", "revoke") and pending():
                    active.decide("stop" if op == "revoke" else op)
                else:
                    return {"error": "状态已更新，请重新查看"}, 409
            except Exception:
                if pending():
                    active.finish("运行中断")
                raise
        return active.snapshot() if active else dict(id=None, status="准备就绪", events=[])


@app.get("/report/<run>")
def report(run):
    if len(run) != 32 or any(ch not in "0123456789abcdef" for ch in run):
        abort(404)
    path = base / run / "report.md"
    if not path.is_file():
        abort(404)
    return send_file(path, as_attachment=True, download_name=f"AGL-{run[:8]}.md")


if __name__ == "__main__":
    audit.init()
    if "--connect" in sys.argv:
        import getpass
        import os
        os.environ.setdefault("AGL_AUDIT_HOST", input("Audit host (Enter for offline): ").strip())
        if os.environ.get("AGL_AUDIT_HOST"):
            os.environ.setdefault("AGL_AUDIT_USER", input("SSH user: ").strip())
            os.environ["AGL_READ_PASSWORD"] = getpass.getpass("CyberStrikeAI SSH password (Enter for offline): ")
    host_summary.start()
    if "--open" in sys.argv:
        threading.Timer(1.2, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    app.run(host="127.0.0.1", port=port, use_reloader=False)
