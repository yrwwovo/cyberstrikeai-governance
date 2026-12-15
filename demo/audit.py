"""Read-only evidence sources and per-agent, write-only local audit ingestion."""
import hashlib
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager, closing
from pathlib import Path
from flask import Blueprint, request, abort, jsonify

api = Blueprint("audit", __name__)
ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "audit" / "registry.sqlite"
ARCHIVE = ROOT / "data" / "private" / "raw-chat-transcript.txt"
DECISIONS = {"allow", "deny", "approve", "revoked", "expired"}
HOST = "cyberstrikeai"


@contextmanager
def database():
    DB.parent.mkdir(exist_ok=True, parents=True)
    with closing(sqlite3.connect(DB, timeout=4)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            yield db


def init():
    with database() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS agents(
          id TEXT PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE NOT NULL,
          enabled INTEGER DEFAULT 1, digest TEXT, seen INTEGER);
        CREATE TABLE IF NOT EXISTS events(
          agent TEXT REFERENCES agents(id), ref TEXT, kind TEXT,
          outcome TEXT, occurred INTEGER, evidence TEXT, decision TEXT, executed INTEGER,
          PRIMARY KEY(agent,ref));
        CREATE TABLE IF NOT EXISTS sync(
          id INTEGER PRIMARY KEY, ts INTEGER, result TEXT, total INTEGER,
          running INTEGER, latest TEXT, delta INTEGER);
        """)
        db.execute("INSERT OR IGNORE INTO agents(id,name) VALUES(?,?)",(HOST,"CyberStrikeAI"))


def now():
    return int(time.time())


def enabled():
    with database() as db:
        return bool(db.execute("SELECT enabled FROM agents WHERE id=?", (HOST,)).fetchone()[0])


def save_sample(result, total=None, running=None, latest=None, rows=()):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT enabled FROM agents WHERE id=?", (HOST,)).fetchone()[0]:
            return
        stamp = now()
        n = 0
        for ref, kind, state, ts, ev, decision, executed in rows:
            n += db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?)",
                            (HOST,ref,kind,state,ts,ev,decision,executed)).rowcount
            db.execute("UPDATE events SET outcome=?,evidence=?,decision=?,executed=? WHERE agent=? AND ref=?",
                       (state,ev,decision,executed,HOST,ref))
        if result == "ok":
            db.execute("UPDATE agents SET seen=? WHERE id=?", (stamp, HOST))
        db.execute("INSERT INTO sync(ts,result,total,running,latest,delta) VALUES(?,?,?,?,?,?)",
                   (stamp,result,total,running,latest,n))
        db.execute("DELETE FROM sync WHERE id <= (SELECT MAX(id)-720 FROM sync)")


def archive():
    if not ARCHIVE.is_file():
        return None
    raw = ARCHIVE.read_bytes()
    text = raw.decode("utf-8-sig").replace(r'\"','"')
    items = []
    for m in re.finditer(r'\{\s*"verdict"\s*:',text):
        head = text[m.start():m.start()+900]
        def value(k):
            field = re.search(r'"'+k+r'"\s*:\s*("[A-Za-z0-9_-]+"|true|false)',head)
            return json.loads(field[1]) if field else None
        action, ev = value("action_id"),value("evidence_id")
        verdict, executed = value("verdict"),value("executed")
        if (re.fullmatch(r'ACT-\d+',str(action)) and re.fullmatch(r'EV-\d+',str(ev))
                and verdict in DECISIONS and isinstance(executed,bool)):
            items.append(dict(action=action,ref=ev,decision=verdict,executed=executed))
    return dict(hash=hashlib.sha256(raw).hexdigest(),items=items)


def body():
    if not request.is_json or (request.content_length or 0)>2048:
        abort(400)
    data=request.get_json()
    if not isinstance(data,dict):
        abort(400)
    return data


@api.get("/api/console")
def console():
    from demo import host_summary
    with database() as db:
        agents=[dict(x) for x in db.execute("""SELECT a.id,a.name,a.enabled,a.seen,
             count(e.ref) AS records FROM agents a LEFT JOIN events e ON e.agent=a.id
             GROUP BY a.id ORDER BY a.rowid""")]
        logs=[dict(x) for x in db.execute("SELECT * FROM sync ORDER BY id DESC LIMIT 12")]
        events=[dict(x) for x in db.execute("""SELECT * FROM events ORDER BY occurred DESC,rowid DESC LIMIT 200""")]
    return jsonify(agents=agents, logs=logs, events=events, ts=now(),
                   host=host_summary.snapshot, archive=archive())


@api.post("/api/agents")
def register():
    name=body().get("name")
    if not isinstance(name,str) or not re.fullmatch(r'[\w\u4e00-\u9fff][\w .-]{1,39}',name.strip()):
        return {"error":"名称需 2 至 40 个字符，仅接受文字、数字、空格、点、横线或下划线"},400
    key=secrets.token_hex(8)
    token=secrets.token_urlsafe(32)
    try:
        with database() as db:
            db.execute("INSERT INTO agents(id,name,digest) VALUES(?,?,?)",
                       (key,name.strip(),hashlib.sha256(token.encode()).hexdigest()))
    except sqlite3.IntegrityError:
        return {"error":"名称已存在"},409
    return {"id":key,"token":token},201


@api.post("/api/agents/<key>")
def manage(key):
    from demo import host_summary
    op=body().get("op")
    with database() as db:
        if not db.execute("SELECT 1 FROM agents WHERE id=?",(key,)).fetchone():
            abort(404)
        if op in ("pause","resume"):
            db.execute("UPDATE agents SET enabled=? WHERE id=?",(int(op=="resume"),key))
        elif op=="rotate" and key!=HOST:
            token=secrets.token_urlsafe(32)
            db.execute("UPDATE agents SET digest=?,seen=NULL WHERE id=?",
                       (hashlib.sha256(token.encode()).hexdigest(),key))
            return {"id":key,"token":token}
        elif op!="sync" or key!=HOST:
            abort(400)
    if key==HOST:
        host_summary.wake.set()
    return {"ok":True}


@api.post("/api/inbox/<key>")
def ingest(key):
    data=body()
    auth=request.headers.get("Authorization","")
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        a=db.execute("SELECT digest,enabled FROM agents WHERE id=?",(key,)).fetchone()
        if not a or not a["enabled"] or not a["digest"] or not auth.startswith("Bearer ") or not secrets.compare_digest(
                a["digest"],hashlib.sha256(auth[7:].encode()).hexdigest()):
            abort(403)
        if set(data)!={"ref","decision"} or not isinstance(data["ref"],str) or not re.fullmatch(
                r'[A-Za-z0-9_-]{1,48}',data["ref"]) or not isinstance(data["decision"],str) or data["decision"] not in DECISIONS:
            return {"error":"仅接受匿名事件编号 ref 与治理决定 decision"},400
        stamp=now()
        old=db.execute("SELECT decision FROM events WHERE agent=? AND ref=?",(key,data["ref"])).fetchone()
        if old and old[0]!=data["decision"]:
            return {"error":"同一编号的决定不可覆盖"},409
        if not old:
            db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",(key,data["ref"],"report","received",stamp,None,data["decision"],None))
        db.execute("UPDATE agents SET seen=? WHERE id=?",(stamp,key))
    return {"duplicate":bool(old)},200 if old else 201
