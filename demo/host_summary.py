"""Fixed read-only projection of governance events. No tool execution interface."""
import datetime
import json
import os
import shlex
import threading
import time
from demo import audit

snapshot = {"online": False, "enabled": False, "reason": "未配置凭据"}
wake = threading.Event()

# Keep the raw result, IDs, inputs and credentials on the host.
PROJECTION = r'''
import sqlite3, json, hashlib, re
db=sqlite3.connect('file:data/conversations.db?mode=ro', uri=True, timeout=3)
db.execute("PRAGMA query_only=ON")
db.execute("BEGIN")
total,running,last=db.execute("SELECT count(*),coalesce(sum(status='running'),0),datetime(max(start_time)) FROM tool_executions").fetchone()
def fields(x,depth=0):
    if depth>5:return {}
    if isinstance(x,str):
        try:return fields(json.loads(x),depth+1)
        except ValueError:return {}
    if isinstance(x,dict):
        if 'verdict' in x or 'intact' in x:return x
        for k in ('content','text','result','data','structuredContent'):
            val=fields(x.get(k),depth+1)
            if val:return val
    if isinstance(x,list) and x:return fields(x[0],depth+1)
    return {}
kinds={'agl_guarded_http_request':'guard','agl_ledger_verify':'verify','agl_check':'check',
       'agl_reject':'reject','agl_revoke':'revoke','agl_confirm':'confirm'}
rows=[]
for key,name,state,ts,raw in db.execute("""SELECT id,tool_name,status,strftime('%s',start_time),substr(result,1,131072)
  FROM tool_executions WHERE instr(tool_name,'agl_')>0 ORDER BY rowid DESC LIMIT 100"""):
    kind=kinds.get(name[name.rfind('agl_'):])
    if not kind or not ts:continue
    data=fields(raw)
    ev=data.get('evidence_id')
    verdict=data.get('verdict')
    if kind=='verify' and type(data.get('intact')) is bool:
        verdict='intact' if data['intact'] else 'broken'
    rows.append([hashlib.sha256(str(key).encode()).hexdigest()[:16],kind,
        state if state in ('completed','failed','running','cancelled','blocked','orphaned') else 'unknown',
        int(ts),ev if re.fullmatch(r'EV-\d{1,16}',str(ev)) else None,
        verdict if verdict in ('allow','approve','deny','intact','broken') else None,
        data.get('executed') if type(data.get('executed')) is bool else None])
print(json.dumps([total,running,last,rows]))
'''
QUERY = "cd ~/CyberStrikeAI && python3 -c " + shlex.quote(PROJECTION)


def poll(password):
    import paramiko
    global snapshot
    while True:
        if not audit.enabled():
            snapshot = dict(enabled=False,online=False,reason="同步已暂停")
            wake.wait(30)
            wake.clear()
            continue
        try:
            with paramiko.SSHClient() as client:
                client.load_host_keys(os.path.expanduser("~/.ssh/known_hosts"))
                client.connect(os.environ["AGL_AUDIT_HOST"],username=os.environ["AGL_AUDIT_USER"],password=password,
                               timeout=6,auth_timeout=6,banner_timeout=6,
                               allow_agent=False,look_for_keys=False)
                while audit.enabled():
                    _, out, _ = client.exec_command(QUERY,timeout=8)
                    total,running,latest,rows=json.loads(out.read(65536))
                    last=datetime.datetime.fromisoformat(latest+"+00:00").astimezone() if latest else None
                    audit.save_sample("ok", total,running,latest,rows)
                    snapshot=dict(enabled=True,online=True,total=total,running=running,
                        latest=last.strftime("%m-%d %H:%M:%S") if last else "暂无",
                        sampled=int(time.time()),updated=datetime.datetime.now().strftime("%H:%M:%S"))
                    wake.wait(10)
                    wake.clear()
            continue
        except paramiko.AuthenticationException:
            error="认证失败，请检查启动凭据"
        except (ValueError, TypeError):
            error="审计数据读取失败，请核对宿主库结构"
        except (paramiko.SSHException,FileNotFoundError):
            error="SSH 不可用，请核对主机密钥和服务状态"
        except (OSError,EOFError):
            error="连接中断，请检查虚拟机和网络"
        snapshot=dict(enabled=True,online=False,reason=error)
        audit.save_sample(error)
        wake.wait(30)
        wake.clear()


def start():
    global snapshot
    password=os.environ.pop("AGL_READ_PASSWORD","")
    if password and os.getenv("AGL_AUDIT_HOST") and os.getenv("AGL_AUDIT_USER"):
        snapshot=dict(enabled=True,online=False,reason="正在连接")
        threading.Thread(target=poll,args=(password,),daemon=True).start()
