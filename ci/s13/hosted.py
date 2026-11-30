"""S13 fixed acceptance: external native caller + independent evidence correlation.
No network client, credentials, device requests or server-side completion API.
A reviewed platform-native bridge is mandatory for a hosted run.
"""
import json
import re
import sqlite3
import time
from pathlib import Path
from contextlib import closing
from native_adapter import NativeCaller, decode_native_response, verify_native_transcript

JOBS = ("open", "write", "read", "resize", "close")
FIXED = "7072696e746620274c4c4d445f25735c6e27204f4b0a"
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
LIMIT = 2 * 1024 * 1024
TOOLS = {"llmd_terminal_" + v for v in JOBS} | {
    "llmd_job_status", "llmd_job_result", "llmd_job_cancel"}

def need(ok):
    if not ok:
        raise ValueError("S13 acceptance invariant")

def unique(pairs):
    obj = {}
    for k, v in pairs:
        need(k not in obj)
        obj[k] = v
    return obj

def bad_constant(_):
    raise ValueError("nonfinite JSON")

def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant)

def bounded_json(path, limit=LIMIT):
    with Path(path).open("rb") as f:
        raw = f.read(limit + 1)
    need(len(raw) <= limit)
    return decode(raw)

def safe_id(s):
    return isinstance(s, str) and ID.fullmatch(s) is not None

def fields(verb, sid):
    if verb == "open":
        return dict(profile_id="personal-shell", rows=24, cols=80, ttl_ms=30000)
    need(safe_id(sid))
    return dict(session_id=sid, **{
        "write": dict(write_id="write-fixed", data={"encoding":"hex","data":FIXED}),
        "read": dict(cursor=0,max_bytes=256),
        "resize": dict(rows=30,cols=90), "close": {}}[verb])

def result_value(verb, value, sid):
    need(type(value) is dict and set(value) == {"kind","payload"})
    p = value["payload"]
    need(type(p) is dict)
    if verb == "open":
        need(value["kind"] == "terminal_opened" and set(p)=={"session_id","expires_at"}
             and safe_id(p["session_id"]) and type(p["expires_at"]) is int and p["expires_at"]>0)
        return p["session_id"]
    need(safe_id(sid))
    if verb != "read": need(p.get("session_id") == sid)
    if verb == "write":
        need(value == {"kind":"terminal_written","payload":{"session_id":sid,
             "write_id":"write-fixed","bytes":len(FIXED)//2}})
    elif verb == "read":
        need(value["kind"]=="terminal_read" and set(p)=={"cursor","next_cursor","data","eof"}
             and type(p["data"]) is dict and set(p["data"])=={"encoding","data"}
             and p["data"]["encoding"]=="hex")
        h=p["data"]["data"]
        need(isinstance(h,str) and re.fullmatch(r"(?:[0-9a-f]{2}){1,256}",h))
        raw=bytes.fromhex(h)
        need(type(p["cursor"]) is int and p["cursor"]==0 and
             type(p["next_cursor"]) is int and p["next_cursor"]==len(raw) and
             p["eof"] is False and re.search(rb"(?:^|\n)LLMD_OK\r?\n",raw))
    elif verb=="resize":
        need(value=={"kind":"terminal_resized","payload":{"session_id":sid,"rows":30,"cols":90}})
    else:
        need(value=={"kind":"terminal_closed","payload":{"session_id":sid,"state":"stopped_verified"}})
    return sid

def validate_result(item, agent, verb):
    need(type(item) is dict and set(item)=={"agent_id","job_id","request_id","status","stored_state","completion"})
    need((item["agent_id"],item["job_id"],item["request_id"])==(agent,verb,"req-"+verb))
    if item["status"]=="pending":
        need(item["completion"] is None and item["stored_state"] in ("queued","leased","running"))
        return None
    need(item["status"]=="completed" and item["stored_state"]=="succeeded")
    c=item["completion"]
    need(type(c) is dict and set(c)=={"job_id","lease","timestamp","body"}
         and c["job_id"]==verb and type(c["timestamp"]) is int
         and type(c["body"]) is dict and set(c["body"])=={"status","value"}
         and c["body"]["status"]=="succeeded")
    l=c["lease"]
    need(type(l) is dict and set(l)=={"lease_id","fencing_token","expires_at"}
         and safe_id(l["lease_id"]) and type(l["fencing_token"]) is int and l["fencing_token"]>0
         and type(l["expires_at"]) is int and 0<=c["timestamp"]<l["expires_at"])
    return c

def drive(call, agent, emit, *, clock=time.monotonic_ns, wall=lambda:time.time_ns()//1000000,
          sleep=time.sleep):
    """Only a one-shot NativeCaller is accepted; results are provisional until
    independent receipt/outbox verification. No local timeout proves remote stop.
    Caller must independently establish empty initial claim before invoking.
    """
    need(isinstance(call,NativeCaller) and safe_id(agent) and call.namespace["agent"]==agent)
    call.begin()
    try:
        return _drive(call,agent,emit,clock=clock,wall=wall,sleep=sleep)
    except BaseException:
        call.abort_sequence()
        raise
    finally:
        call.seal()

def _drive(call,agent,emit,*,clock,wall,sleep):
    start=clock()
    end=start+27_000_000_000  # conservative caller bound, starts BEFORE open enqueue
    wall_end=wall()+27000
    count=0
    def invoke(name,args):
        nonlocal count
        begin=clock()
        need(count<256 and begin<end and wall()<wall_end)
        count+=1
        # Reserve three seconds for Close; failure is a cleanup gate, not a retry.
        cutoff=end if args["job_id"]=="close" else end-3_000_000_000
        need(begin<cutoff)
        value,row=call.invoke(name,args,min(2.0,(cutoff-begin)/1e9))
        finish=clock()
        need(begin<=finish<end and wall()<wall_end)
        # Bridge must return only the documented structured result; no headers/tokens.
        need(type(value) is dict and len(json.dumps(value,allow_nan=False).encode())<=65536)
        emit(row)
        return value
    sid=None
    leases=set()
    fence=0
    for verb in JOBS:
        args=dict(agent_id=agent,job_id=verb,request_id="req-"+verb,
                  deadline=wall_end,**fields(verb,sid))
        need(invoke("llmd_terminal_"+verb,args)=={"job_id":verb})
        ids=dict(agent_id=agent,job_id=verb)
        while True:
            status=invoke("llmd_job_status",ids)
            need(status["job_id"]==verb and status["cancel_requested"] is False and
                 status["state"] in ("queued","leased","running","succeeded"))
            c=validate_result(invoke("llmd_job_result",ids),agent,verb)
            if c is not None:
                l=c["lease"]
                need(l["lease_id"] not in leases and l["fencing_token"]>fence)
                leases.add(l["lease_id"]); fence=l["fencing_token"]
                sid=result_value(verb,c["body"]["value"],sid)
                break
            sleep(.12)
    return sid

def read_log(path, limit=LIMIT):
    with Path(path).open("rb") as f:
        raw=f.read(limit+1)
    need(len(raw)<=limit)
    rows=[decode(x) for x in raw.splitlines()]
    need(1<=len(rows)<=512)
    return rows

def db(path):
    c=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,timeout=.2)
    c.execute("PRAGMA query_only=ON")
    return c

def snapshot(row, config):
    need(set(row)=={"agent_id","rev","data"} and row["agent_id"]==config["agent"])
    need(type(row["rev"]) is int and row["rev"]>0)
    data=row["data"]
    if type(data) is str:
        need(len(data.encode())<=1536*1024)
        data=decode(data)
    need(type(data) is dict and data["owner"]==config["actor"] and
         data["siteEpoch"]==config["epoch"])
    need(data["realAuthority"]=={"operator":config["operator_generation"],
                               "device":config["device_generation"]})
    need(len(data["receipts"])<=2048 and all(x["actor"]==config["actor"] for x in data["receipts"]))
    need(len({x["rec"]["original"]["request_id"] for x in data["receipts"]})==len(data["receipts"]))
    return data

def verify_hosted(out, client_db, config):
    """Private, coherent primary D1 export; never trust a tool result alone.
    receipt-observed.jsonl is produced by a separate guest read-only collector.
    The two clocks are independent. Guest receipt times are observation upper
    bounds, NOT cloud commit timestamps.
    """
    need(config["version"]=="llmd-session-site-acceptance-v1" and config["profile"]=="fixed-real-v1")
    agent,actor=config["agent"],config["actor"]
    initial=bounded_json(out/"cloud-initial.json")
    final=bounded_json(out/"cloud-final.json")
    a,b=snapshot(initial,config),snapshot(final,config)
    need(initial["rev"]<final["rev"] and a["jobs"]==[] and a.get("session") is None)
    need(a["hb"]["p"]["accepting"] is True)
    need(any(x["rec"]["original"]["payload"]["route"]=="claim" and
             x["rec"]["reply"]["payload"]=={"route":"claim","payload":{"jobs":[]}}
             and x in b["receipts"] for x in a["receipts"]))
    need([j["request"]["job_id"] for j in b["jobs"]]==list(JOBS))
    need(all(j["actor"]==actor and j["state"]=="succeeded" and j["cancel"] is False
             and j["reconciliations"]==[] and j["history"]==[j["lease"]] for j in b["jobs"]))
    committed=[x["rec"] for x in b["receipts"] if x["rec"]["original"]["payload"]["route"]=="complete"]
    need(len(committed)==5)
    times=read_log(out/"receipt-observed.jsonl")
    need(len(times)==5 and all(set(t)=={"request_id","mono_ns"} and
         type(t["mono_ns"]) is int and t["mono_ns"]>0 for t in times))
    need([t["request_id"] for t in times]==[r["original"]["request_id"] for r in committed])
    need([t["mono_ns"] for t in times]==sorted(t["mono_ns"] for t in times))
    rows=read_log(out/"driver.jsonl")
    need(rows==verify_native_transcript(out,config))
    idx=0
    prior=0
    first=None
    sid=None
    records=[]
    leases=set()
    fence=0
    deadline=None
    def next_call(name,args):
        nonlocal idx,prior,first
        need(idx<len(rows))
        x=rows[idx]; idx+=1
        need(set(x)=={"name","args","result","start_ns","end_ns"} and
             x["name"]==name and x["args"]==args and type(x["start_ns"]) is int and
             type(x["end_ns"]) is int and prior<=x["start_ns"]<=x["end_ns"])
        prior=x["end_ns"]
        if first is None: first=x["start_ns"]
        need(prior-first<27_000_000_000)
        return x["result"]
    with closing(db(client_db)) as conn:
        conn.execute("BEGIN")
        for verb,j,rec,t in zip(JOBS,b["jobs"],committed,times,strict=True):
            req=j["request"]
            args=dict(agent_id=agent,job_id=verb,request_id="req-"+verb,deadline=req["deadline"],**fields(verb,sid))
            need(type(req["deadline"]) is int and req=={"protocol_version":{"major":0,"minor":2},
                 "agent_id":agent,"job_id":verb,"request_id":"req-"+verb,"deadline":args["deadline"],
                 "operation":{"kind":"terminal_"+verb,"payload":fields(verb,sid)}})
            if deadline is None: deadline=req["deadline"]
            need(req["deadline"]==deadline)
            need(next_call("llmd_terminal_"+verb,args)=={"job_id":verb})
            ids=dict(agent_id=agent,job_id=verb)
            while True:
                status=next_call("llmd_job_status",ids)
                need(status["job_id"]==verb and status["cancel_requested"] is False and
                     status["state"] in ("queued","leased","running","succeeded"))
                c=validate_result(next_call("llmd_job_result",ids),agent,verb)
                if c is not None: break
            need(c==j["completion"] and c["lease"]==j["lease"])
            l=c["lease"]
            need(l["lease_id"] not in leases and l["fencing_token"]>fence
                 and l["expires_at"]<=req["deadline"])
            leases.add(l["lease_id"]); fence=l["fencing_token"]
            # Original leased request (not invented Read response session_id).
            claim=[x["rec"] for x in b["receipts"] if
                   x["rec"]["original"]["payload"]["route"]=="claim" and
                   x["rec"]["reply"]["payload"]["payload"]["jobs"]==[dict(request=req,lease=l)]]
            need(len(claim)==1)
            local=conn.execute("SELECT actor,intent,lease,recovered FROM jobs WHERE id=?",(verb,)).fetchone()
            need(local is not None and local[0]==actor and decode(local[1])==dict(request=req,lease=l)
                 and decode(local[2])==l and local[3]==0)
            sid=result_value(verb,c["body"]["value"],sid)
            original=rec["original"]
            need(original["agent_id"]==agent and original["payload"]=={"route":"complete","payload":c})
            need(rec["reply"]["agent_id"]==agent and rec["reply"]["request_id"]==original["request_id"]
                 and rec["reply"]["payload"]=={"route":"complete","payload":{"accepted":True}})
            stored=conn.execute("SELECT receipt,request,job,actor,attempted,quarantined FROM outbox WHERE id=?",(original["request_id"],)).fetchone()
            need(stored is not None and decode(stored[0])==rec and decode(stored[1])==original
                 and stored[2:]==(verb,actor,1,0))
            duplicates=conn.execute("SELECT request FROM outbox WHERE job=?",(verb,)).fetchall()
            need(sum(decode(x[0])["payload"]["route"]=="complete" for x in duplicates)==1)
            records.append(dict(request=dict(original,payload=c),receipt=rec,mono_ns=t["mono_ns"]))
    need(idx==len(rows))
    session=b["session"]
    need(session["id"]==sid and session["mode"]=="bounded" and session["state"]=="fixture_closed"
         and session["actor"]==actor and session["epoch"]==config["epoch"]
         and session["deviceGeneration"]==config["device_generation"] and session["ttl"]==30000)
    return records

def observe_receipts(client_db, output):
    """Run independently in guest observer clock domain, before client start.
    Never write DB, never log payload or credentials. Timeout is not PASS.
    """
    end=time.monotonic()+115
    seen=set()
    with Path(output).open("x") as f:
        while time.monotonic()<end:
            if Path(client_db).exists():
                try:
                    with closing(db(client_db)) as c:
                        rows=c.execute("SELECT id,receipt FROM outbox WHERE receipt IS NOT NULL ORDER BY ord LIMIT 1025").fetchall()
                except sqlite3.Error:
                    time.sleep(.02); continue
                need(len(rows)<=1024)
                for rid,raw in rows:
                    if rid in seen: continue
                    rec=decode(raw)
                    if rec["original"]["payload"]["route"]!="complete": continue
                    need(safe_id(rid) and rid==rec["original"]["request_id"])
                    seen.add(rid)
                    f.write(json.dumps(dict(request_id=rid,mono_ns=time.monotonic_ns()))+"\n")
                    f.flush()
                if len(seen)==5: return
                need(len(seen)<5)
            time.sleep(.02)
    raise TimeoutError("receipt observation incomplete")
