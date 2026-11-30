"""Fixed external MCP caller; never issues a device request or an OS effect."""
import contextlib
import http.client
import json
from pathlib import Path
import re
import sqlite3
import ssl
import sys
import time

ROOT = Path("/var/lib/llmd-astra03/fixture")
FIXED_WRITE = "7072696e746620274c4c4d445f25735c6e27204f4b0a"
JOBS = ("open", "write", "read", "resize", "close")

def need(ok):
    if not ok:
        raise ValueError("MCP acceptance invariant")

def unique(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result)
        result[k] = v
    return result

def reject_constant(_):
    raise ValueError("non-finite JSON")

def load(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)

def emit(record):
    print("MCP " + json.dumps(record, separators=(",", ":"), allow_nan=False), flush=True)

def initial_idle(end):
    path = ROOT / "state.db"
    while time.monotonic() < end:
        with contextlib.closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=1)) as conn:
            conn.execute("PRAGMA query_only=ON")
            row = conn.execute("SELECT rev,data FROM llmd_v2_device_state WHERE agent_id='device-a'").fetchone()
        if row is not None:
            rev, raw = row
            need(len(raw.encode()) <= 1536*1024)
            data = load(raw)
            need(data["owner"] == "actor-a" and data["jobs"] == [])
            receipts = [x["rec"] for x in data["receipts"] if x["actor"] == "actor-a"
                        and x["rec"]["original"]["payload"]["route"] == "claim"
                        and x["rec"]["reply"]["payload"] == {"route":"claim","payload":{"jobs":[]}}]
            if receipts and data["hb"]["p"]["accepting"]:
                emit({"event":"initial_idle","mono_ns":time.monotonic_ns(),"rev":rev,
                      "job_count":0,"receipt":receipts[-1]})
                return
        time.sleep(.1)
    raise TimeoutError("no actual initial empty claim")

class Client:
    def __init__(self, port):
        self.port = port
        self.context = ssl.create_default_context(cafile=str(ROOT / "ca.pem"))
        self.rid = 0
        self.end = time.monotonic()+60

    def rpc(self, method, params=None, notification=False):
        need(time.monotonic()<self.end)
        request = {"jsonrpc":"2.0","method":method}
        if not notification:
            self.rid += 1
            request["id"] = self.rid
        if params is not None:
            request["params"] = params
        start = time.monotonic_ns()
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=3)
        try:
            c.request("POST", "/mcp", json.dumps(request, separators=(",", ":")).encode(),
                      {"Content-Type":"application/json","Authorization":"Bearer llmd-test-operator-a"})
            r = c.getresponse()
            raw = r.read(65537)
            need(len(raw)<=65536)
            value = load(raw) if raw else None
            emit({"event":"rpc","start_ns":start,"mono_ns":time.monotonic_ns(),
                  "request":request,"status":r.status,"response":value})
            if notification:
                need(r.status==202 and value is None)
                return None
            need(r.status==200 and value["jsonrpc"]=="2.0" and value["id"]==self.rid
                 and "error" not in value and "result" in value)
            return value["result"]
        finally:
            c.close()

    def tool(self,name,args):
        r = self.rpc("tools/call", {"name":name,"arguments":args})
        need(not r.get("isError",False) and r["content"]==[{"type":"text","text":r["content"][0]["text"]}]
             and load(r["content"][0]["text"])==r["structuredContent"])
        return r["structuredContent"]

    def job(self, verb, fields):
        request_id="req-"+verb
        args={"agent_id":"device-a","job_id":verb,"request_id":request_id,
              "deadline":time.time_ns()//1000000+30000,**fields}
        need(self.tool("llmd.terminal_"+verb,args)=={"job_id":verb})
        while time.monotonic()<self.end:
            result=self.tool("llmd.job.result",{"agent_id":"device-a","job_id":verb})
            need((result["agent_id"],result["job_id"],result["request_id"])==("device-a",verb,request_id))
            if result["status"]=="pending":
                need(result["completion"] is None and result["stored_state"] in ("queued","leased","running"))
                time.sleep(.15)
                continue
            need(result["status"]=="completed" and result["stored_state"]=="succeeded")
            c=result["completion"]
            need(c["job_id"]==verb and c["body"]["status"]=="succeeded")
            return c["body"]["value"]
        raise TimeoutError("completion missing")

def main():
    need(len(sys.argv)==2 and 1024<=int(sys.argv[1])<=65535)
    port=int(sys.argv[1])
    initial_idle(time.monotonic()+10)
    client=Client(port)
    r=client.rpc("initialize",{"protocolVersion":"2025-06-18","capabilities":{},
                                "clientInfo":{"name":"llmd-fixed-independent-caller","version":"1"}})
    need(r["protocolVersion"]=="2025-06-18" and "tools" in r["capabilities"])
    client.rpc("notifications/initialized",notification=True)
    tools=client.rpc("tools/list")["tools"]
    need({t["name"] for t in tools}=={"llmd.terminal_"+v for v in JOBS}|
         {"llmd.job.result","llmd.job.status","llmd.job.cancel"} and len(tools)==8)
    o=client.job("open",{"profile_id":"personal-shell","rows":24,"cols":80,"ttl_ms":30000})
    need(o["kind"]=="terminal_opened")
    sid=o["payload"]["session_id"]
    need(re.fullmatch(r"[A-Za-z0-9_-]{1,64}",sid) is not None)
    w=client.job("write",{"session_id":sid,"write_id":"write-fixed","data":{"encoding":"hex","data":FIXED_WRITE}})
    need(w=={"kind":"terminal_written","payload":{"session_id":sid,"write_id":"write-fixed","bytes":len(FIXED_WRITE)//2}})
    r=client.job("read",{"session_id":sid,"cursor":0,"max_bytes":256})
    p=r["payload"]; raw=bytes.fromhex(p["data"]["data"])
    need(r["kind"]=="terminal_read" and p["data"]["encoding"]=="hex" and p["cursor"]==0
         and p["next_cursor"]==len(raw)<=256 and p["eof"] is False
         and re.search(rb"(?:^|\n)LLMD_OK\r?\n",raw) is not None)
    need(client.job("resize",{"session_id":sid,"rows":30,"cols":90})==
         {"kind":"terminal_resized","payload":{"session_id":sid,"rows":30,"cols":90}})
    need(client.job("close",{"session_id":sid})==
         {"kind":"terminal_closed","payload":{"session_id":sid,"state":"stopped_verified"}})
    emit({"event":"complete","mono_ns":time.monotonic_ns(),"jobs":list(JOBS)})

if __name__=="__main__":
    main()
