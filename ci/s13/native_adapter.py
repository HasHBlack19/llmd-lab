"""S14 native boundary: offline adapter contract, NOT a platform transport.
A trusted bridge must deliver exact request once and return original JSON text;
it must bind its authenticated platform session to namespace out of band.
No HTTP implementation, headers, credentials, or automatic retries here.
"""
import json
import re
import threading
import time
from pathlib import Path

MAX=65536
MAX_LOG=2*1024*1024
ID=re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
TOOLS={"llmd_terminal_"+x for x in ("open","write","read","resize","close")} | {"llmd_job_status","llmd_job_result","llmd_job_cancel"}

class NativeProtocolError(ValueError): pass
class NativeToolError(ValueError): pass
class NativeUncertain(TimeoutError): pass

def require(ok):
    if not ok: raise NativeProtocolError("native invariant")

def pairs(items):
    result={}
    for k,v in items:
        require(k not in result)
        result[k]=v
    return result

def reject_number(_):
    raise NativeProtocolError("noninteger/nonfinite native number")

def parse_int(s):
    require(s!="-0" and len(s)<=17)
    v=int(s)
    require(abs(v)<=9007199254740991)
    return v

def strict(raw,limit=MAX,*,wide_int=False):
    require(type(raw) is str)
    try:
        require(len(raw.encode("utf-8"))<=limit)
        val=json.loads(raw,object_pairs_hook=pairs,parse_constant=reject_number,
                       parse_float=reject_number,parse_int=int if wide_int else parse_int)
        def walk(v,depth=0):
            require(depth<=64)
            if type(v) is str: v.encode("utf-8")
            elif type(v) is dict:
                for k,x in v.items(): walk(k,depth+1); walk(x,depth+1)
            elif type(v) is list:
                for x in v: walk(x,depth+1)
        walk(val)
        return val
    except (UnicodeError,RecursionError,json.JSONDecodeError) as e:
        raise NativeProtocolError("invalid native JSON") from e

def encode(v):
    raw=json.dumps(v,ensure_ascii=False,allow_nan=False,separators=(",",":"))
    strict(raw)
    return raw

def namespace(config):
    n={k:config[k] for k in ("agent","actor","epoch")}
    require(all(type(v) is str and ID.fullmatch(v) for v in n.values()))
    return n

def decode_native_response(raw,rpc_id):
    require(type(rpc_id) is str and ID.fullmatch(rpc_id))
    v=strict(raw)
    require(type(v) is dict and v.get("jsonrpc")=="2.0" and
            type(v.get("id")) is str and v["id"]==rpc_id)
    if set(v)=={"jsonrpc","id","error"}:
        e=v["error"]
        require(type(e) is dict and set(e)=={"code","message"} and
                type(e["code"]) is int and type(e["message"]) is str)
        raise NativeToolError("native RPC rejected")
    require(set(v)=={"jsonrpc","id","result"})
    r=v["result"]
    require(type(r) is dict and set(r) in ({"content"},{"content","isError"}))
    require(type(r.get("isError",False)) is bool)
    content=r["content"]
    require(type(content) is list and len(content)==1)
    block=content[0]
    require(type(block) is dict and set(block)=={"type","text"} and
            block["type"]=="text" and type(block["text"]) is str)
    if r.get("isError",False): raise NativeToolError("native tool rejected")
    value=strict(block["text"])
    require(type(value) is dict)
    return value

def request_for(rpc_id,name,args,n):
    require(name in TOOLS and type(args) is dict and args.get("agent_id")==n["agent"])
    return dict(jsonrpc="2.0",id=rpc_id,method="tools/call",
                params=dict(name=name,arguments=args))

class NativeCaller:
    """One sequence per instance. The bridge receives (namespace, raw, deadline_ns,
    cancellation_event). A deadline is enforced by the waiting caller independently
    of the callback. A stuck daemon may still run remotely; poison permanently,
    signal cancellation best-effort, and require external cleanup. Never join it.
    No successful row for timeout, cancellation, error, or late reply.
    """
    def __init__(self,config,exchange,emit_transcript,emit_failure,*,cancel=None):
        self.namespace=namespace(config)
        self.exchange=exchange
        self.emit_transcript=emit_transcript
        self.emit_failure=emit_failure
        self.cancel=cancel or threading.Event()
        self.lock=threading.Lock()
        self.used=False
        self.failed=False
        self.seq=0
        self.sealed=False

    def begin(self):
        require(not self.used and not self.failed and not self.cancel.is_set())
        self.used=True

    def seal(self):
        self.sealed=True

    def abort_sequence(self):
        if not self.failed:
            self.failed=True
            self.emit_failure(dict(namespace=dict(self.namespace),rpc_id="s14-"+str(self.seq),
                                   reason="sequence_unconfirmed"))

    def invoke(self,name,args,timeout):
        require(self.used and not self.failed and not self.sealed and 0<timeout<=2)
        require(self.lock.acquire(blocking=False))
        try:
            require(not self.cancel.is_set() and self.seq<256)
            self.seq+=1
            rpc_id="s14-"+str(self.seq)
            raw=encode(request_for(rpc_id,name,args,self.namespace))
            start=time.monotonic_ns()
            end=start+int(timeout*1e9)
            done=threading.Event()
            abort=threading.Event()
            result=[]
            def run():
                try: result.append((True,self.exchange(dict(self.namespace),raw,end,abort),time.monotonic_ns()))
                except BaseException: result.append((False,None,time.monotonic_ns()))
                finally: done.set()
            t=threading.Thread(target=run,daemon=True)
            reason="transport_uncertain"
            try:
                t.start()
                while not done.is_set():
                    remain=(end-time.monotonic_ns())/1e9
                    if self.cancel.is_set() or remain<=0:
                        reason="cancelled_uncertain" if self.cancel.is_set() else "timeout_uncertain"
                        raise NativeUncertain(reason)
                    done.wait(min(remain,.01))
                ok,response,finished=result[0]
                if not ok or finished>=end or time.monotonic_ns()>=end or self.cancel.is_set():
                    raise NativeUncertain("response uncertain")
                reason="protocol_uncertain"
                value=decode_native_response(response,rpc_id)
                finish=time.monotonic_ns()
                if finish>=end or self.cancel.is_set(): raise NativeUncertain("late/cancelled")
                transcript=dict(namespace=dict(self.namespace),rpc_id=rpc_id,
                                request_json=raw,response_json=response,start_ns=start,end_ns=finish)
                self.emit_transcript(transcript)
                return value,dict(name=name,args=args,result=value,start_ns=start,end_ns=finish)
            except BaseException as e:
                self.failed=True
                abort.set()
                if isinstance(e,NativeToolError): reason="tool_error"
                self.emit_failure(dict(namespace=dict(self.namespace),rpc_id=rpc_id,reason=reason))
                raise
        finally:
            self.lock.release()

def verify_native_transcript(out,config):
    n=namespace(config)
    with (Path(out)/"native-transcript.jsonl").open("rb") as f: raw=f.read(MAX_LOG+1)
    require(len(raw)<=MAX_LOG)
    lines=raw.splitlines()
    require(15<=len(lines)<=256)
    # A positive transcript must not coexist with failure evidence.
    failure=Path(out)/"native-failure.jsonl"
    require(not failure.exists() or failure.stat().st_size==0)
    rows=[]
    previous=0
    for i,line in enumerate(lines,1):
        try: row=strict(line.decode("utf-8"),MAX*16,wide_int=True)
        except UnicodeError as e: raise NativeProtocolError("transcript encoding") from e
        require(type(row) is dict and set(row)=={"namespace","rpc_id","request_json","response_json","start_ns","end_ns"})
        rpc_id="s14-"+str(i)
        require(row["namespace"]==n and row["rpc_id"]==rpc_id)
        start,end=row["start_ns"],row["end_ns"]
        require(type(start) is int and type(end) is int and 0<start<=end<=2**63-1 and
                previous<=start and end-start<2_000_000_000)
        previous=end
        req=strict(row["request_json"])
        require(type(req) is dict and type(req.get("params")) is dict)
        name,args=req["params"].get("name"),req["params"].get("arguments")
        require(req==request_for(rpc_id,name,args,n))
        value=decode_native_response(row["response_json"],rpc_id)
        rows.append(dict(name=name,args=args,result=value,start_ns=start,end_ns=end))
    require(rows[-1]["end_ns"]-rows[0]["start_ns"]<27_000_000_000)
    return rows
