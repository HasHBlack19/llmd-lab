import json
import threading
import time
import unittest
from hosted import *
from native_adapter import NativeUncertain, NativeToolError, NativeProtocolError

CONFIG=dict(agent="a",actor="actor",epoch="epoch")
def response(id,value):
    return json.dumps(dict(jsonrpc="2.0",id=id,result=dict(content=[dict(type="text",text=json.dumps(value))])))
def caller(exchange):
    transcript,failures=[],[]
    return NativeCaller(CONFIG,exchange,transcript.append,failures.append),transcript,failures

class Tests(unittest.TestCase):
    def read(self,raw):
        return dict(kind="terminal_read",payload=dict(cursor=0,next_cursor=len(raw),
                    eof=False,data=dict(encoding="hex",data=raw.hex())))
    def test_exact_fields(self):
        self.assertEqual(fields("open",None)["ttl_ms"],30000)
        self.assertEqual(fields("write","s")["data"]["data"],FIXED)
        self.assertEqual(fields("read","s"),dict(session_id="s",cursor=0,max_bytes=256))
    def test_real_read(self):
        for raw in (b"LLMD_OK\n",b"echo\r\nLLMD_OK\r\n"):
            self.assertEqual(result_value("read",self.read(raw),"s"),"s")
        for raw in (b"printf LLMD_OK\n",b"LLMD_OK",b"xLLMD_OK\n",b"LLMD_OK\r"):
            with self.assertRaises(ValueError): result_value("read",self.read(raw),"s")
        for key in ("cursor","next_cursor","data","eof"):
            v=self.read(b"LLMD_OK\n"); del v["payload"][key]
            with self.assertRaises(ValueError): result_value("read",v,"s")
        for update in (dict(session_id="s"),dict(cursor=True),dict(next_cursor=9),dict(eof=True),dict(data=dict(encoding="utf8",data="LLMD_OK\n"))):
            v=self.read(b"LLMD_OK\n"); v["payload"].update(update)
            with self.assertRaises(ValueError): result_value("read",v,"s")
    def test_strict_native(self):
        raw=response("s14-1",{"job_id":"open"})
        self.assertEqual(decode_native_response(raw,"s14-1"),{"job_id":"open"})
        for bad in (raw.replace("s14-1","s14-2"),raw.replace('"jsonrpc":','"id":"s14-1","jsonrpc":'),
                    '{"jsonrpc":"2.0","id":"s14-1","result":{"structuredContent":{}}}',
                    response("s14-1",{})[:-1]+',"extra":1}', " "*65537):
            with self.assertRaises(NativeProtocolError): decode_native_response(bad,"s14-1")
        with self.assertRaises(NativeToolError):
            decode_native_response('{"jsonrpc":"2.0","id":"s14-1","result":{"content":[{"type":"text","text":"denied"}],"isError":true}}',"s14-1")
    def test_lost_reply_and_no_repeat(self):
        calls=[]
        def exchange(n,raw,end,abort):
            calls.append(raw); raise OSError("lost after potential commit")
        c,t,f=caller(exchange)
        with self.assertRaises(NativeUncertain): drive(c,"a",lambda _:None)
        with self.assertRaises(ValueError): drive(c,"a",lambda _:None)
        self.assertEqual(len(calls),1); self.assertFalse(t); self.assertEqual(len(f),1)
    def test_hung_and_late(self):
        release=threading.Event(); returned=threading.Event(); calls=[]
        def exchange(n,raw,end,abort):
            calls.append(raw); release.wait(5); returned.set()
            return response("s14-1",{"job_id":"open"})
        c,t,f=caller(exchange); c.begin()
        start=time.monotonic()
        try:
            with self.assertRaises(NativeUncertain):
                c.invoke("llmd_terminal_open",{"agent_id":"a"},.03)
            self.assertLess(time.monotonic()-start,1)
            with self.assertRaises(ValueError): c.invoke("llmd_terminal_open",{"agent_id":"a"},.1)
        finally: release.set()
        self.assertTrue(returned.wait(1)); self.assertFalse(t); self.assertEqual(len(calls),1)
    def test_cancel_while_waiting(self):
        entered=threading.Event(); released=threading.Event()
        def exchange(n,raw,end,abort):
            entered.set(); abort.wait(2); released.set()
            return response("s14-1",{})
        c,t,f=caller(exchange); c.begin()
        def cancel():
            entered.wait(1); c.cancel.set()
        threading.Thread(target=cancel,daemon=True).start()
        with self.assertRaises(NativeUncertain):
            c.invoke("llmd_terminal_open",{"agent_id":"a"},1)
        self.assertTrue(released.wait(1)); self.assertFalse(t)
    def test_no_followup_without_commit(self):
        calls=[]
        def exchange(n,raw,end,abort):
            q=json.loads(raw); name=q["params"]["name"]; calls.append(name)
            if name=="llmd_terminal_open": v={"job_id":"open"}
            elif name=="llmd_job_status": v=dict(job_id="open",state="running",cancel_requested=False)
            else: v=dict(agent_id="a",job_id="open",request_id="req-open",status="unknown_outcome",stored_state="unknown_outcome",completion=None)
            return response(q["id"],v)
        c,t,f=caller(exchange)
        with self.assertRaises(ValueError): drive(c,"a",lambda _:None)
        self.assertEqual(calls,["llmd_terminal_open","llmd_job_status","llmd_job_result"])
    def test_duplicate_and_nonfinite(self):
        for raw in ('{"x":1,"x":2}','{"x":NaN}'):
            with self.assertRaises(ValueError): decode(raw)
    def test_close_correlation(self):
        with self.assertRaises(ValueError): result_value("close",dict(kind="terminal_closed",
            payload=dict(session_id="other",state="stopped_verified")),"s")

if __name__=="__main__": unittest.main()
