import unittest
from hosted import *
class Tests(unittest.TestCase):
    def test_exact_fields(self):
        self.assertEqual(fields("open",None)["ttl_ms"],30000)
        self.assertEqual(fields("write","s")["data"]["data"],FIXED)
        self.assertEqual(fields("read","s"),dict(session_id="s",cursor=0,max_bytes=256))
    def read(self,raw):
        return dict(kind="terminal_read",payload=dict(session_id="s",cursor=0,next_cursor=len(raw),
                    eof=False,data=dict(encoding="hex",data=raw.hex())))
    def test_actual_line(self):
        self.assertEqual(result_value("read",self.read(b"echo\r\nLLMD_OK\r\n"),"s"),"s")
        for raw in (b"printf LLMD_OK\n",b"LLMD_OK",b"xLLMD_OK\n",b"LLMD_OK\r"):
            with self.assertRaises(ValueError): result_value("read",self.read(raw),"s")
    def test_unknown_stops(self):
        with self.assertRaises(ValueError): validate_result(dict(agent_id="a",job_id="open",
           request_id="req-open",status="unknown_outcome",stored_state="unknown_outcome",completion=None),"a","open")
    def test_duplicate_and_nonfinite(self):
        for raw in ('{"x":1,"x":2}','{"x":NaN}'):
            with self.assertRaises(ValueError): decode(raw)
    def test_no_retry_on_lost_reply(self):
        calls=[]
        def call(name,args,timeout):
            calls.append(name); raise TimeoutError()
        with self.assertRaises(TimeoutError): drive(call,"a",lambda _:None)
        self.assertEqual(calls,["llmd_terminal_open"])
    def test_no_followup_without_commit(self):
        calls=[]
        def call(name,args,timeout):
            calls.append(name)
            if name=="llmd_terminal_open":return {"job_id":"open"}
            if name=="llmd_job_status":return dict(job_id="open",state="running",cancel_requested=False)
            return dict(agent_id="a",job_id="open",request_id="req-open",status="unknown_outcome")
        with self.assertRaises(ValueError): drive(call,"a",lambda _:None)
        self.assertEqual(calls,["llmd_terminal_open","llmd_job_status","llmd_job_result"])
    def test_close_correlation(self):
        with self.assertRaises(ValueError): result_value("close",dict(kind="terminal_closed",
            payload=dict(session_id="other",state="stopped_verified")),"s")
if __name__=="__main__": unittest.main()
