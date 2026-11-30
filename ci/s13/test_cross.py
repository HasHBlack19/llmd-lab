"""Offline end-to-end gate; requires exact Scheduler-generated S14/01 JSONL."""
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import tty
import unittest
from hosted import drive, verify_hosted, verify_native_transcript, decode, NativeCaller
from native_adapter import NativeUncertain

ROOT=Path(__file__).resolve().parents[2]
CONFIG=dict(version="llmd-session-site-acceptance-v1",profile="fixed-real-v1",
            agent="agent",actor="trusted-actor",epoch="new-epoch",
            operator_generation="new-op",device_generation="new-dev")
def dump(path,obj):
    path.write_text(json.dumps(obj),encoding="utf-8")
def log(path,rows):
    path.write_text("".join(json.dumps(x)+"\n" for x in rows),encoding="utf-8")

def read_from_broker_helper():
    # Real broker read loop, controlled PTY; no journal, shell, systemd or authority.
    sys.path.insert(0,str(ROOT/"llmd/crates/llmd-process/personal"))
    from session_systemd import acceptance_read
    master,slave=os.openpty()
    try:
        tty.setraw(slave)
        os.set_blocking(master,False)
        os.write(slave,b"command echo\r\nLLMD_OK\r\n")
        clock=lambda:time.monotonic_ns()//1_000_000
        data,eof=acceptance_read(master,False,clock,clock()+1000)
        return dict(kind="terminal_read",payload=dict(cursor=0,next_cursor=len(data),
                    data=dict(encoding="hex",data=data.hex()),eof=eof))
    finally:
        os.close(master); os.close(slave)

class Cross(unittest.TestCase):
    def run_fixture(self,out,mode):
        fixture=os.environ.get("LLMD_S14_HEARTBEATS")
        self.assertTrue(fixture,"actual S14/01 Scheduler JSONL mandatory")
        p=out/"broker-read.json"
        dump(p,read_from_broker_helper())
        proc=subprocess.Popen(["node","--experimental-transform-types",str(ROOT/"ci/s13-site/test/s14-cross-worker.mjs"),
                               str(Path(fixture).resolve()),str(p),str(out),mode],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
        transcript,failures,driver=[],[],[]
        try:
            self.assertEqual(json.loads(proc.stdout.readline()),{"ready":True})
            def exchange(namespace,raw,deadline,abort):
                self.assertEqual(namespace,{k:CONFIG[k] for k in ("agent","actor","epoch")})
                proc.stdin.write(json.dumps({"raw":raw})+"\n");proc.stdin.flush()
                line=proc.stdout.readline()
                if not line: raise OSError("bridge disappeared")
                v=json.loads(line)
                if v.get("lost"): raise OSError("lost after enqueue commit")
                return v["raw"]
            call=NativeCaller(CONFIG,exchange,transcript.append,failures.append)
            if mode=="lost":
                with self.assertRaises(NativeUncertain): drive(call,"agent",driver.append,wall=lambda:100)
                with self.assertRaises(ValueError): drive(call,"agent",driver.append,wall=lambda:100)
                self.assertEqual(len(failures),1); self.assertFalse(driver); self.assertFalse(transcript)
            else:
                self.assertEqual(drive(call,"agent",driver.append,wall=lambda:100),"fixed-session")
                proc.stdin.write('{"finish":true}\n');proc.stdin.flush()
            # Signal EOF to readline before waiting for its event loop to exit.
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=5),0)
        finally:
            if proc.poll() is None: proc.kill();proc.wait(timeout=5)
            proc.stdin.close();proc.stdout.close()
        log(out/"native-transcript.jsonl",transcript); log(out/"native-failure.jsonl",failures)
        log(out/"driver.jsonl",driver)
        final=json.loads((out/"cloud-final.json").read_text())
        data=decode(final["data"])
        if mode=="lost":
            self.assertEqual([x["request"]["job_id"] for x in data["jobs"]],["open"])
            self.assertEqual(data["jobs"][0]["state"],"queued")
            return
        committed=[x["rec"] for x in data["receipts"] if x["rec"]["original"]["payload"]["route"]=="complete"]
        # Offline fixture timestamps only, not independent observation evidence.
        log(out/"receipt-observed.jsonl",[dict(request_id=x["original"]["request_id"],mono_ns=i+1)
             for i,x in enumerate(committed)])
        return driver,transcript

    def test_worker_driver_verifier_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            driver,transcript=self.run_fixture(out,"normal")
            db=out/"client.sqlite"
            self.assertEqual(verify_native_transcript(out,CONFIG),driver)
            records=verify_hosted(out,db,CONFIG)
            self.assertEqual([x["request"]["payload"]["job_id"] for x in records],
                             ["open","write","read","resize","close"])
            actual=json.loads((out/"broker-read.json").read_text())
            self.assertEqual(records[2]["request"]["payload"]["body"]["value"],actual)
            for bad in (transcript[1:],transcript+[transcript[-1]], [transcript[1],transcript[0]]+transcript[2:]):
                log(out/"native-transcript.jsonl",bad)
                with self.assertRaises(ValueError): verify_native_transcript(out,CONFIG)
            bad=copy.deepcopy(transcript);bad[0]["namespace"]["epoch"]="other"
            log(out/"native-transcript.jsonl",bad)
            with self.assertRaises(ValueError): verify_native_transcript(out,CONFIG)
            log(out/"native-transcript.jsonl",transcript)
            with sqlite3.connect(db) as conn:
                intent=conn.execute("SELECT intent FROM jobs WHERE id='read'").fetchone()[0]
                wrong=json.loads(intent);wrong["request"]["operation"]["payload"]["session_id"]="other"
                conn.execute("UPDATE jobs SET intent=? WHERE id='read'",(json.dumps(wrong),))
            with self.assertRaises(ValueError): verify_hosted(out,db,CONFIG)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE jobs SET intent=? WHERE id='read'",(intent,))
                read=conn.execute("SELECT receipt FROM outbox WHERE job='read'").fetchone()[0]
                swap=conn.execute("SELECT receipt FROM outbox WHERE job='write'").fetchone()[0]
                conn.execute("UPDATE outbox SET receipt=? WHERE job='read'",(swap,))
            with self.assertRaises(ValueError): verify_hosted(out,db,CONFIG)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE outbox SET receipt=? WHERE job='read'",(read,))
            self.assertEqual(len(verify_hosted(out,db,CONFIG)),5)

    def test_lost_after_real_worker_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_fixture(Path(tmp),"lost")

if __name__=="__main__": unittest.main()
