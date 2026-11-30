import json
import unittest
from broker import Broker, calendar, parse_prepare, properties, reap_proof

def input_parts():
    job = {"request": {"protocol_version": {"major": 0, "minor": 2}, "request_id": "r",
                       "agent_id": "a", "job_id": "j", "deadline": 2000,
                       "operation": {"kind": "process_start", "payload": {"profile_id": "fixture-echo",
                       "limits": {"memory_bytes": 67108864, "tasks": 8, "cpu_millis_per_second": 100, "runtime_ms": 1000}}}},
           "lease": {"lease_id": "l", "fencing_token": 1, "expires_at": 2000}}
    return ["PREPARE", "actor", "echo", "0", "0", "67108864", "8", "100", "1000", "2000",
            json.dumps(job, separators=(",", ":")).encode().hex()]

class Tests(unittest.TestCase):
    def test_profile_and_limits(self):
        p = input_parts()
        r = parse_prepare(p)
        self.assertEqual(r["profile"], "echo")
        props = properties(r, 100)
        for x in ["User=llmd-fixture", "PrivateNetwork=yes", "ProtectControlGroups=yes", "RuntimeMaxSec=100ms",
                  "MemorySwapMax=0", "KillMode=control-group", "NoNewPrivileges=yes"]:
            self.assertIn(x, props)
        for i, value in [(2, "shell"), (5, "67108865"), (9, "2001"), (1, "../root"), (6, "0")]:
            p = input_parts()
            p[i] = value
            with self.assertRaises(ValueError):
                parse_prepare(p)

    def test_calendar_and_stale_reservation(self):
        self.assertEqual(calendar(1234), "1970-01-01 00:00:01.234 UTC")
        b = Broker.__new__(Broker)
        b.fresh = set()
        with self.assertRaises(ValueError):
            b.start({"generation": "0"*32}, 1000)

    def test_recovery_rejects_wrong_fence_before_any_stop(self):
        b = Broker.__new__(Broker)
        gen = "0"*32
        b.records = {gen: {"job": parse_prepare(input_parts())["job"]}}
        with self.assertRaises(ValueError):
            b.dispatch(["RECOVER", gen, "a", "j", "l", "2"])

    def test_duplicate_json_is_denied(self):
        p = input_parts()
        wire = bytes.fromhex(p[-1]).decode()
        p[-1] = wire.replace('"fencing_token":1', '"fencing_token":1,"fencing_token":1').encode().hex()
        with self.assertRaises(ValueError):
            parse_prepare(p)

    def test_exact_reap(self):
        v = dict(InvocationID="abc", LoadState="loaded", MainPID="0", ExecMainPID="23",
                 ExecMainCode="1", ActiveState="active", SubState="exited")
        self.assertTrue(reap_proof(v, "abc"))
        self.assertFalse(reap_proof(v, "other"))
        for key, val in [("MainPID", "23"), ("ExecMainPID", "0"), ("LoadState", "not-found"), ("SubState", "running")]:
            bad = dict(v)
            bad[key] = val
            self.assertFalse(reap_proof(bad, "abc"))

if __name__ == "__main__":
    unittest.main()
