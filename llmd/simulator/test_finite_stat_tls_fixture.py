"""Fixed oracle contract tests; no rooted filesystem operation."""
import copy
import unittest

from finite_stat_tls_fixture import FiniteStatFixture, fixed_operation, fixed_result, check_operation
from simulator import Rejected
from simulator_v2 import VERSION, encode, strict_json


class FixedStatTests(unittest.TestCase):
    def setUp(self):
        self.s = FiniteStatFixture()

    def call(self, route, rid, payload, auth="Bearer llmd-test-a"):
        req = dict(protocol_version=VERSION, request_id=rid, agent_id="device-a",
                   deadline=100000, payload=payload)
        result = self.s.handle(route, auth, encode(req))
        if result is None:
            return None
        status, data = result
        reply = strict_json(data)
        self.assertEqual(reply["request_id"], rid)
        self.assertEqual(reply["agent_id"], "device-a")
        return status, reply["payload"]

    def claim(self):
        self.assertEqual(self.call("heartbeat", "hb", {"capabilities": ["files_stat"],
                                                       "accepting": True})[0], 200)
        job = self.call("claim", "claim", {"limit": 1})[1]["jobs"][0]
        self.assertEqual(job["request"]["operation"], fixed_operation())
        p = dict(job_id=job["request"]["job_id"], lease=job["lease"], timestamp=1000)
        self.assertEqual(self.call("events", "run", dict(p, seq=1,
                         body={"kind": "state", "payload": "running"}))[0], 200)
        return dict(p, body={"status": "succeeded", "value": fixed_result()})

    def test_fixed_operation_no_enqueue(self):
        for op in [{"kind": "ping"}, {"kind": "files_stat", "payload":
                                      {"root": "other", "path": "fixture.txt"}},
                   {"kind": "files_stat", "payload":
                    {"root": "fixture-root", "path": "other.txt"}}]:
            with self.assertRaises(Rejected):
                check_operation(op)
            with self.assertRaises(Rejected):
                self.s.enqueue("actor-a", op)
        self.assertEqual(self.call("heartbeat", "wrong-cap", {"capabilities": ["ping"],
                         "accepting": True})[0], 200)
        self.assertEqual(self.call("claim", "wrong-claim", {"limit": 1})[1]["jobs"], [])
        self.assertEqual(self.s.snapshot("stat-job")["state"], "queued")

    def test_exact_completion_and_lost_reply(self):
        p = self.claim()
        bad = copy.deepcopy(p)
        bad["body"]["value"]["payload"]["size"] += 1
        self.assertEqual(self.call("complete", "bad", bad), (409, {"code": "conflict"}))
        wrong_kind = copy.deepcopy(p)
        wrong_kind["body"]["value"] = {"kind": "pong"}
        self.assertEqual(self.call("complete", "wrong-kind", wrong_kind),
                         (409, {"code": "conflict"}))
        wrong_kind["body"]["value"]["payload"] = {}
        self.assertEqual(self.call("complete", "malformed-kind", wrong_kind),
                         (400, {"code": "invalid_request"}))
        self.assertEqual(self.call("complete", "foreign", p, "Bearer llmd-test-other"),
                         (403, {"code": "forbidden"}))
        self.assertEqual(self.call("complete", "wrong-auth", p, "Bearer llmd-test-b"),
                         (401, {"code": "unauthorized"}))
        self.assertEqual(self.s.snapshot("stat-job")["state"], "running")
        self.assertIsNone(self.call("complete", "lost-complete", p))
        self.assertEqual(self.s.snapshot("stat-job")["state"], "succeeded")
        query = dict(route="complete", original_request_id="lost-complete",
                     job_id=p["job_id"], lease=p["lease"])
        found = self.call("receipt", "lookup", query)[1]
        self.assertEqual(found["status"], "found")
        self.assertEqual(found["value"]["original"]["payload"]["payload"], p)
        self.assertEqual(self.call("complete", "lost-complete", p),
                         (200, {"accepted": True}))
        self.assertEqual(self.call("complete", "lost-complete", bad),
                         (409, {"code": "conflict"}))
        self.assertEqual(self.call("claim", "next", {"limit": 1})[1]["jobs"], [])

    def test_expiry_and_stale_fence(self):
        p = self.claim()
        bad = copy.deepcopy(p)
        bad["lease"]["fencing_token"] += 1
        self.assertEqual(self.call("complete", "bad-fence", bad)[0], 409)
        self.call("heartbeat", "expire", {"capabilities": ["files_stat"], "accepting": True})
        self.assertEqual(self.call("complete", "late", p), (410, {"code": "expired"}))
        self.assertEqual(self.s.snapshot("stat-job")["state"], "unknown_outcome")
        self.assertEqual(self.call("claim", "next", {"limit": 1})[1]["jobs"], [])


if __name__ == "__main__":
    unittest.main()
