import concurrent.futures
import copy
import hashlib
import json
from pathlib import Path
import unittest

from artifact_v2 import Artifacts, ITEM, TOTAL, COUNT
from simulator import Rejected
from simulator_v2 import (SimulatorV2, VERSION, strict_json, encode, raw_encode,
                          envelope, payload, response, receipt_for, budget, MAX_JSON,
                          MAX_RECEIPTS)

TOKEN = "Bearer llmd-test-a"
OTHER = "Bearer llmd-test-other"
B = "Bearer llmd-test-b"
VECTORS = json.loads((Path(__file__).parent.parent / "tests/fixtures/v2/vectors.json").read_text())


def req(rid, p, agent="device-a", deadline=100000):
    return dict(protocol_version=VERSION, request_id=rid, agent_id=agent,
                deadline=deadline, payload=p)


class Tests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.sim = SimulatorV2(clock=lambda: self.now, lease_ms=100)
        for name in ("j", "j2"):
            self.sim.enqueue("actor-a", dict(protocol_version=VERSION, request_id="job-" + name,
                agent_id="device-a", job_id=name, deadline=100000, operation={"kind": "ping"}))

    def call(self, route, rid, p, token=TOKEN, **kw):
        r = self.sim.handle(route, token, encode(req(rid, p, **kw)))
        return None if r is None else (r[0], json.loads(r[1])["payload"])

    def ok(self, route, rid, p, **kw):
        code, data = self.call(route, rid, p, **kw)
        self.assertEqual(code, 200, data)
        return data

    def hb(self, rid="hb"):
        return self.ok("heartbeat", rid, {"capabilities": ["ping"], "accepting": True})

    def claim(self, rid="claim"):
        return self.ok("claim", rid, {"limit": 1})["jobs"]

    def event(self, l, seq=1, body=None):
        return dict(job_id="j", lease=l, seq=seq, timestamp=self.now,
                    body=body or {"kind": "state", "payload": "running"})

    def lookup(self, route, rid, l=None, **kw):
        return self.call("receipt", "x" * 64,
                         dict(route=route, original_request_id=rid,
                              job_id="j" if l else None, lease=l), **kw)

    def test_canonical_vectors(self):
        for v in VECTORS["strict_json"]:
            with self.subTest(v=v):
                if v["valid"]:
                    strict_json(v["json"].encode())
                else:
                    with self.assertRaises(Rejected):
                        strict_json(v["json"].encode())
        for route, r in VECTORS["requests"].items():
            obj = strict_json(encode(r))
            envelope(obj)
            payload(route, obj["payload"])
        for v in VECTORS["typed_negative"]:
            with self.subTest(v=v):
                status, body = self.sim.handle(v["type"], "Bearer llmd-test-vector", v["json"].encode())
                obj = json.loads(body)
                self.assertEqual(obj.get("payload", obj)["code"], v["code"])
                self.assertEqual(status, 400)
        for raw in (b'[' * 65 + b'0' + b']' * 65, b'"\xff"', b'{"x":NaN}'):
            with self.assertRaises(Rejected):
                strict_json(raw)

    def test_actual_golden_reply_and_receipt(self):
        # Canonical vectors are independent exchanges (same request ID across routes).
        r = VECTORS["requests"]["renew"]
        reply = VECTORS["responses"]["renew"]
        query = VECTORS["requests"]["receipt"]
        actual = response(query, {"status": "found", "value": receipt_for("renew", r, reply)})
        self.assertEqual(actual, VECTORS["responses"]["receipt"])
        sim = SimulatorV2(clock=lambda: 50, lease_ms=90)
        status, raw = sim.handle("heartbeat", "Bearer llmd-test-vector", encode(VECTORS["requests"]["heartbeat"]))
        self.assertEqual((status, json.loads(raw)), (200, VECTORS["responses"]["heartbeat"]))
        sim = SimulatorV2(clock=lambda: 50, lease_ms=90)
        job = VECTORS["responses"]["claim"]["payload"]["jobs"][0]["request"]
        sim.enqueue("actor-vector", job)
        j = sim.jobs["job"]
        l = r["payload"]["old_lease"]
        j.update(state="leased", lease=l, history=[l])
        status, raw = sim.handle("renew", "Bearer llmd-test-vector", encode(r))
        self.assertEqual((status, json.loads(raw)), (200, reply))
        status, raw = sim.handle("receipt", "Bearer llmd-test-vector", encode(query))
        self.assertEqual((status, json.loads(raw)), (200, actual))

    def test_heartbeat_boundary_and_exact_replay(self):
        self.hb()
        self.now += 29999
        self.assertEqual(len(self.claim()), 1)
        self.now += 1
        self.hb()  # same receipt, no refresh
        self.assertEqual(self.sim.heartbeats["device-a"][1], 1000)
        # Independent fixture isolates freshness from active job.
        self.setUp()
        self.hb()
        self.now += 30000
        self.hb()
        self.assertEqual(self.claim(), [])
        self.hb("fresh")
        self.assertEqual(len(self.claim("new")), 1)

    def test_claim_concurrent_and_semantic_replay(self):
        self.hb()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(lambda i: self.claim(f"c{i}"), range(2)))
        self.assertEqual(sum(map(len, claims)), 1)
        first = req("hb", {"accepting": True, "capabilities": ["ping"]})
        self.assertEqual(self.sim.handle("heartbeat", TOKEN, json.dumps(first, indent=2).encode())[0], 200)
        self.assertEqual(self.call("heartbeat", "hb", {"capabilities": ["ping"], "accepting": False})[0], 409)
        self.assertEqual(self.call("claim", "hb", {"limit": 1})[0], 409)

    def test_renew_loss_lookup_scope_expiry_reconcile(self):
        self.hb()
        l = self.claim()[0]["lease"]
        self.now += 50
        p = dict(job_id="j", old_lease=l, requested_expires_at=1200)
        self.sim.faults["renew", "renew"] = "drop_after"
        self.assertIsNone(self.call("renew", "renew", p))
        status, found = self.lookup("renew", "renew", l)
        self.assertEqual(status, 200)
        self.assertEqual(found["value"]["original"]["payload"], {"route": "renew", "payload": p})
        self.assertEqual(found["value"]["reply"]["payload"]["payload"]["approved_expires_at"], 1150)
        self.assertEqual(self.lookup("renew", "renew", l, token=OTHER)[0], 403)
        self.assertEqual(self.lookup("renew", "renew", l, token=B, agent="device-b")[1], {"status": "missing"})
        self.assertEqual(self.lookup("renew", "renew", dict(l, fencing_token=2))[0], 409)
        self.assertEqual(self.call("renew", "stale", p)[0], 409)
        new = dict(l, expires_at=1150)
        self.ok("events", "run", self.event(new))
        self.now = 1150
        self.assertEqual(self.call("events", "late", self.event(new, 2))[0], 410)
        self.assertEqual(self.lookup("renew", "renew", l)[1], found)
        self.assertEqual(self.call("events", "fresh-late", dict(self.event(new), timestamp=1050))[0], 410)
        self.assertEqual(self.call("renew", "renew", p)[0], 200)
        rec = dict(job_id="j", historical_lease=l, outcome="unknown_outcome", reconciliation_id="rec")
        self.assertTrue(self.ok("reconcile", "reconcile", rec)["accepted"])
        self.assertEqual(self.sim.snapshot("j")["state"], "unknown_outcome")
        self.assertEqual(self.claim("quarantine"), [])
        self.assertEqual(self.call("reconcile", "foreign", rec, token=OTHER)[0], 403)

    def test_sequences_exact_echo_terminal_and_cancel(self):
        self.hb()
        l = self.claim()[0]["lease"]
        self.ok("events", "start", self.event(l, 2))
        b = dict(kind="output", payload=dict(seq=5, stream="stdout", text="🌍\0", truncated=False))
        e = self.event(l, 7, b)
        self.ok("events", "out", e)
        self.ok("events", "out", e)
        self.assertEqual(self.call("events", "bad", self.event(l, 8, b))[0], 409)
        self.sim.cancel("j")
        self.assertEqual(self.hb("cancel")["cancel_jobs"], ["j"])
        self.assertEqual(self.call("renew", "cancel-renew", dict(job_id="j", old_lease=l, requested_expires_at=1200))[0], 409)
        self.ok("events", "seen", self.event(l, 9, {"kind": "cancel_observed"}))
        self.assertEqual(self.sim.snapshot("j")["state"], "running")
        c = dict(job_id="j", lease=l, timestamp=self.now, body={"status": "succeeded", "value": {"kind": "pong"}})
        self.ok("complete", "done", c)
        self.assertEqual(self.call("reconcile", "overwrite", dict(job_id="j", historical_lease=l,
            outcome="unknown_outcome", reconciliation_id="rec"))[0], 409)
        self.assertEqual(self.sim.snapshot("j")["state"], "succeeded")

    def test_receipt_budget_boundary_and_no_commit(self):
        r = req("r", {"limit": 1})
        reply = response(r, {"jobs": []})
        rec = receipt_for("claim", r, reply)
        # Synthetic helper boundary; not an asserted legal operation.
        rec["padding"] = ""
        overhead = len(raw_encode(response(dict(r, request_id="x" * 64),
                              {"status": "found", "value": rec})))
        rec["padding"] = "x" * (MAX_JSON - overhead)
        self.assertEqual(budget(r, reply, rec), encode(reply))
        rec["padding"] += "x"
        with self.assertRaises(Rejected):
            budget(r, reply, rec)
        self.hb()
        l = self.claim()[0]["lease"]
        self.ok("events", "start", self.event(l))
        # Find a realistic request that fits but exceeds worst-case receipt cap.
        b = dict(kind="output", payload=dict(seq=2, stream="stdout", text="", truncated=False))
        r = req("big", self.event(l, 2, b))
        n = (MAX_JSON - len(raw_encode(r))) // 6
        b["payload"]["text"] = "\0" * n
        self.assertLessEqual(len(encode(r)), MAX_JSON)
        self.assertEqual(self.call("events", "big", r["payload"])[0], 413)
        self.assertEqual(self.sim.snapshot("j")["last"], 1)
        self.assertEqual(self.lookup("events", "big", l)[1], {"status": "missing"})
        self.assertNotIn(("device-a", "big"), self.sim.receipts)
        b["payload"]["text"] = "🌍\0"
        self.ok("events", "small", self.event(l, 2, b))
        self.assertEqual(self.lookup("events", "small", l)[0], 200)

    def test_receipt_count_admission_and_replay(self):
        self.hb()
        for i in range(MAX_RECEIPTS - 33):
            self.hb(f"hb-{i}")
        self.assertEqual(self.call("claim", "full", {"limit": 1})[0], 413)
        self.assertEqual(self.sim.snapshot("j")["state"], "queued")
        self.hb()
        self.assertEqual(self.lookup("heartbeat", "full")[1], {"status": "missing"})


class ArtifactTests(unittest.TestCase):
    def test_bounds_and_identity(self):
        a = Artifacts()
        l = dict(lease_id="l", fencing_token=1, expires_at=100)
        data = b"x" * ITEM
        grant = dict(grant_id="g", actor_id="a", agent_id="device-a", job_id="j", lease=l,
                     artifact=dict(artifact_id="x", size=ITEM, sha256=hashlib.sha256(data).hexdigest(),
                                   media_type="application/octet-stream"))
        def put(g, d=data, actor="a"):
            return a.put(g, actor, "device-a", "j", l, d, 1)
        self.assertEqual(put(grant), {"grant_id": "g", "artifact": grant["artifact"]})
        self.assertEqual(put(grant), put(grant))
        for i in range(1, 4):
            g = copy.deepcopy(grant)
            g["artifact"]["artifact_id"] = str(i)
            g["grant_id"] = "g-" + str(i)
            put(g)
        self.assertEqual(a.total, TOTAL)
        g = copy.deepcopy(grant)
        g["artifact"]["artifact_id"] = "over"
        g["grant_id"] = "g-over"
        with self.assertRaises(Rejected):
            put(g)
        with self.assertRaises(Rejected):
            put(grant, actor="other")
        with self.assertRaises(Rejected):
            put(grant, b"y" * ITEM)
        # Count boundary independent of aggregate bytes.
        a = Artifacts()
        g["artifact"].update(size=0, sha256=hashlib.sha256(b"").hexdigest())
        for i in range(COUNT):
            g["artifact"]["artifact_id"] = str(i)
            g["grant_id"] = "g-" + str(i)
            put(g, b"")
        g["artifact"]["artifact_id"] = "over"
        with self.assertRaises(Rejected):
            put(g, b"")
