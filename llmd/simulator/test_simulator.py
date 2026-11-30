import concurrent.futures
import copy
import http.client
import json
from pathlib import Path
import threading
import unittest

from simulator import DEVICES, MAX_JSON, MAX_REQUESTS, LoopbackServer, Simulator, synthetic_job


class Clock:
    now = 1000

    def __call__(self):
        return self.now


def request(rid, payload, agent="device-a", deadline=100000):
    return {"protocol_version": {"major": 0, "minor": 1}, "request_id": rid,
            "agent_id": agent, "deadline": deadline, "payload": payload}


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.sim = Simulator(clock=self.clock, lease_ms=100)
        self.sim.enqueue(synthetic_job("j1", "device-a", 10000))
        self.sim.enqueue(synthetic_job("j2", "device-a", 10000))
        self.sim.enqueue(synthetic_job("j3", "device-b", 10000))
        self.heartbeat()

    def call(self, route, req, auth=None):
        auth = DEVICES[req["agent_id"]] if auth is None else auth
        result = self.sim.handle(route, auth, json.dumps(req).encode())
        if result is None:
            return None
        status, data = result
        return status, json.loads(data)

    def ok(self, route, req):
        status, value = self.call(route, req)
        self.assertEqual(status, 200, value)
        self.assertEqual(value["protocol_version"], req["protocol_version"])
        self.assertEqual(value["request_id"], req["request_id"])
        self.assertEqual(value["agent_id"], req["agent_id"])
        return value["payload"]

    def err(self, route, req, code, status):
        self.assertEqual(self.call(route, req), (status, {"code": code}))

    def heartbeat(self, rid="hb", agent="device-a", accepting=True):
        return self.ok("heartbeat", request(rid, {"capabilities": ["ping"],
                                                  "accepting": accepting}, agent))

    def claim(self, rid="claim", agent="device-a"):
        return self.ok("claim", request(rid, {"limit": 1}, agent))["jobs"]

    def event(self, lease, seq=0, body=None):
        return {"job_id": "j1", "lease": copy.deepcopy(lease), "seq": seq,
                "timestamp": self.clock.now, "body": body or {"kind": "state",
                                                             "payload": "running"}}

    def complete(self, lease, body=None):
        return {"job_id": "j1", "lease": copy.deepcopy(lease),
                "timestamp": self.clock.now,
                "body": body or {"status": "succeeded", "value": {"kind": "pong"}}}

    def test_concurrent_claim(self):
        barrier = threading.Barrier(2)

        def claim(i):
            barrier.wait(timeout=5)
            return self.claim(f"c{i}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(claim, range(2)))
        self.assertEqual(sum(map(len, results)), 1)
        self.assertEqual(self.sim.snapshot("j1")["state"], "leased")
        self.assertEqual(self.sim.snapshot("j2")["state"], "queued")

    def test_lost_claim_and_dedup(self):
        self.sim.faults[("claim", "device-a", "lost")] = "drop_after"
        req = request("lost", {"limit": 1})
        self.assertIsNone(self.call("claim", req))
        first = self.ok("claim", req)
        self.assertEqual(first, self.ok("claim", req))
        self.assertEqual(first["jobs"][0]["lease"], self.sim.snapshot("j1")["lease"])
        self.assertEqual(self.claim("new-id"), [])
        self.err("claim", request("lost", {"limit": 0}), "conflict", 409)
        self.err("heartbeat", request("lost", {"capabilities": [], "accepting": False}),
                 "conflict", 409)

    def test_unavailable_before_commit(self):
        self.sim.faults[("claim", "device-a", "retry")] = "unavailable_before"
        self.err("claim", request("retry", {"limit": 1}), "unavailable", 503)
        self.assertEqual(self.sim.snapshot("j1")["state"], "queued")
        self.assertEqual(len(self.claim("retry")), 1)

    def test_expiry_and_quarantine(self):
        lease = self.claim()[0]["lease"]
        self.clock.now = lease["expires_at"]
        self.err("claim", request("claim", {"limit": 1}), "expired", 410)
        self.err("events", request("late", self.event(lease)), "expired", 410)
        self.assertEqual(self.sim.snapshot("j1")["state"], "unknown_outcome")
        self.assertEqual(self.claim("another"), [])
        self.assertEqual(self.sim.snapshot("j2")["state"], "queued")
        self.heartbeat("hb-b", "device-b")
        self.assertEqual(self.claim("claim-b", "device-b")[0]["request"]["job_id"], "j3")

    def test_stale_fence_and_wrong_agent(self):
        lease = self.claim()[0]["lease"]
        stale = dict(lease, fencing_token=lease["fencing_token"] + 1)
        self.err("events", request("stale", self.event(stale)), "conflict", 409)
        self.err("events", request("cross", self.event(lease), "device-b"), "forbidden", 403)
        self.assertEqual(self.call("claim", request("auth", {"limit": 1}), DEVICES["device-b"]),
                         (401, {"code": "unauthorized"}))
        self.assertEqual(self.sim.snapshot("j1")["state"], "leased")

    def test_events_output_and_immutable_terminal(self):
        lease = self.claim()[0]["lease"]
        running = self.event(lease)
        self.assertEqual(self.ok("events", request("start", running)), {"accepted": True})
        self.assertEqual(self.ok("events", request("start-again", running)), {"accepted": True})
        body = {"kind": "output", "payload": {"seq": 5, "stream": "stdout",
                                             "text": "sample", "truncated": False}}
        out = self.event(lease, 3, body)
        self.ok("events", request("out", out))
        changed = copy.deepcopy(out)
        changed["body"]["payload"]["text"] = "different"
        self.err("events", request("changed", changed), "conflict", 409)
        self.err("events", request("old-event", self.event(lease, 2, body)), "conflict", 409)
        self.err("events", request("old-stream", self.event(lease, 4, body)), "conflict", 409)
        stderr = copy.deepcopy(body)
        stderr["payload"]["stream"] = "stderr"
        self.ok("events", request("stderr", self.event(lease, 4, stderr)))
        done = self.complete(lease)
        self.sim.faults[("complete", "device-a", "done")] = "drop_after"
        self.assertIsNone(self.call("complete", request("done", done)))
        self.assertEqual(self.sim.snapshot("j1")["state"], "succeeded")
        self.assertEqual(self.ok("complete", request("done", done)), {"accepted": True})
        self.assertEqual(self.ok("complete", request("done-new", done)), {"accepted": True})
        self.err("complete", request("bad-terminal", self.complete(lease, {"status": "cancelled"})),
                 "conflict", 409)
        self.err("events", request("post-terminal", self.event(lease, 5, stderr)), "conflict", 409)
        self.assertEqual(self.ok("events", request("old-accepted", out)), {"accepted": True})
        self.assertEqual(self.sim.snapshot("j1")["state"], "succeeded")
        self.assertEqual(len(self.sim.snapshot("j1")["events"]), 3)
        second = self.claim("next")[0]
        self.assertEqual(second["request"]["job_id"], "j2")
        self.assertGreater(second["lease"]["fencing_token"], lease["fencing_token"])

    def test_cancellation_advisory(self):
        lease = self.claim()[0]["lease"]
        self.sim.cancel("j1")
        self.assertEqual(self.heartbeat("hb-cancel")["cancel_jobs"], ["j1"])
        self.assertEqual(self.sim.snapshot("j1")["state"], "leased")
        self.ok("events", request("cancel-seen", self.event(lease, 0, {"kind": "cancel_observed"})))
        self.assertEqual(self.sim.snapshot("j1")["state"], "leased")
        self.ok("complete", request("cancelled", self.complete(lease, {"status": "cancelled"})))
        self.assertEqual(self.sim.snapshot("j1")["state"], "cancelled")
        self.assertEqual(self.heartbeat("hb-done")["cancel_jobs"], [])
        self.sim.cancel("j2")
        self.assertEqual(self.sim.snapshot("j2")["state"], "cancelled")

    def test_encoded_size_and_strict_shape(self):
        lease = self.claim()[0]["lease"]
        self.ok("events", request("running", self.event(lease)))
        body = {"kind": "output", "payload": {"seq": 1, "stream": "stdout",
                                             "text": "\x00" * 16384, "truncated": False}}
        self.err("events", request("escaped", self.event(lease, 1, body)),
                 "quota_exceeded", 413)
        self.assertEqual(self.sim.snapshot("j1")["last_event"], 0)
        self.err("claim", request("boolean", {"limit": True}), "invalid_request", 400)
        self.err("claim", request("extra", {"limit": 1, "extra": 2}), "invalid_request", 400)
        self.err("claim", request("overflow", {"limit": 1}, deadline=1 << 53),
                 "invalid_request", 400)
        self.err("claim", request("expired", {"limit": 1}, deadline=self.clock.now),
                 "expired", 410)
        duplicate = b'{"agent_id":"device-a","agent_id":"device-b"}'
        self.assertEqual(self.sim.handle("claim", DEVICES["device-a"], duplicate)[0], 400)

    def test_restart_is_empty_and_old_fence_not_valid(self):
        lease = self.claim()[0]["lease"]
        self.sim = Simulator(clock=self.clock, lease_ms=100)
        self.err("events", request("unknown", self.event(lease)), "forbidden", 403)
        # Explicit re-seeding is a new scenario, not an automatic replay.
        self.sim.enqueue(synthetic_job("j1", "device-a", 10000))
        self.heartbeat()
        new_lease = self.claim()[0]["lease"]
        self.assertNotEqual(lease["lease_id"], new_lease["lease_id"])
        self.err("events", request("old-epoch", self.event(lease)), "conflict", 409)

    def test_claim_requires_heartbeat_and_capability(self):
        self.assertEqual(self.claim("no-hb", "device-b"), [])
        self.heartbeat("disabled", accepting=False)
        self.assertEqual(self.claim("disabled-claim"), [])
        self.ok("heartbeat", request("wrong-cap", {"capabilities": ["echo"], "accepting": True}))
        self.assertEqual(self.claim("cap-claim"), [])
        self.heartbeat("enabled")
        self.assertEqual(len(self.claim("enabled-claim")), 1)

    def test_cache_capacity_fails_closed_without_eviction(self):
        for i in range(MAX_REQUESTS - 1):
            self.heartbeat(f"hb-{i}")
        self.err("claim", request("too-many", {"limit": 1}), "quota_exceeded", 413)
        self.assertEqual(self.sim.snapshot("j1")["state"], "queued")
        self.heartbeat()  # existing positive replay still succeeds


class GoldenTests(unittest.TestCase):
    def test_golden_echo_exchange(self):
        fixture = json.loads(Path(__file__).with_name("golden.json").read_text(encoding="utf-8"))
        sim = Simulator(clock=lambda: fixture["clock"], lease_ms=fixture["lease_ms"])
        sim.epoch = fixture["epoch"]
        sim.enqueue(fixture["enqueue"])
        for exchange in fixture["exchanges"]:
            with self.subTest(route=exchange["route"], rid=exchange["request"]["request_id"]):
                route = exchange["route"].rsplit("/", 1)[1]
                status, response = sim.handle(route, DEVICES["device-a"],
                                              json.dumps(exchange["request"]).encode())
                self.assertEqual(status, exchange["status"])
                self.assertEqual(json.loads(response), exchange["response"])
        self.assertEqual(sim.snapshot("j1")["state"], "succeeded")


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.sim = Simulator(clock=self.clock, lease_ms=100)
        self.sim.enqueue(synthetic_job("j1", "device-a", 10000))
        self.server = LoopbackServer(self.sim)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def post(self, path, body, auth=DEVICES["device-a"]):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request("POST", path, body=body,
                         headers={"Authorization": auth, "Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_routes_and_lost_connection(self):
        hb = json.dumps(request("hb", {"capabilities": ["ping"], "accepting": True}))
        self.assertEqual(self.post("/v1/agent/heartbeat", hb)[0], 200)
        self.sim.faults[("claim", "device-a", "lost")] = "drop_after"
        claim = json.dumps(request("lost", {"limit": 1}))
        with self.assertRaises(http.client.RemoteDisconnected):
            self.post("/v1/agent/claim", claim)
        status, result = self.post("/v1/agent/claim", claim)
        self.assertEqual(status, 200)
        self.assertEqual(result["request_id"], "lost")
        lease = result["payload"]["jobs"][0]["lease"]
        self.assertEqual(lease, self.sim.snapshot("j1")["lease"])
        event = {"job_id": "j1", "lease": lease, "seq": 0, "timestamp": 1000,
                 "body": {"kind": "state", "payload": "running"}}
        complete = {"job_id": "j1", "lease": lease, "timestamp": 1000,
                    "body": {"status": "succeeded", "value": {"kind": "pong"}}}
        for route, payload in (("events", event), ("complete", complete)):
            status, ack = self.post("/v1/agent/" + route, json.dumps(request(route, payload)))
            self.assertEqual(status, 200)
            self.assertEqual(ack["payload"], {"accepted": True})

    def test_http_rejections(self):
        self.assertEqual(self.post("/v1/agent/claim", b"{}", "Bearer invalid")[0], 401)
        self.assertEqual(self.post("/v1/agent/claim", b"!" * (MAX_JSON + 1))[0], 413)
        self.assertEqual(self.post("/v1/agent/claim", b"{")[0], 400)
        self.assertEqual(self.post("/v1/agent/enqueue", b"{}")[0], 404)


if __name__ == "__main__":
    unittest.main()
