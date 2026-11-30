import concurrent.futures
import hashlib
import http.client
import json
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from artifact_fixture import ArtifactFixture, CAP
from https_simulator import HttpsLoopbackServer
from simulator import DEVICES, MAX_SAFE, Rejected, Simulator, synthetic_job
from test_simulator import Clock, request
from tls_fixture import make_pki


class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.ca, cls.cert, cls.key = make_pki(cls.temp.name)

    def setUp(self):
        self.clock = Clock()
        self.sim = Simulator(clock=self.clock, lease_ms=100)
        self.server = HttpsLoopbackServer(self.sim, self.cert, self.key)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.shutdown)
        self.ctx = ssl.create_default_context(cafile=str(self.ca))

    def exchange(self, route, req, *, host="127.0.0.1", context=None, auth=None,
                 raw=None):
        conn = http.client.HTTPSConnection(host, self.server.server_port,
                                           context=context or self.ctx, timeout=5)
        try:
            conn.request("POST", "/v1/agent/" + route,
                         body=json.dumps(req).encode() if raw is None else raw,
                         headers={"Content-Type": "application/json",
                                  "Authorization": auth or DEVICES["device-a"]})
            reply = conn.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()

    def heartbeat(self):
        return self.exchange("heartbeat", request("hb", {"capabilities": ["ping", "echo"],
                                                         "accepting": True}))

    def test_verified_tls_and_rejections(self):
        self.assertEqual(self.heartbeat()[0], 200)
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.exchange("heartbeat", request("bad", {}), context=ssl.create_default_context())
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.exchange("heartbeat", request("bad", {}), host="localhost")
        self.assertEqual(self.exchange("heartbeat", request("bad", {}), auth="Bearer wrong")[0], 401)

    def test_golden_echo_over_tls(self):
        fixture = json.loads(Path(__file__).with_name("golden.json").read_text())
        self.clock.now = fixture["clock"]
        self.sim.lease_ms = fixture["lease_ms"]
        self.sim.epoch = fixture["epoch"]
        self.sim.enqueue(fixture["enqueue"])
        for exchange in fixture["exchanges"]:
            route = exchange["route"].rsplit("/", 1)[1]
            self.assertEqual(self.exchange(route, exchange["request"]),
                             (exchange["status"], exchange["response"]))
        self.assertEqual(self.sim.snapshot("j1")["state"], "succeeded")

    def test_ping_lost_claim_reply_and_concurrent_poll(self):
        self.sim.enqueue(synthetic_job("j1", "device-a", 10000))
        self.sim.enqueue(synthetic_job("j2", "device-a", 10000))
        self.heartbeat()
        self.sim.faults["claim", "device-a", "lost"] = "drop_after"
        claim = request("lost", {"limit": 1})
        with self.assertRaises((http.client.RemoteDisconnected, ConnectionError)):
            self.exchange("claim", claim)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(lambda i: self.exchange("claim", request(
                f"other-{i}", {"limit": 1})), range(2)))
        self.assertTrue(all(v["payload"]["jobs"] == [] for _, v in replies))
        status, reply = self.exchange("claim", claim)
        self.assertEqual(status, 200)
        lease = reply["payload"]["jobs"][0]["lease"]
        self.assertEqual(self.exchange("claim", request("lost", {"limit": 0}))[0], 409)
        event = {"job_id": "j1", "lease": lease, "timestamp": self.clock.now,
                 "seq": 0, "body": {"kind": "state", "payload": "running"}}
        self.assertEqual(self.exchange("events", request("start", event))[0], 200)
        completion = {"job_id": "j1", "lease": lease, "timestamp": self.clock.now,
                      "body": {"status": "succeeded", "value": {"kind": "pong"}}}
        self.sim.faults["complete", "device-a", "done"] = "drop_after"
        done = request("done", completion)
        with self.assertRaises((http.client.RemoteDisconnected, ConnectionError)):
            self.exchange("complete", done)
        self.assertEqual(self.exchange("complete", done)[1]["payload"], {"accepted": True})
        self.assertEqual(self.sim.snapshot("j1")["state"], "succeeded")

    def test_expired_lease_quarantines_and_rejects_late_new_result(self):
        self.sim.enqueue(synthetic_job("j1", "device-a", 10000))
        self.sim.enqueue(synthetic_job("j2", "device-a", 10000))
        self.heartbeat()
        _, reply = self.exchange("claim", request("claim", {"limit": 1}))
        lease = reply["payload"]["jobs"][0]["lease"]
        self.clock.now = lease["expires_at"]
        completion = {"job_id": "j1", "lease": lease, "timestamp": self.clock.now,
                      "body": {"status": "unknown_outcome"}}
        self.assertEqual(self.exchange("complete", request("late", completion))[0], 410)
        self.assertEqual(self.sim.snapshot("j1")["state"], "unknown_outcome")
        self.assertEqual(self.exchange("claim", request("new", {"limit": 1}))[1]
                         ["payload"]["jobs"], [])

    def test_hostile_json_and_encoded_limit(self):
        valid = request("valid", {"limit": 1})
        for raw in (b'{"a":1,"a":2}', b'\xff', b'{"x":NaN}',
                    b'[' * 1500 + b']' * 1500):
            self.assertEqual(self.exchange("claim", valid, raw=raw)[0], 400)
        self.assertEqual(self.exchange("claim", request("unsafe", {"limit": 1},
                                                        deadline=MAX_SAFE + 1))[0], 400)
        self.assertEqual(self.exchange("claim", valid, raw=b" " * 65537)[0], 413)


class ArtifactTests(unittest.TestCase):
    def test_bounded_receipts(self):
        store = ArtifactFixture()
        data = b"fixture"
        args = dict(grant={"action": "write", "identity": ("a", "j", "x"),
                           "expires_at": 100, "max_bytes": CAP},
                    agent="a", job="j", artifact="x", data=data, size=len(data),
                    digest=hashlib.sha256(data).hexdigest(), now=1)
        receipt = store.put(**args)
        self.assertEqual(store.put(**args), receipt)
        self.assertEqual(store.total, len(data))
        for change, error in (({"now": 100}, "expired"),
                              ({"agent": "b"}, "forbidden"),
                              ({"size": CAP + 1}, "quota_exceeded"),
                              ({"digest": "0" * 64}, "conflict"),
                              ({"data": b"changed", "digest": hashlib.sha256(b"changed").hexdigest()},
                               "conflict")):
            with self.assertRaises(Rejected) as caught:
                store.put(**(args | change))
            self.assertEqual(caught.exception.code, error)
