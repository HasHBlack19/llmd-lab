"""Deterministic fixed session oracle; no local effects."""
import copy
import http.client
import ssl
import tempfile
import threading
import unittest

from session_tls_fixture import CAPS, OPS, RESULTS, LIVE_CAP, SessionFixture
from simulator import Rejected
from simulator_v2 import VERSION, encode, strict_json
from https_v2 import HttpsV2Server
from tls_fixture import make_pki


class RealAcceptanceFixtureTests(unittest.TestCase):
    def test_real_fixture_uses_bounded_fixed_operations(self):
        with self.assertRaises(Rejected):
            SessionFixture(real_acceptance=True)
        with self.assertRaises(Rejected):
            SessionFixture(clock=lambda: 1000, live=True, real_acceptance=True)
        fixture = SessionFixture(clock=lambda: 1000, real_acceptance=True)
        self.assertEqual(len(fixture.ops), 10)
        self.assertEqual(fixture.ops["write"]["payload"]["data"]["data"],
                         b"printf 'LLMD_%s\\n' OK\n".hex())

    def test_real_read_rejects_command_echo_and_invalid_cursors(self):
        from session_tls_fixture import validate_real_read
        def result(data):
            return dict(kind="terminal_read", payload=dict(cursor=0, next_cursor=len(data),
                        data=dict(encoding="hex", data=data.hex()), eof=False))
        value = result(b"LLMD_OK\r\n")
        validate_real_read(value)
        for bad in (result(b"printf 'LLMD_%s\\n' OK\r\n"), result(b"LLMD_OK")):
            with self.assertRaises(Rejected):
                validate_real_read(bad)
        value["payload"]["cursor"] = False
        with self.assertRaises(Rejected):
            validate_real_read(value)


class SessionTests(unittest.TestCase):
    def call(self, route, rid, p, auth="Bearer llmd-test-a", deadline=None):
        if deadline is None:
            deadline = p["lease"]["expires_at"] if route in ("events", "complete") else 100000
        req = dict(protocol_version=VERSION, request_id=rid, agent_id="device-a",
                   deadline=deadline, payload=p)
        out = self.s.handle(route, auth, encode(req))
        if out is None:
            return None
        status, data = out
        reply = strict_json(data)
        self.assertEqual(reply["request_id"], rid)
        return status, reply["payload"]

    def heartbeat(self, rid):
        return self.call("heartbeat", rid, {"capabilities": CAPS, "accepting": True})

    def start(self, jid):
        j = self.call("claim", "claim-" + jid, {"limit": 1})[1]["jobs"][0]
        expected = copy.deepcopy(OPS[jid])
        if "session_id" in expected["payload"] and jid.endswith("-2"):
            expected["payload"]["session_id"] = "actual-second"
        self.assertEqual(j["request"]["operation"], expected)
        p = dict(job_id=jid, lease=j["lease"], timestamp=j["lease"]["expires_at"] - 100)
        self.assertEqual(self.call("events", "run-" + jid, dict(
            p, seq=1, body={"kind": "state", "payload": "running"}))[0], 200)
        value = copy.deepcopy(RESULTS[jid])
        if jid == "open-2":
            value["payload"].update(session_id="actual-second", expires_at=2100)
        elif jid.endswith("-2") and "session_id" in value["payload"]:
            value["payload"]["session_id"] = "actual-second"
        return dict(p, body={"status": "succeeded", "value": value})

    def test_normal(self):
        self.s = SessionFixture()
        self.heartbeat("hb")
        for jid in OPS:
            p = self.start(jid)
            self.assertEqual(self.call("claim", "parallel-" + jid, {"limit": 1})[1]["jobs"], [])
            if jid == "open-2":
                reused = copy.deepcopy(p)
                reused["body"]["value"]["payload"]["session_id"] = "session-fixed"
                self.assertEqual(self.call("complete", "reuse-id", reused)[0], 409)
            self.assertEqual(p["lease"]["expires_at"], 1100 if jid == "open" else (1300 if jid in ("write-2", "read-2", "resize-2", "close-2", "stat") else 1200))
            bad = copy.deepcopy(p)
            bad["body"]["value"]["payload"]["extra"] = True
            self.assertEqual(self.call("complete", "bad-" + jid, bad)[0], 409)
            self.assertEqual(self.call("complete", "other-" + jid, p,
                                       "Bearer llmd-test-other")[0], 403)
            self.assertEqual(self.call("complete", "done-" + jid, p)[0], 200)
            self.assertEqual(self.call("complete", "done-" + jid, p)[0], 200)
            self.assertEqual(self.call("complete", "done-" + jid, bad)[0], 409)
            if jid == "read":
                typed = copy.deepcopy(p)
                typed["body"]["value"]["payload"]["eof"] = 0
                self.assertEqual(self.call("complete", "done-" + jid, typed)[0], 409)
        self.assertEqual(self.call("claim", "empty", {"limit": 1})[1]["jobs"], [])
        with self.assertRaises(Rejected):
            self.s.enqueue("actor-a", OPS["open"])

    def test_ambiguity_and_historical_receipt(self):
        for mode in ("lost-before", "lost-after"):
            self.s = SessionFixture(mode)
            self.heartbeat("hb")
            p = self.start("open")
            self.assertEqual(self.call("complete", "foreign", p, "Bearer llmd-test-other")[0], 403)
            self.assertEqual(self.call("complete", "bad-deadline", p, deadline=100000)[0], 410)
            self.assertIsNone(self.call("complete", "done", p))
            query = dict(route="complete", original_request_id="done",
                         job_id="open", lease=p["lease"])
            self.assertEqual(self.call("claim", "before-lookup", {"limit": 1})[1]["jobs"], [])
            wrong = dict(query, lease=dict(query["lease"], fencing_token=999))
            if mode == "lost-after":
                self.assertEqual(self.call("receipt", "wrong-fence", wrong)[0], 409)
                self.assertEqual(self.call("receipt", "wrong-actor", query,
                                           "Bearer llmd-test-other")[0], 403)
                self.assertEqual(self.call("claim", "still-blocked", {"limit": 1})[1]["jobs"], [])
            result = self.call("receipt", "lookup", query)[1]
            self.assertEqual(result["status"], "found" if mode == "lost-after" else "missing")
            if mode == "lost-after":
                self.assertEqual(result["value"]["original"]["payload"]["payload"], p)
                self.assertEqual(self.call("receipt", "foreign", query,
                                           "Bearer llmd-test-other")[0], 403)
            if mode == "lost-after":
                jobs = self.call("claim", "recovered", {"limit": 1})[1]["jobs"]
                self.assertEqual(jobs[0]["request"]["operation"], OPS["write"])
            else:
                self.assertEqual(self.call("claim", "blocked", {"limit": 1})[1]["jobs"], [])
            self.heartbeat("expire-session")
            self.assertEqual(self.call("claim", "expired", {"limit": 1})[1]["jobs"], [])
            if mode == "lost-before":
                self.assertEqual(self.s.snapshot("open")["state"], "unknown_outcome")

    def test_expiry_and_no_skip(self):
        self.s = SessionFixture()
        self.call("heartbeat", "write-only", {"capabilities": ["terminal_write"],
                                             "accepting": True})
        self.assertEqual(self.call("claim", "no-skip", {"limit": 1})[1]["jobs"], [])
        self.heartbeat("hb")
        p = self.start("open")
        self.assertEqual(self.call("complete", "done", p)[0], 200)
        self.assertEqual(self.heartbeat("tick")[1]["server_time"], 1100)
        self.heartbeat("expire-session")
        self.assertEqual(self.call("claim", "expired", {"limit": 1})[1]["jobs"], [])

    def test_injected_clock_and_rollback(self):
        clock = [5000]
        self.s = SessionFixture(clock=lambda: clock[0])
        self.heartbeat("hb")
        j = self.call("claim", "claim", {"limit": 1})[1]["jobs"][0]
        self.assertEqual(j["request"]["operation"]["payload"]["ttl_ms"], 30000)
        self.assertEqual(j["lease"]["expires_at"], 15000)
        p = dict(job_id="open", lease=j["lease"], timestamp=5000)
        self.assertEqual(self.call("events", "run", dict(
            p, seq=1, body={"kind": "state", "payload": "running"}))[0], 200)
        clock[0] = 5010
        done = dict(p, body={"status": "succeeded", "value": {
            "kind": "terminal_opened", "payload": {
                "session_id": "broker-issued-id", "expires_at": 35005}}})
        self.assertEqual(self.call("complete", "done", done)[0], 200)
        j = self.call("claim", "follow", {"limit": 1})[1]["jobs"][0]
        self.assertEqual(j["request"]["operation"]["payload"]["session_id"], "broker-issued-id")
        clock[0] = 5009
        self.assertEqual(self.heartbeat("rollback")[0], 410)
        clock[0] = 5011
        self.assertEqual(self.heartbeat("later")[0], 410)


    def test_real_two_sessions_and_read_rejection_is_atomic(self):
        self.s = SessionFixture(clock=lambda: 1000, real_acceptance=True)
        self.assertEqual(self.heartbeat("hb")[0], 200)
        expected_order = [name + suffix for suffix in ("", "-2")
                          for name in ("open", "write", "read", "resize", "close")]
        self.assertEqual(list(self.s.ops), expected_order)
        for jid in expected_order:
            claimed = self.call("claim", "claim-" + jid, {"limit": 1})[1]["jobs"]
            self.assertEqual(len(claimed), 1)
            j = claimed[0]
            self.assertEqual(j["request"]["job_id"], jid)
            op = j["request"]["operation"]
            sid = "second-real" if jid.endswith("-2") else "first-real"
            p = dict(job_id=jid, lease=j["lease"], timestamp=1000)
            self.assertEqual(self.call("events", "run-" + jid, dict(
                p, seq=1, body={"kind": "state", "payload": "running"}))[0], 200)
            self.assertEqual(self.call("claim", "parallel-" + jid, {"limit": 1})[1]["jobs"], [])
            if op["kind"] == "terminal_open":
                self.assertEqual(op["payload"]["ttl_ms"], 30000)
                value = dict(kind="terminal_opened", payload=dict(session_id=sid, expires_at=31000))
                if jid.endswith("-2"):
                    reused = copy.deepcopy(value)
                    reused["payload"]["session_id"] = "first-real"
                    bad = dict(p, body=dict(status="succeeded", value=reused))
                    self.assertEqual(self.call("complete", "reuse-real-id", bad)[0], 409)
            elif op["kind"] == "terminal_read":
                self.assertEqual(op["payload"], dict(session_id=sid, cursor=0, max_bytes=256))
                self.assertNotIn(jid, self.s.results)

                def read(raw, **overrides):
                    body = dict(cursor=0, next_cursor=len(raw),
                                data=dict(encoding="hex", data=raw.hex()), eof=False)
                    body.update(overrides)
                    return dict(kind="terminal_read", payload=body)

                value = read(b"printf 'LLMD_%s\\n' OK\r\n" + b"LLMD_" + b"OK\r\n")
                invalid = [
                    read(b""), read(b"printf 'LLMD_%s\\n' OK\r\n"),
                    read(b"LLMD_"), read(b"LLMD_OK"), read(b"LLMD_OK\r"),
                    read(b"LLMD_OK\n", eof=True), read(b"LLMD_OK\n", cursor=1),
                    read(b"LLMD_OK\n", next_cursor=7),
                    read(b"LLMD_OK\n", next_cursor=True),
                    read(b"x" * 249 + b"LLMD_OK\n"),
                    read(b"LLMD_OK\n", data=dict(encoding="utf8", data="LLMD_OK\n")),
                    read(b"LLMD_OK\n", data=dict(encoding="hex", data="4C4c4d445f4f4b0a")),
                ]
                before = copy.deepcopy(self.s.jobs)
                for n, bad_value in enumerate(invalid):
                    bad_id = f"bad-{jid}-{n}"
                    bad = dict(p, body=dict(status="succeeded", value=bad_value))
                    self.assertEqual(self.call("complete", bad_id, bad)[0], 409)
                    self.assertEqual(self.s.jobs, before)
                    self.assertNotIn(("device-a", bad_id), self.s.receipts)
                    self.assertEqual(self.call("claim", "blocked-" + bad_id, {"limit": 1})[1]["jobs"], [])
                failed = dict(p, body=dict(status="failed"))
                self.assertGreaterEqual(self.call("complete", "failed-" + jid, failed)[0], 400)
                self.assertEqual(self.s.jobs, before)
                good = dict(p, body=dict(status="succeeded", value=value))
                wrong = dict(good, lease=dict(p["lease"], fencing_token=999))
                self.assertEqual(self.call("complete", "fence-" + jid, wrong)[0], 409)
                self.assertEqual(self.call("complete", "actor-" + jid, good,
                                           "Bearer llmd-test-other")[0], 403)
                self.assertEqual(self.call("complete", "late-" + jid, good,
                                           deadline=p["lease"]["expires_at"] + 1)[0], 410)
                self.assertEqual(self.s.jobs, before)
            else:
                self.assertEqual(op["payload"]["session_id"], sid)
                value = copy.deepcopy(self.s.results[jid])
                value["payload"]["session_id"] = sid
                if op["kind"] == "terminal_write":
                    self.assertEqual(op["payload"]["data"]["data"], b"printf 'LLMD_%s\\n' OK\n".hex())
                if op["kind"] == "terminal_close":
                    bad_value = copy.deepcopy(value)
                    bad_value["payload"]["state"] = "unknown"
                    bad = dict(p, body=dict(status="succeeded", value=bad_value))
                    self.assertEqual(self.call("complete", "unverified-" + jid, bad)[0], 409)
                    self.assertEqual(self.call("claim", "no-next-" + jid, {"limit": 1})[1]["jobs"], [])
            done = dict(p, body=dict(status="succeeded", value=value))
            self.assertEqual(self.call("complete", "done-" + jid, done)[0], 200)
            self.assertEqual(self.call("complete", "done-" + jid, done)[0], 200)
        self.assertEqual(self.call("claim", "finished", {"limit": 1})[1]["jobs"], [])
        self.assertTrue(all(j["state"] == "succeeded" for j in self.s.jobs.values()))


class LiveTests(unittest.TestCase):
    call = SessionTests.call
    def live_hb(self, rid, accepting=True, caps=None):
        return self.call("heartbeat", rid, {"capabilities": CAPS + [LIVE_CAP] if caps is None else caps,
                                             "accepting": accepting}, deadline=self.s.tick + 1000)

    def claim_live(self, rid):
        return self.call("claim", rid, {"limit": 1}, deadline=self.s.tick + 1000)

    def start_live(self, rid):
        jobs = self.claim_live("claim-" + rid)[1]["jobs"]
        self.assertEqual(len(jobs), 1)
        j = jobs[0]
        p = dict(job_id=j["request"]["job_id"], lease=j["lease"], timestamp=self.s.tick)
        self.assertEqual(self.call("events", "run-" + rid, dict(
            p, seq=1, body={"kind": "state", "payload": "running"}))[0], 200)
        return j, p

    def done(self, rid, p, value):
        return self.call("complete", "done-" + rid, dict(p, body={"status": "succeeded", "value": value}))

    def open_live(self, mode="normal", end=None, writes=1, step=0):
        self.s = SessionFixture(mode, live=True, live_writes=writes, policy_end_at=end, live_step_ms=step)
        self.live_hb("legacy", caps=CAPS)
        self.assertEqual(self.claim_live("no-cap")[1]["jobs"], [])
        self.assertEqual(self.live_hb("cap")[0], 200)
        j, p = self.start_live("open")
        self.assertEqual(j["request"]["operation"], {"kind": LIVE_CAP,
            "payload": {"profile_id": "personal-shell", "rows": 24, "cols": 80}})
        value = {"kind": "terminal_opened_live", "payload": {"session_id": "live-id", "policy_end_at": end}}
        bad = copy.deepcopy(value)
        del bad["payload"]["policy_end_at"]
        self.assertEqual(self.done("missing", p, bad)[0], 409)
        bad = copy.deepcopy(value)
        bad["payload"]["policy_end_at"] = True
        self.assertEqual(self.done("bool", p, bad)[0], 400)
        bad = {"kind": "terminal_opened", "payload": {"session_id": "live-id", "expires_at": 2000}}
        self.assertEqual(self.done("bounded", p, bad)[0], 409)
        out = self.done("open", p, value)
        if mode == "normal":
            self.assertEqual(out[0], 200)
        else:
            self.assertIsNone(out)
        return p, value

    def test_explicit_live_and_long_workload(self):
        self.s = SessionFixture()
        self.assertEqual(self.live_hb("unsupported")[0], 400)
        self.open_live(writes=1025, step=350)
        first_tick = self.s.tick
        for i in range(1025):
            self.assertEqual(self.live_hb(f"hb-{i}")[0], 200)
            j, p = self.start_live(f"op-{i}")
            self.assertEqual(j["request"]["operation"]["payload"]["session_id"], "live-id")
            self.assertLessEqual(j["lease"]["expires_at"], self.s.tick + self.s.lease_ms)
            result = copy.deepcopy(self.s.results[p["job_id"]])
            result["payload"]["session_id"] = "live-id"
            self.assertEqual(self.done(f"op-{i}", p, result)[0], 200)
            if i == 0:
                old = copy.deepcopy(p), copy.deepcopy(result)
        self.assertGreater(self.s.tick - first_tick, 300000)
        self.assertGreater(len(self.s.receipts), 4096)
        # Historical exact replay has no new effect or clock advance.
        before = self.s.tick
        self.assertEqual(self.done("op-0", *old)[0], 200)
        self.assertEqual(self.s.tick, before)
        self.assertEqual(self.live_hb("end-hb")[0], 200)
        for name in ("read", "resize", "close"):
            j, p = self.start_live(name)
            self.assertEqual(p["job_id"], name)
            result = copy.deepcopy(self.s.results[name])
            if "session_id" in result["payload"]:
                result["payload"]["session_id"] = "live-id"
            self.assertEqual(self.done(name, p, result)[0], 200)

    def test_live_end_stale_disable_and_loss(self):
        for cause in ("end", "stale", "disable", "cancel", "lost-after", "lost-before"):
            with self.subTest(cause=cause):
                p, value = self.open_live(mode=cause if cause.startswith("lost-") else "normal",
                                          end=1200 if cause == "end" else None)
                if cause == "end":
                    self.s.tick = 1200
                elif cause == "stale":
                    self.s.tick += 30000
                elif cause == "disable":
                    self.live_hb("disable", accepting=False)
                elif cause == "cancel":
                    self.s.jobs["open"]["cancel"] = True
                else:
                    self.assertEqual(self.claim_live("before-receipt")[1]["jobs"], [])
                    self.s.tick += 100
                    lookup = dict(route="complete", original_request_id="done-open", job_id="open", lease=p["lease"])
                    out = self.call("receipt", "lookup", lookup, deadline=self.s.tick + 1000)
                    self.assertEqual(out[1]["status"], "found" if cause == "lost-after" else "missing")
                self.live_hb("fresh")
                self.assertEqual(self.claim_live("blocked")[1]["jobs"], [])

    def test_live_tls_opt_in_and_exact_wire(self):
        with tempfile.TemporaryDirectory() as root:
            ca, cert, key = make_pki(root)
            self.s = SessionFixture(live=True)
            with HttpsV2Server(self.s, cert, key) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    ctx = ssl.create_default_context(cafile=str(ca))
                    def post(route, rid, payload, deadline=2000):
                        req = dict(protocol_version=VERSION, request_id=rid, agent_id="device-a",
                                   deadline=deadline, payload=payload)
                        conn = http.client.HTTPSConnection("127.0.0.1", server.server_port,
                                                           context=ctx, timeout=5)
                        try:
                            conn.request("POST", "/v2/agent/" + route, encode(req),
                                         {"Content-Type": "application/json",
                                          "Authorization": "Bearer llmd-test-a"})
                            res = conn.getresponse()
                            return res.status, strict_json(res.read())["payload"]
                        finally:
                            conn.close()
                    self.assertEqual(post("heartbeat", "legacy", {"capabilities": CAPS, "accepting": True})[0], 200)
                    self.assertEqual(post("claim", "no-live", {"limit": 1})[1]["jobs"], [])
                    self.assertEqual(post("heartbeat", "live", {"capabilities": CAPS + [LIVE_CAP], "accepting": True})[0], 200)
                    status, result = post("claim", "claim", {"limit": 1})
                    self.assertEqual(status, 200)
                    j = result["jobs"][0]
                    self.assertEqual(j["request"]["operation"], {"kind": LIVE_CAP,
                        "payload": {"profile_id": "personal-shell", "rows": 24, "cols": 80}})
                    p = dict(job_id="open", lease=j["lease"], timestamp=1000)
                    self.assertEqual(post("events", "running", dict(p, seq=1,
                        body={"kind": "state", "payload": "running"}), j["lease"]["expires_at"])[0], 200)
                    value = {"kind": "terminal_opened_live", "payload": {"session_id": "tls-id", "policy_end_at": None}}
                    self.assertEqual(post("complete", "done", dict(p, body={"status": "succeeded", "value": value}),
                                          j["lease"]["expires_at"])[0], 200)
                    self.assertEqual(post("claim", "next", {"limit": 1})[1]["jobs"][0]["request"]["operation"]["payload"]["session_id"], "tls-id")
                finally:
                    server.shutdown()
                    thread.join(5)
                    self.assertFalse(thread.is_alive())

    def test_live_quota_preserves_active_completion(self):
        from session_tls_fixture import LIVE_BYTES, LIVE_BYTE_RESERVE
        self.open_live()
        j, p = self.start_live("write")
        # Inject serialized accounting near the admission boundary, not heap exhaustion.
        self.s.receipt_bytes = LIVE_BYTES - LIVE_BYTE_RESERVE
        self.assertEqual(self.live_hb("quota")[0], 413)
        self.assertEqual(self.claim_live("no-new")[0], 413)
        result = copy.deepcopy(self.s.results["write"])
        result["payload"]["session_id"] = "live-id"
        self.assertEqual(self.done("write", p, result)[0], 200)
        self.assertNotIn(("device-a", "quota"), self.s.receipts)
        self.assertEqual(self.done("write", p, result)[0], 200)

    def test_live_lost_after_before_opening_bound(self):
        # Inject clock to avoid deterministic tick jump consuming the entire short lease.
        now = [1000]
        self.s = SessionFixture("lost-after", clock=lambda: now[0], live=True)
        self.live_hb("hb")
        j, p = self.start_live("open")
        value = {"kind": "terminal_opened_live", "payload": {"session_id": "live-id", "policy_end_at": None}}
        self.assertIsNone(self.done("open", p, value))
        self.assertEqual(self.claim_live("blocked")[1]["jobs"], [])
        query = dict(route="complete", original_request_id="done-open", job_id="open", lease=p["lease"])
        self.assertEqual(self.call("receipt", "lookup", query)[1]["status"], "found")
        self.assertEqual(len(self.claim_live("after")[1]["jobs"]), 1)


if __name__ == "__main__":
    unittest.main()
