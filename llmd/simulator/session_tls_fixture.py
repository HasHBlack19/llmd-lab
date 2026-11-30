"""Fixed memory-only session wire oracle. Never launches a process or PTY."""
import argparse
import copy
import re
import time
from pathlib import Path

from https_v2 import HttpsV2Server
from simulator import Rejected, require, shape, identifier, number
from simulator_v2 import (AUTH, VERSION, ROUTES, ACTIVE, MAX_RECEIPTS, SimulatorV2,
                          strict_json, envelope, payload, lease, scope, correlated_error,
                          receipt_for, response, encode, budget, raw_encode)
from tls_fixture import make_pki

SID = "session-fixed"  # deterministic test input only; never assigned by server
LIVE_CAP = "terminal_open_live"
LIVE_RECEIPTS = 16384
LIVE_RESERVE = 32
LIVE_BYTES = 32 * 1024 * 1024
LIVE_BYTE_RESERVE = 256 * 1024
MODES = ("normal", "lost-before", "lost-after", "wrong-san")


def tagged(kind, **fields):
    return {"kind": kind, "payload": fields}


OPS = {
    "open": tagged("terminal_open", profile_id="personal-shell", rows=24, cols=80, ttl_ms=1000),
    "write": tagged("terminal_write", session_id=SID, write_id="write-fixed",
                    data={"encoding": "hex", "data": "00ff41"}),
    "read": tagged("terminal_read", session_id=SID, cursor=0, max_bytes=4),
    "resize": tagged("terminal_resize", session_id=SID, rows=30, cols=90),
    "close": tagged("terminal_close", session_id=SID),
}
RESULTS = {
    "open": tagged("terminal_opened", session_id=SID, expires_at=2000),
    "write": tagged("terminal_written", session_id=SID, write_id="write-fixed", bytes=3),
    "read": tagged("terminal_read", cursor=0, next_cursor=3,
                   data={"encoding": "hex", "data": "00ff41"}, eof=False),
    "resize": tagged("terminal_resized", session_id=SID, rows=30, cols=90),
    "close": tagged("terminal_closed", session_id=SID, state="stopped_verified"),
}
from finite_stat_tls_fixture import fixed_operation, fixed_result

for name in ("open", "write", "read", "resize", "close"):
    OPS[name + "-2"] = copy.deepcopy(OPS[name])
    RESULTS[name + "-2"] = copy.deepcopy(RESULTS[name])
OPS["stat"] = fixed_operation()
RESULTS["stat"] = fixed_result()
CAPS = list(dict.fromkeys(op["kind"] for op in OPS.values()))


def exact(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(exact(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(exact(x, y) for x, y in zip(a, b))
    return a == b


def session_payload(route, p, *, allow_live=False):
    if route != "complete":
        payload(route, p, allow_live=allow_live)
        return
    if allow_live and type(p) is dict and type(p.get("body")) is dict and p["body"].get("status") != "succeeded":
        payload(route, p, allow_live=allow_live)
        return
    shape(p, "job_id", "lease", "timestamp", "body")
    identifier(p["job_id"])
    lease(p["lease"])
    number(p["timestamp"])
    shape(p["body"], "status", "value")
    require(p["body"]["status"] == "succeeded")
    shape(p["body"]["value"], "kind", "payload")
    require(type(p["body"]["value"]["payload"]) is dict)


def validate_real_read(value):
    shape(value, "kind", "payload")
    require(value["kind"] == "terminal_read", "conflict")
    v = value["payload"]
    shape(v, "cursor", "next_cursor", "data", "eof")
    shape(v["data"], "encoding", "data")
    encoded = v["data"]["data"]
    require(v["data"]["encoding"] == "hex" and type(v["cursor"]) is int and v["cursor"] == 0
            and type(v["next_cursor"]) is int and v["eof"] is False
            and isinstance(encoded, str) and re.fullmatch(r"(?:[0-9a-f]{2}){1,256}", encoded),
            "conflict")
    raw = bytes.fromhex(encoded)
    require(v["next_cursor"] == len(raw)
            and (b"LLMD_OK\r\n" in raw or b"LLMD_OK\n" in raw), "conflict")


class SessionFixture(SimulatorV2):
    def __init__(self, mode="normal", clock=None, *, live=False, live_writes=1, policy_end_at=None, live_step_ms=0, real_acceptance=False):
        require(mode in MODES)
        require(type(live) is bool and type(live_writes) is int and 1 <= live_writes <= 1500)
        # Explicit deterministic test only; each step remains below AUTH freshness.
        number(live_step_ms, 25000)
        require(live or (live_writes == 1 and policy_end_at is None and live_step_ms == 0))
        if policy_end_at is not None:
            number(policy_end_at)
            require(policy_end_at > 0)
        require(not live_step_ms or clock is None)
        self.live_mode, self.policy_end_at, self.live_step_ms = live, policy_end_at, live_step_ms
        self.receipt_limit = LIVE_RECEIPTS if live else MAX_RECEIPTS
        self.receipt_bytes = 0
        self.mode = mode
        self.tick = 1000
        self.clock_failed = False
        self.deterministic = clock is None
        self.ttl = 1000 if self.deterministic else 30000
        super().__init__(clock=clock or (lambda: self.tick),
                         lease_ms=100 if self.deterministic else 10000)
        deadline = self.now() + (99000 if self.deterministic else 120000)
        self.ops, self.results = copy.deepcopy(OPS), copy.deepcopy(RESULTS)
        require(not real_acceptance or (not live and clock is not None and mode == "normal"))
        self.real_acceptance = real_acceptance
        if real_acceptance:
            self.ops.pop("stat")
            self.results.pop("stat")
            data = b"printf 'LLMD_%s\\n' OK\n"
            for suffix in ("", "-2"):
                self.ops["write" + suffix]["payload"]["data"]["data"] = data.hex()
                self.results["write" + suffix]["payload"]["bytes"] = len(data)
                self.ops["read" + suffix]["payload"]["max_bytes"] = 256
                # No canned read result exists for the real acceptance route.
                del self.results["read" + suffix]
        if live:
            for jid in ("open", "open-2"):
                self.ops[jid] = tagged(LIVE_CAP, profile_id="personal-shell", rows=24, cols=80)
            self.ops = dict(list(self.ops.items())[:2] + [
                (f"write-{i}", tagged("terminal_write", session_id=SID, write_id=f"write-{i}",
                                     data={"encoding": "hex", "data": "00ff41"}))
                for i in range(3, live_writes + 2)] + list(self.ops.items())[2:])
            for jid in self.ops:
                if jid not in self.results:
                    self.results[jid] = tagged("terminal_written", session_id=SID, write_id=jid, bytes=3)
        for jid, op in self.ops.items():
            op = copy.deepcopy(op)
            if op["kind"] == "terminal_open":
                op["payload"]["ttl_ms"] = self.ttl
            req = dict(protocol_version=VERSION, request_id="job-" + jid,
                       agent_id="device-a", job_id=jid, deadline=deadline,
                       operation=op)
            self.jobs[jid] = dict(request=req, actor="actor-a", state=("waiting" if live and jid != "open" else "queued"),
                                  lease=None, history=[], events={}, last=0,
                                  streams={}, completion=None, cancel=False,
                                  reconciliations={})

    def now(self):
        now = self.clock()
        number(now)
        if now < self.last_now:
            self.clock_failed = True
        require(not self.clock_failed, "expired")
        self.last_now = now
        return now

    def expire(self, now):
        super().expire(now)
        for suffix in ("", "-2"):
            opening = self.jobs["open" + suffix]
            close = self.jobs["close" + suffix]
            if opening["state"] == "succeeded" and close["state"] != "succeeded":
                expiry = self.end(opening["completion"]["body"]["value"]["payload"])
                if ((expiry is not None and now >= expiry) or not self.fresh("actor-a", "device-a", now)
                        or any(j["cancel"] for j in self.jobs.values())
                        or (self.live_mode and (any(j["state"] in ("unknown_outcome", "failed", "timed_out", "cancelled")
                                                   for j in self.jobs.values())
                            or (opening.get("ack_pending") and now >= opening["lease"]["expires_at"])))):
                    opening["quarantined"] = True

    def end(self, value):
        return value["policy_end_at"] if self.live_mode else value["expires_at"]

    def enqueue(self, actor, req):
        raise Rejected("forbidden")

    def opening(self, jid):
        return self.jobs["open-2" if jid.endswith("-2") else "open"]

    def live(self, jid, now):
        opening = self.opening(jid)
        require(opening["state"] == "succeeded" and not opening["cancel"], "conflict")
        require(not opening.get("ack_pending", False) and
                not opening.get("quarantined", False), "conflict")
        value = opening["completion"]["body"]["value"]["payload"]
        end = self.end(value)
        require(end is None or now < end, "expired")
        close = self.jobs["close-2" if jid.endswith("-2") else "close"]
        require(close["state"] != "succeeded", "conflict")
        return value

    def fresh(self, actor, agent, now):
        hb = self.heartbeats.get(agent)
        return (hb is not None and hb[0] == actor and hb[2]["accepting"]
                and now - hb[1] < 30000)

    def apply(self, route, actor, agent, p, now):
        if route == "claim":
            if actor != "actor-a" or agent != "device-a" or not self.fresh(actor, agent, now):
                return {"jobs": []}
            pending = next((j for j in self.jobs.values() if j["state"] != "succeeded"), None)
            if pending is None or pending["state"] not in ("queued", "waiting"):
                return {"jobs": []}
            op = pending["request"]["operation"]
            jid = pending["request"]["job_id"]
            if op["kind"] not in self.heartbeats[agent][2]["capabilities"]:
                return {"jobs": []}
            if any(j["cancel"] for j in self.jobs.values()):
                return {"jobs": []}
            if op["kind"] not in ("terminal_open", LIVE_CAP, "files_stat"):
                try:
                    value = self.live(jid, now)
                except Rejected:
                    return {"jobs": []}
                op["payload"]["session_id"] = value["session_id"]
            if self.live_mode and op["kind"] == LIVE_CAP and self.policy_end_at is not None:
                if now >= self.policy_end_at:
                    return {"jobs": []}
                pending["request"]["deadline"] = min(pending["request"]["deadline"], self.policy_end_at)
            if pending["state"] == "waiting":
                pending["state"] = "queued"
                pending["request"]["deadline"] = now + self.lease_ms
                if self.policy_end_at is not None and op["kind"] != "files_stat":
                    pending["request"]["deadline"] = min(pending["request"]["deadline"], self.policy_end_at)
            result = super().apply(route, actor, agent, p, now)
            if result["jobs"]:
                pending["claimed_at"] = now
                if op["kind"] not in ("terminal_open", LIVE_CAP, "files_stat"):
                    end = self.end(value)
                    if end is not None:
                        pending["lease"]["expires_at"] = min(pending["lease"]["expires_at"], end)
                    pending["history"] = [copy.deepcopy(pending["lease"])]
            return result
        if route in ("events", "complete", "renew"):
            jid, old = scope(route, p)
            j = self.jobs.get(jid)
            require(j is not None and j["actor"] == actor and
                    j["request"]["agent_id"] == agent, "forbidden")
            require(exact(j["lease"], old), "conflict")
            require(now < old["expires_at"], "expired")
            require(not j["cancel"] and self.fresh(actor, agent, now), "conflict")
            op = j["request"]["operation"]
            if op["kind"] not in ("terminal_open", LIVE_CAP, "files_stat"):
                bound = self.live(jid, now)
                require(op["payload"]["session_id"] == bound["session_id"], "conflict")
                if route == "renew":
                    end = self.end(bound)
                    require(end is None or p["requested_expires_at"] <= end, "expired")
            if route == "complete":
                if self.live_mode and p["body"]["status"] != "succeeded":
                    return super().apply(route, actor, agent, p, now)
                value = p["body"]["value"]
                if j["completion"] is not None:
                    require(exact(j["completion"], p), "conflict")
                    return {"accepted": True}
                require(j["state"] == "running", "conflict")
                if op["kind"] == LIVE_CAP:
                    require(value["kind"] == "terminal_opened_live", "conflict")
                    v = value["payload"]
                    require(set(v) == {"session_id", "policy_end_at"}, "conflict")
                    identifier(v["session_id"])
                    end = v["policy_end_at"]
                    if end is not None:
                        number(end)
                        require(now < end, "expired")
                    require(exact(end, self.policy_end_at), "conflict")
                    for previous in ("open", "open-2"):
                        old_open = self.jobs[previous]["completion"]
                        if old_open is not None:
                            require(v["session_id"] != old_open["body"]["value"]["payload"]["session_id"], "conflict")
                elif op["kind"] == "terminal_open":
                    require(value["kind"] == "terminal_opened", "conflict")
                    v = value["payload"]
                    require(set(v) == {"session_id", "expires_at"}, "conflict")
                    identifier(v["session_id"])
                    number(v["expires_at"])
                    # The client supplies the actual locally minted ID and deadline.
                    # Issuance must be inside this opening job's active interval.
                    require(j["claimed_at"] + self.ttl <= v["expires_at"] <= now + self.ttl
                            and now < v["expires_at"], "conflict")
                    for previous in ("open", "open-2"):
                        old_open = self.jobs[previous]["completion"]
                        if old_open is not None:
                            require(v["session_id"] != old_open["body"]["value"]["payload"]["session_id"],
                                    "conflict")
                elif self.real_acceptance and op["kind"] == "terminal_read":
                    validate_real_read(value)
                else:
                    expected = copy.deepcopy(self.results[jid])
                    if "session_id" in expected["payload"]:
                        expected["payload"]["session_id"] = bound["session_id"]
                    require(exact(value, expected), "conflict")
                j.update(state="succeeded", completion=copy.deepcopy(p))
                if jid == "open" and self.mode == "lost-after":
                    j["ack_pending"] = True
                return {"accepted": True}
        return super().apply(route, actor, agent, p, now)

    def handle(self, route, auth, raw):
        req = None
        try:
            require(route in ROUTES)
            req = strict_json(raw)
            identity = AUTH.get(auth)
            require(identity is not None, "unauthorized")
            actor, agent = identity
            envelope(req)
            require(agent == req["agent_id"], "unauthorized")
            session_payload(route, req["payload"], allow_live=self.live_mode)
            with self.lock:
                now = self.now()
                self.expire(now)
                key = (agent, req["request_id"])
                old = self.receipts.get(key)
                if route == "receipt":
                    require(now < req["deadline"], "expired")
                    p = req["payload"]
                    target = self.receipts.get((agent, p["original_request_id"]))
                    if target is None:
                        return 200, encode(response(req, {"status": "missing"}))
                    owner, orig_route, orig, _, rec = target
                    require(owner == actor, "forbidden")
                    require(orig_route == p["route"] and
                            scope(orig_route, orig["payload"]) == (p["job_id"], p["lease"]),
                            "conflict")
                    data = encode(response(req, {"status": "found", "value": rec}))
                    # Fixture delivery gate only; not evidence of client grant activation.
                    if orig_route == "complete" and orig["payload"]["job_id"] == "open":
                        self.jobs["open"]["ack_pending"] = False
                    return 200, data
                if old is not None:
                    owner, orig_route, orig, data, _ = old
                    require(owner == actor, "forbidden")
                    require(orig_route == route and exact(orig, req), "conflict")
                    return 200, data
                require(now < req["deadline"], "expired")
                require(len(self.receipts) < self.receipt_limit, "quota_exceeded")
                if route in ("heartbeat", "claim") or (self.live_mode and route == "reconcile"):
                    require(len(self.receipts) < self.receipt_limit - LIVE_RESERVE, "quota_exceeded")
                if route in ("events", "complete") or (self.live_mode and route == "renew"):
                    p = req["payload"]
                    j = self.jobs.get(p["job_id"])
                    require(j is not None and j["actor"] == actor and
                            j["request"]["agent_id"] == agent, "forbidden")
                    old_lease = p["old_lease"] if route == "renew" else p["lease"]
                    require(j["lease"] == old_lease, "conflict")
                    if route != "renew" or self.live_mode:
                        require(now < req["deadline"] <= old_lease["expires_at"], "expired")
                    if route != "renew":
                        require(p["timestamp"] < req["deadline"], "expired")
                # Bounded copy of mutable job/heartbeat state, not receipt history.
                # Rollback all mutation-specific changes if validation/budget fails.
                prior = self.jobs, self.heartbeats, self.fence
                if self.live_mode:
                    # Only the selected job can mutate; immutable historical jobs are shared.
                    self.jobs, self.heartbeats = self.jobs.copy(), self.heartbeats.copy()
                    if route == "claim":
                        selected = next((k for k, j in self.jobs.items() if j["state"] != "succeeded"), None)
                    else:
                        selected = req["payload"].get("job_id")
                    if selected in self.jobs:
                        self.jobs[selected] = copy.deepcopy(self.jobs[selected])
                else:
                    self.jobs, self.heartbeats = copy.deepcopy(self.jobs), copy.deepcopy(self.heartbeats)
                try:
                    value = self.apply(route, actor, agent, req["payload"], now)
                    reply = response(req, value)
                    rec = receipt_for(route, req, reply)
                    data = budget(req, reply, rec)
                    charge = len(data) + len(raw_encode(rec)) + len(raw_encode(req))
                    if self.live_mode:
                        limit = LIVE_BYTES - (LIVE_BYTE_RESERVE if route in ("heartbeat", "claim", "reconcile") else 0)
                        require(self.receipt_bytes + charge <= limit, "quota_exceeded")
                    if (route == "complete" and req["payload"]["job_id"] == "open"
                            and self.mode == "lost-before"):
                        self.jobs, self.heartbeats, self.fence = prior
                        return None  # validated, but no mutation or receipt committed
                except BaseException:
                    self.jobs, self.heartbeats, self.fence = prior
                    raise
                self.receipts[key] = (actor, route, copy.deepcopy(req), data, rec)
                self.receipt_bytes += charge
                # Fixture clock advances only after an accepted NEW mutation.
                if route == "complete" and req["payload"]["job_id"] in ("open", "open-2"):
                    if self.deterministic and not self.live_mode:
                        self.tick += 100
                    if req["payload"]["job_id"] == "open" and self.mode == "lost-after":
                        return None
                if self.live_mode and self.live_step_ms and route == "complete":
                    if (self.jobs[req["payload"]["job_id"]]["request"]["operation"]["kind"] == "terminal_write"
                            and req["payload"]["body"]["status"] == "succeeded"):
                        self.tick += self.live_step_ms
                if (self.deterministic and not self.live_mode and route == "heartbeat" and actor == "actor-a"
                        and req["request_id"] == "expire-session"):
                    self.tick = max(self.tick, 2000)
                if self.faults.pop((route, req["request_id"]), None) == "drop_after":
                    return None
                return 200, data
        except Rejected as exc:
            return correlated_error(req, exc.code)
        except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
            return correlated_error(req, "invalid_request")



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("mode", choices=MODES, default="normal", nargs="?")
    parser.add_argument("--integration-clock", action="store_true")
    parser.add_argument("--real-acceptance", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--live-writes", type=int, default=1)
    parser.add_argument("--policy-end-at", type=int)
    parser.add_argument("--live-step-ms", type=int, default=0)
    args = parser.parse_args()
    root = args.directory
    _, cert, key = make_pki(root, "DNS:wrong.invalid" if args.mode == "wrong-san"
                            else "IP:127.0.0.1")
    with HttpsV2Server(SessionFixture(args.mode, clock=(lambda: time.time_ns() // 1000000)
                                      if args.integration_clock else None, live=args.live,
                                      live_writes=args.live_writes, policy_end_at=args.policy_end_at,
                                      live_step_ms=args.live_step_ms, real_acceptance=args.real_acceptance), cert, key) as server:
        tmp = root / "ready.tmp"
        tmp.write_text(str(server.server_port), encoding="ascii")
        tmp.replace(root / "ready")
        server.serve_forever()


if __name__ == "__main__":
    main()
