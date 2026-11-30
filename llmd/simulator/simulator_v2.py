"""Memory-only G1 v0.2 reference for synthetic jobs, no execution."""
import copy
import json
import re
import secrets
import threading

from simulator import (Rejected, require, shape, number, identifier, boolean,
                       operation, wall_time, ERRORS, MAX_JSON, MAX_SAFE)

VERSION = {"major": 0, "minor": 2}
ROUTES = ("heartbeat", "claim", "events", "complete", "renew", "receipt", "reconcile")
SCOPED = ("events", "complete", "renew", "reconcile")
KINDS = ("ping", "echo", "system.status", "terminal_open", "terminal_write",
         "terminal_read", "terminal_resize", "terminal_close", "files_list",
         "files_search", "files_stat", "files_read", "files_write", "process_start",
         "process_status", "process_stop", "browser_batch")
# Only fixture credentials. Actor identity is derived, not supplied in JSON.
AUTH = {"Bearer llmd-test-a": ("actor-a", "device-a"),
        "Bearer llmd-test-b": ("actor-b", "device-b"),
        "Bearer llmd-test-other": ("actor-other", "device-a"),
        "Bearer llmd-test-vector": ("actor-vector", "agent")}
STATUS = {"invalid_request": 400, "unsupported_version": 400, "unauthorized": 401,
          "forbidden": 403, "conflict": 409, "expired": 410, "quota_exceeded": 413,
          "unavailable": 503, "internal": 500}
ACTIVE = ("leased", "running")
MAX_RECEIPTS = 256
MAX_JOBS = 32
MAX_EVENTS = 64


def raw_encode(obj):
    try:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise Rejected("invalid_request") from None


def encode(obj):
    data = raw_encode(obj)
    require(len(data) <= MAX_JSON, "quota_exceeded")
    return data


def strict_json(raw):
    require(len(raw) <= MAX_JSON, "quota_exceeded")

    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out)
            out[k] = v
        return out

    def integer(s):
        require(re.fullmatch(r"0|[1-9][0-9]*", s) and len(s) <= 16)
        n = int(s)
        number(n)
        return n

    def invalid(_):
        raise Rejected("invalid_request")

    def check(v, depth):
        require(depth <= 64)
        if isinstance(v, str):
            v.encode("utf-8")
        elif isinstance(v, dict):
            for k, item in v.items():
                k.encode("utf-8")
                check(item, depth + 1)
        elif isinstance(v, list):
            for item in v:
                check(item, depth + 1)

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_int=integer, parse_float=invalid, parse_constant=invalid)
        check(value, 0)
        return value
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise Rejected("invalid_request") from None


def positive(v):
    number(v)
    require(v > 0)


def lease(v):
    shape(v, "lease_id", "fencing_token", "expires_at")
    identifier(v["lease_id"])
    positive(v["fencing_token"])
    positive(v["expires_at"])


def version(v):
    shape(v, "major", "minor")
    number(v["major"], 65535)
    number(v["minor"], 65535)
    require(v == VERSION, "unsupported_version")


def envelope(req):
    shape(req, "protocol_version", "request_id", "agent_id", "deadline", "payload")
    identifier(req["request_id"])
    identifier(req["agent_id"])
    number(req["deadline"])
    version(req["protocol_version"])


def scope(route, p):
    if route in SCOPED:
        return p["job_id"], p[{"renew": "old_lease", "reconcile": "historical_lease"}.get(route, "lease")]
    return None, None


def payload(route, p, *, allow_live=False):
    if route == "heartbeat":
        shape(p, "capabilities", "accepting")
        caps = p["capabilities"]
        require(type(caps) is list and all(type(k) is str and (k in KINDS or (allow_live and k == "terminal_open_live")) for k in caps))
        require(len(caps) == len(set(caps)))
        boolean(p["accepting"])
    elif route == "claim":
        shape(p, "limit")
        number(p["limit"], 65535)
        require(p["limit"] == 1, "quota_exceeded")
    elif route == "receipt":
        shape(p, "route", "original_request_id", "job_id", "lease")
        require(p["route"] in ROUTES and p["route"] != "receipt")
        identifier(p["original_request_id"])
        if p["route"] in SCOPED:
            identifier(p["job_id"])
            lease(p["lease"])
        else:
            require(p["job_id"] is None and p["lease"] is None)
    elif route == "renew":
        shape(p, "job_id", "old_lease", "requested_expires_at")
        identifier(p["job_id"])
        lease(p["old_lease"])
        number(p["requested_expires_at"])
        require(p["requested_expires_at"] > p["old_lease"]["expires_at"])
    elif route == "reconcile":
        shape(p, "job_id", "historical_lease", "outcome", "reconciliation_id")
        identifier(p["job_id"])
        lease(p["historical_lease"])
        identifier(p["reconciliation_id"])
        require(p["outcome"] == "unknown_outcome")
    elif route in ("events", "complete"):
        shape(p, "job_id", "lease", "timestamp", "body",
              *("seq",) if route == "events" else ())
        identifier(p["job_id"])
        lease(p["lease"])
        number(p["timestamp"])
        b = p["body"]
        require(type(b) is dict)
        if route == "events":
            positive(p["seq"])
            k = b.get("kind")
            if k == "cancel_observed":
                shape(b, "kind")
            elif k == "state":
                shape(b, "kind", "payload")
                require(b["payload"] == "running")
            elif k == "output":
                shape(b, "kind", "payload")
                c = b["payload"]
                shape(c, "seq", "stream", "text", "truncated")
                positive(c["seq"])
                require(c["stream"] in ("stdout", "stderr") and type(c["text"]) is str)
                require(len(c["text"].encode("utf-8")) <= 16384, "quota_exceeded")
                boolean(c["truncated"])
            else:
                raise Rejected("invalid_request")
        else:
            k = b.get("status")
            if k == "succeeded":
                shape(b, "status", "value")
                # G1 simulator accepts synthetic results only; no effectful jobs admitted.
                operation(b["value"], result=True)
            elif k == "failed":
                shape(b, "status", "value")
                shape(b["value"], "code")
                require(b["value"]["code"] in ERRORS)
            else:
                shape(b, "status")
                require(k in ("cancelled", "timed_out", "unknown_outcome"))
    else:
        raise Rejected("invalid_request")


def response(req, value):
    return dict(protocol_version=VERSION, request_id=req["request_id"],
                agent_id=req["agent_id"], payload=value)


def correlated_error(req, code):
    try:
        identifier(req["request_id"])
        identifier(req["agent_id"])
        return STATUS[code], encode(response(req, {"code": code}))
    except (Rejected, KeyError, TypeError):
        # Malformed envelope cannot be correlated. Client must treat it as ambiguous.
        return STATUS[code], encode({"code": code})


def receipt_for(route, req, reply):
    original = copy.deepcopy(req)
    original["payload"] = {"route": route, "payload": original["payload"]}
    inner = copy.deepcopy(reply)
    inner["payload"] = {"route": route, "payload": inner["payload"]}
    return {"original": original, "reply": inner}


def budget(req, reply, receipt):
    """Full response AND worst-case lookup envelope, before state commit."""
    normal = encode(reply)
    lookup = dict(req, request_id="x" * 64)
    encode(response(lookup, {"status": "found", "value": receipt}))
    return normal


class SimulatorV2:
    def __init__(self, clock=wall_time, lease_ms=30000):
        positive(lease_ms)
        self.clock, self.lease_ms = clock, lease_ms
        self.lock = threading.Lock()
        self.epoch = secrets.token_hex(8)
        self.jobs, self.heartbeats, self.receipts, self.faults = {}, {}, {}, {}
        self.fence, self.last_now = 0, 0

    def now(self):
        now = self.clock()
        number(now)
        self.last_now = max(self.last_now, now)
        return self.last_now

    def expire(self, now):
        for j in self.jobs.values():
            if j["state"] == "queued" and now >= j["request"]["deadline"]:
                j["state"] = "timed_out"
            elif j["state"] in ACTIVE and now >= j["lease"]["expires_at"]:
                j["state"] = "unknown_outcome"

    def enqueue(self, actor, req):
        req = copy.deepcopy(req)
        shape(req, "protocol_version", "request_id", "agent_id", "job_id", "deadline", "operation")
        version(req["protocol_version"])
        for k in ("request_id", "agent_id", "job_id"):
            identifier(req[k])
        number(req["deadline"])
        operation(req["operation"])  # deliberately synthetic only
        require((actor, req["agent_id"]) in AUTH.values(), "forbidden")
        encode(req)
        with self.lock:
            now = self.now()
            self.expire(now)
            require(now < req["deadline"], "expired")
            require(req["job_id"] not in self.jobs, "conflict")
            require(len(self.jobs) < MAX_JOBS, "quota_exceeded")
            self.jobs[req["job_id"]] = dict(request=req, actor=actor, state="queued",
                lease=None, history=[], events={}, last=0, streams={}, completion=None,
                cancel=False, reconciliations={})

    def cancel(self, jid):
        with self.lock:
            self.expire(self.now())
            j = self.jobs[jid]
            if j["state"] == "queued":
                j["state"] = "cancelled"
            elif j["state"] in ACTIVE:
                j["cancel"] = True

    def snapshot(self, jid):
        with self.lock:
            self.expire(self.now())
            return copy.deepcopy(self.jobs[jid])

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
            payload(route, req["payload"])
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
                    return 200, encode(response(req, {"status": "found", "value": rec}))
                if old is not None:
                    owner, orig_route, orig, data, _ = old
                    require(owner == actor, "forbidden")
                    require(orig_route == route and orig == req, "conflict")
                    return 200, data
                require(now < req["deadline"], "expired")
                require(len(self.receipts) < MAX_RECEIPTS, "quota_exceeded")
                if route in ("heartbeat", "claim"):
                    require(len(self.receipts) < MAX_RECEIPTS - 32, "quota_exceeded")
                # Bounded copy of mutable job/heartbeat state, not receipt history.
                # Rollback all mutation-specific changes if validation/budget fails.
                prior = self.jobs, self.heartbeats, self.fence
                self.jobs, self.heartbeats = copy.deepcopy(self.jobs), copy.deepcopy(self.heartbeats)
                try:
                    value = self.apply(route, actor, agent, req["payload"], now)
                    reply = response(req, value)
                    rec = receipt_for(route, req, reply)
                    data = budget(req, reply, rec)
                except BaseException:
                    self.jobs, self.heartbeats, self.fence = prior
                    raise
                self.receipts[key] = (actor, route, copy.deepcopy(req), data, rec)
                if self.faults.pop((route, req["request_id"]), None) == "drop_after":
                    return None
                return 200, data
        except Rejected as exc:
            return correlated_error(req, exc.code)
        except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
            return correlated_error(req, "invalid_request")

    def apply(self, route, actor, agent, p, now):
        owned = [j for j in self.jobs.values() if j["request"]["agent_id"] == agent]
        if route == "heartbeat":
            self.heartbeats[agent] = (actor, now, p)
            return {"server_time": now, "cancel_jobs": [
                j["request"]["job_id"] for j in owned if j["actor"] == actor
                and j["state"] in ACTIVE and j["cancel"]]}
        if route == "claim":
            hb = self.heartbeats.get(agent)
            if (not hb or hb[0] != actor or now - hb[1] >= 30000 or not hb[2]["accepting"]
                    or any(j["state"] in (*ACTIVE, "unknown_outcome") for j in owned)):
                return {"jobs": []}
            for j in owned:
                if (j["actor"] != actor or j["state"] != "queued" or
                        j["request"]["operation"]["kind"] not in hb[2]["capabilities"]):
                    continue
                self.fence += 1
                positive(self.fence)
                grant = dict(lease_id=f"v2-{self.epoch}-{self.fence}", fencing_token=self.fence,
                             expires_at=min(now + self.lease_ms, j["request"]["deadline"]))
                j.update(state="leased", lease=grant, history=[copy.deepcopy(grant)])
                return {"jobs": [{"request": j["request"], "lease": grant}]}
            return {"jobs": []}
        jid, old = scope(route, p)
        j = self.jobs.get(jid)
        require(j is not None and j["actor"] == actor and j["request"]["agent_id"] == agent,
                "forbidden")
        if route == "reconcile":
            require(old in j["history"], "conflict")
            require(j["state"] == "unknown_outcome", "conflict")
            rid = p["reconciliation_id"]
            require(rid in j["reconciliations"] or len(j["reconciliations"]) < MAX_EVENTS,
                    "quota_exceeded")
            require(rid not in j["reconciliations"] or j["reconciliations"][rid] == p,
                    "conflict")
            j["reconciliations"][rid] = p
            return {k: p[k] for k in ("job_id", "historical_lease", "reconciliation_id")} | {"accepted": True}
        require(j["lease"] == old, "conflict")
        # Only the exact original envelope may replay after expiry (handled above).
        # A new request ID must not turn a historical event into a fresh mutation.
        require(now < old["expires_at"], "expired")
        if route == "events" and p["seq"] in j["events"]:
            require(j["events"][p["seq"]] == p, "conflict")
            return {"accepted": True}
        if route == "complete" and j["completion"] is not None:
            require(j["completion"] == p, "conflict")
            return {"accepted": True}
        require(j["state"] in ACTIVE, "conflict")
        if route == "renew":
            require(not j["cancel"], "conflict")
            approved = min(p["requested_expires_at"], j["request"]["deadline"], now + self.lease_ms)
            require(approved > old["expires_at"], "conflict")
            require(len(j["history"]) < MAX_EVENTS, "quota_exceeded")
            j["lease"] = dict(old, expires_at=approved)
            j["history"].append(copy.deepcopy(j["lease"]))
            return {"job_id": jid, "old_lease": old, "approved_expires_at": approved}
        if route == "events":
            require(p["seq"] > j["last"], "conflict")
            require(len(j["events"]) < MAX_EVENTS, "quota_exceeded")
            b = p["body"]
            if b["kind"] == "state":
                require(j["state"] == "leased", "conflict")
                j["state"] = "running"
            elif b["kind"] == "output":
                require(j["state"] == "running", "conflict")
                c = b["payload"]
                require(c["seq"] > j["streams"].get(c["stream"], 0), "conflict")
                j["streams"][c["stream"]] = c["seq"]
            else:
                require(j["cancel"], "conflict")
            j["last"] = p["seq"]
            j["events"][p["seq"]] = p
        else:
            b = p["body"]
            if b["status"] == "succeeded":
                require(j["state"] == "running", "conflict")
                op = j["request"]["operation"]
                result = b["value"]
                require(result["kind"] == ("pong" if op["kind"] == "ping" else op["kind"]),
                        "conflict")
                if op["kind"] == "echo":
                    require(result["payload"] == op["payload"], "conflict")
            j.update(state=b["status"], completion=p)
        return {"accepted": True}
