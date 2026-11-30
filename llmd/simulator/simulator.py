"""LLMD v0.1 synthetic loopback queue. No execution or production credentials."""
import argparse
import copy
import http.server
import json
import re
import secrets
import socket
import threading
import time

MAX_JSON = 65536
MAX_SAFE = (1 << 53) - 1
MAX_JOBS = 32
MAX_REQUESTS = 512
MAX_EVENTS = 128
KINDS = ("ping", "echo", "system.status")
DEVICES = {"device-a": "Bearer llmd-test-a", "device-b": "Bearer llmd-test-b"}
VERSION = {"major": 0, "minor": 1}
ROUTES = ("heartbeat", "claim", "events", "complete")
ERRORS = ("invalid_request", "unsupported_version", "unauthorized", "forbidden",
          "conflict", "expired", "quota_exceeded", "unavailable", "internal",
          "unknown_outcome", "cancelled", "timed_out")
STATUS = {"invalid_request": 400, "unsupported_version": 400, "unauthorized": 401,
          "forbidden": 403, "conflict": 409, "expired": 410, "quota_exceeded": 413,
          "unavailable": 503, "internal": 500}
ACTIVE = ("leased", "running")


class Rejected(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code="invalid_request"):
    if not condition:
        raise Rejected(code)


def shape(obj, *keys):
    require(type(obj) is dict and set(obj) == set(keys))


def number(value, maximum=MAX_SAFE):
    require(type(value) is int and 0 <= value <= maximum)


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value))


def boolean(value):
    require(type(value) is bool)


def string(value, maximum):
    require(type(value) is str)
    require(len(value.encode("utf-8")) <= maximum, "quota_exceeded")


def version(value):
    shape(value, "major", "minor")
    number(value["major"], 65535)
    number(value["minor"], 65535)
    require(value == VERSION, "unsupported_version")


def tagged(obj, tag, values):
    require(type(obj) is dict and obj.get(tag) in values)
    return obj[tag]


def operation(obj, result=False):
    kinds = ("pong", "echo", "system.status") if result else KINDS
    kind = tagged(obj, "kind", kinds)
    if kind == "echo":
        shape(obj, "kind", "payload")
        shape(obj["payload"], "text")
        string(obj["payload"]["text"], 4096)
    elif result and kind == "system.status":
        shape(obj, "kind", "payload")
        shape(obj["payload"], "accepting", "active_job_limit")
        boolean(obj["payload"]["accepting"])
        number(obj["payload"]["active_job_limit"], 65535)
        require(obj["payload"]["active_job_limit"] == 1)
    else:
        shape(obj, "kind")
    return kind


def envelope(obj, job=False):
    shape(obj, "protocol_version", "request_id", "agent_id", "deadline",
          *("job_id", "operation") if job else ("payload",))
    version(obj["protocol_version"])
    identifier(obj["request_id"])
    identifier(obj["agent_id"])
    number(obj["deadline"])
    if job:
        identifier(obj["job_id"])
        operation(obj["operation"])


def lease_shape(obj):
    shape(obj, "lease_id", "fencing_token", "expires_at")
    identifier(obj["lease_id"])
    number(obj["fencing_token"])
    require(obj["fencing_token"] > 0)
    number(obj["expires_at"])


def payload_shape(route, p):
    if route == "heartbeat":
        shape(p, "capabilities", "accepting")
        caps = p["capabilities"]
        require(type(caps) is list)
        require(len(caps) <= 3, "quota_exceeded")
        require(all(x in KINDS for x in caps))
        require(len(set(caps)) == len(caps))
        boolean(p["accepting"])
    elif route == "claim":
        shape(p, "limit")
        number(p["limit"], 65535)
        require(p["limit"] == 1, "quota_exceeded")
    else:
        keys = ["job_id", "lease", "timestamp", "body"]
        if route == "events":
            keys.append("seq")
        shape(p, *keys)
        identifier(p["job_id"])
        lease_shape(p["lease"])
        number(p["timestamp"])
        body = p["body"]
        if route == "events":
            number(p["seq"])
            kind = tagged(body, "kind", ("state", "output", "cancel_observed"))
            if kind == "cancel_observed":
                shape(body, "kind")
            else:
                shape(body, "kind", "payload")
                value = body["payload"]
                if kind == "state":
                    require(value in ("queued", "leased", "running", "succeeded",
                                      "failed", "cancelled", "timed_out", "unknown_outcome"))
                else:
                    shape(value, "seq", "stream", "text", "truncated")
                    number(value["seq"])
                    require(value["stream"] in ("stdout", "stderr"))
                    string(value["text"], 16384)
                    boolean(value["truncated"])
        else:
            kind = tagged(body, "status", ("succeeded", "failed", "cancelled",
                                           "timed_out", "unknown_outcome"))
            if kind in ("succeeded", "failed"):
                shape(body, "status", "value")
                if kind == "succeeded":
                    operation(body["value"], result=True)
                else:
                    shape(body["value"], "code")
                    require(body["value"]["code"] in ERRORS)
            else:
                shape(body, "status")


def encode(obj):
    try:
        data = json.dumps(obj, ensure_ascii=False, allow_nan=False,
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise Rejected("invalid_request") from None
    require(len(data) <= MAX_JSON, "quota_exceeded")
    return data


def decode(data):
    require(len(data) <= MAX_JSON, "quota_exceeded")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result

    def bad_constant(_):
        raise Rejected("invalid_request")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=bad_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise Rejected("invalid_request") from None


def wall_time():
    return time.time_ns() // 1_000_000


class Simulator:
    """All queue, cursors, dedup and fault state are process-local and bounded."""

    def __init__(self, clock=wall_time, lease_ms=30000, faults=None):
        number(lease_ms)
        require(lease_ms > 0)
        self.clock = clock
        self.lease_ms = lease_ms
        self.lock = threading.Lock()
        self.epoch = secrets.token_hex(8)
        self.jobs = {}
        self.devices = {}
        self.cache = {}
        self.fence = 0
        self.faults = dict(faults or {})
        require(len(self.faults) <= MAX_REQUESTS)
        self.last_now = 0

    def now(self):
        current = self.clock()
        number(current)
        self.last_now = max(self.last_now, current)
        return self.last_now

    def expire(self, now):
        for job in self.jobs.values():
            if job["state"] == "queued" and now >= job["request"]["deadline"]:
                job["state"] = "timed_out"
            elif job["state"] in ACTIVE and now >= job["lease"]["expires_at"]:
                job["state"] = "unknown_outcome"

    def enqueue(self, request):
        """Trusted test harness only; never exposed over HTTP."""
        request = copy.deepcopy(request)
        envelope(request, job=True)
        encode(request)
        with self.lock:
            now = self.now()
            self.expire(now)
            require(request["agent_id"] in DEVICES, "forbidden")
            require(now < request["deadline"], "expired")
            jid = request["job_id"]
            require(jid not in self.jobs, "conflict")
            require(len(self.jobs) < MAX_JOBS, "quota_exceeded")
            self.jobs[jid] = dict(request=request, state="queued", lease=None,
                                  events={}, last_event=-1, cursors={},
                                  completion=None, cancel=False)

    def cancel(self, job_id):
        """Queued cancellation is final; active cancellation is advisory."""
        with self.lock:
            self.expire(self.now())
            job = self.jobs.get(job_id)
            require(job is not None, "forbidden")
            if job["state"] == "queued":
                job["state"] = "cancelled"
            elif job["state"] in ACTIVE:
                job["cancel"] = True

    def snapshot(self, job_id):
        with self.lock:
            self.expire(self.now())
            return copy.deepcopy(self.jobs[job_id])

    def handle(self, route, auth, data):
        """Return (status, encoded body); None means intentional lost reply."""
        try:
            require(route in ROUTES)
            # Reject unknown credentials before parsing any body.
            require(auth in DEVICES.values(), "unauthorized")
            req = decode(data)
            envelope(req)
            agent = req["agent_id"]
            require(agent in DEVICES and secrets.compare_digest(auth, DEVICES[agent]),
                    "unauthorized")
            canonical = encode(req)
            key = (agent, req["request_id"])
            fault_key = (route, *key)
            with self.lock:
                now = self.now()
                self.expire(now)
                require(now < req["deadline"], "expired")
                old = self.cache.get(key)
                if old is not None:
                    old_route, old_req, status, response, claimed_id = old
                    require(old_route == route and old_req == canonical, "conflict")
                    if claimed_id is not None:
                        job = self.jobs[claimed_id]
                        require(now < job["lease"]["expires_at"], "expired")
                        require(job["state"] in ACTIVE, "conflict")
                    return status, response
                if self.faults.get(fault_key) == "unavailable_before":
                    del self.faults[fault_key]
                    raise Rejected("unavailable")
                require(len(self.cache) < MAX_REQUESTS, "quota_exceeded")
                claimed_id = None
                try:
                    payload_shape(route, req["payload"])
                    value, claimed_id = self.apply(route, agent, req["payload"], now)
                    response = encode(dict(protocol_version=VERSION, request_id=key[1],
                                           agent_id=agent, payload=value))
                    status = 200
                except Rejected as exc:
                    status, response = error(exc.code)
                self.cache[key] = (route, canonical, status, response, claimed_id)
                if self.faults.get(fault_key) == "drop_after":
                    del self.faults[fault_key]
                    return None
                return status, response
        except Rejected as exc:
            return error(exc.code)
        except (UnicodeError, TypeError, ValueError, RecursionError):
            return error("invalid_request")

    def apply(self, route, agent, p, now):
        if route == "heartbeat":
            self.devices[agent] = p
            cancel = [jid for jid, j in self.jobs.items()
                      if j["request"]["agent_id"] == agent
                      and j["state"] in ACTIVE and j["cancel"]]
            return dict(server_time=now, cancel_jobs=cancel), None
        if route == "claim":
            device = self.devices.get(agent)
            if not device or not device["accepting"]:
                return {"jobs": []}, None
            owned = [j for j in self.jobs.values() if j["request"]["agent_id"] == agent]
            # Unknown outcome is deliberately quarantined: no proof of stopped effects.
            if any(j["state"] in (*ACTIVE, "unknown_outcome") for j in owned):
                return {"jobs": []}, None
            for job in owned:
                req = job["request"]
                if job["state"] != "queued" or req["operation"]["kind"] not in device["capabilities"]:
                    continue
                self.fence += 1
                lease = dict(lease_id=f"l-{self.epoch}-{self.fence}",
                             fencing_token=self.fence,
                             expires_at=min(now + self.lease_ms, req["deadline"]))
                job.update(state="leased", lease=lease)
                return {"jobs": [dict(request=req, lease=lease)]}, req["job_id"]
            return {"jobs": []}, None

        job = self.jobs.get(p["job_id"])
        require(job is not None and job["request"]["agent_id"] == agent, "forbidden")
        require(job["lease"] == p["lease"], "conflict")
        if route == "events":
            seq = p["seq"]
            if seq in job["events"]:
                require(job["events"][seq] == p, "conflict")
                return {"accepted": True}, None
        elif job["completion"] is not None:
            require(job["completion"] == p, "conflict")
            return {"accepted": True}, None

        require(now < job["lease"]["expires_at"], "expired")
        require(job["state"] in ACTIVE, "conflict")
        body = p["body"]
        if route == "events":
            require(seq > job["last_event"], "conflict")
            require(len(job["events"]) < MAX_EVENTS, "quota_exceeded")
            kind = body["kind"]
            if kind == "state":
                require(job["state"] == "leased" and body["payload"] == "running",
                        "conflict")
                job["state"] = "running"
            elif kind == "output":
                require(job["state"] == "running", "conflict")
                chunk = body["payload"]
                stream = chunk["stream"]
                require(chunk["seq"] > job["cursors"].get(stream, -1), "conflict")
                job["cursors"][stream] = chunk["seq"]
            else:
                require(job["cancel"], "conflict")
            job["events"][seq] = p
            job["last_event"] = seq
        else:
            terminal = body["status"]
            if terminal == "succeeded":
                require(job["state"] == "running", "conflict")
                expected = job["request"]["operation"]["kind"]
                require(body["value"]["kind"] == ("pong" if expected == "ping" else expected),
                        "conflict")
            job.update(state=terminal, completion=p)
        return {"accepted": True}, None


def error(code):
    return STATUS.get(code, 500), encode({"code": code})


class LoopbackServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 8

    def __init__(self, simulator, port=0):
        self.simulator = simulator
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(("127.0.0.1", port), Handler)

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(5)
        return conn, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Never expose credentials, payloads or parser tracebacks.
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply((code, encode({"code": "invalid_request"})))

    def reply(self, result):
        self.close_connection = True
        if result is None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        status, data = result
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def do_POST(self):
        self.close_connection = True
        prefix = "/v1/agent/"
        route = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if route not in ROUTES:
            self.reply((404, encode({"code": "invalid_request"})))
            return
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or auth[0] not in DEVICES.values():
            self.reply(error("unauthorized"))
            return
        lengths = self.headers.get_all("Content-Length", [])
        types = self.headers.get_all("Content-Type", [])
        if (self.headers.get_all("Transfer-Encoding") or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,10}", lengths[0])
                or len(types) != 1
                or types[0].split(";", 1)[0].strip().lower() != "application/json"):
            self.reply(error("invalid_request"))
            return
        length = int(lengths[0])
        if length > MAX_JSON:
            self.reply(error("quota_exceeded"))
            return
        try:
            data = self.rfile.read(length)
        except OSError:
            self.reply(error("invalid_request"))
            return
        if len(data) != length:
            self.reply(error("invalid_request"))
            return
        self.reply(self.server.simulator.handle(route, auth[0], data))


def synthetic_job(job_id, agent, deadline):
    return dict(protocol_version=VERSION, request_id="job-" + job_id,
                agent_id=agent, job_id=job_id, deadline=deadline,
                operation={"kind": "ping"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--seed", action="store_true", help="one synthetic ping per device")
    parser.add_argument("--lease-ms", type=int, default=30000)
    parser.add_argument("--fault", nargs=4, action="append", default=[],
                        metavar=("ROUTE", "AGENT", "REQUEST_ID", "MODE"))
    args = parser.parse_args()
    faults = {}
    for route, agent, rid, mode in args.fault:
        if route not in ROUTES or agent not in DEVICES or mode not in (
                "drop_after", "unavailable_before"):
            parser.error("invalid fault")
        identifier(rid)
        faults[route, agent, rid] = mode
    sim = Simulator(lease_ms=args.lease_ms, faults=faults)
    if args.seed:
        for agent in DEVICES:
            sim.enqueue(synthetic_job(agent + "-" + sim.epoch, agent, wall_time() + 300000))
    with LoopbackServer(sim, args.port) as server:
        print(f"LLMD synthetic simulator at http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
