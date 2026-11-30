"""Isolated loopback-only TLS artifact fixture; never a production route."""
import hashlib
import http.client
import http.server
import hmac
import json
import secrets
import sqlite3
import ssl
import struct
import time
from contextlib import contextmanager

from artifact_v2 import COUNT, ITEM, TOTAL, validate_grant
from simulator import Rejected, decode, identifier, number, require, shape, wall_time

PREFIX = "/fixture-artifact/1/"
CHUNK = 16384
META = 4096
TOKEN = "Bearer llmd-artifact-fixture-only"
ROUTES = ("begin", "chunk", "commit", "lookup")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def grant_scope(g):
    return canonical([g["actor_id"], g["agent_id"], g["job_id"],
                      g["lease"]["lease_id"], g["lease"]["fencing_token"],
                      g["artifact"]["artifact_id"]])


def check_grant(g):
    shape(g, "grant_id", "actor_id", "agent_id", "job_id", "lease", "artifact")
    validate_grant(g, g["actor_id"], g["agent_id"], g["job_id"], g["lease"])


def receipt(g):
    return {"grant_id": g["grant_id"], "artifact": g["artifact"]}


def frame(meta, data=b""):
    raw = canonical(meta).encode("utf-8")
    require(0 < len(raw) <= META and len(data) <= CHUNK)
    return struct.pack("!I", len(raw)) + raw + data


def parse_frame(raw, route):
    require(4 <= len(raw) <= 4 + META + CHUNK)
    size = struct.unpack("!I", raw[:4])[0]
    require(0 < size <= META and 4 + size <= len(raw))
    m = decode(raw[4:4 + size])
    data = raw[4 + size:]
    fields = ["request_id", "deadline", "transfer_id", "grant"]
    if route == "chunk":
        fields += ["offset", "length", "sha256"]
    shape(m, *fields)
    identifier(m["request_id"])
    identifier(m["transfer_id"])
    number(m["deadline"])
    check_grant(m["grant"])
    if route == "chunk":
        number(m["offset"], ITEM)
        number(m["length"], CHUNK)
        require(0 < len(data) == m["length"] and digest(data) == m["sha256"])
    else:
        require(not data)
    return m, data


@contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def database(path):
    db = sqlite3.connect(path, timeout=0.25, isolation_level=None)
    db.execute("PRAGMA journal_mode=DELETE")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA max_page_count=4096")
    return db


class Ledger:
    """Trusted configuration is external; the client cannot mint a grant."""
    def __init__(self, path, grants, active, clock=wall_time):
        require(len(grants) <= COUNT)
        self.grants = {}
        for tid, g in grants.items():
            identifier(tid)
            check_grant(g)
            require(g["actor_id"] == "actor" and g["agent_id"] == "agent", "forbidden")
            self.grants[tid] = canonical(g)
        require(set(active) <= set(grants))
        self.active = active
        self.clock = clock
        self.db = database(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS transfers(
                tid TEXT PRIMARY KEY, gid TEXT UNIQUE NOT NULL,
                scope TEXT UNIQUE NOT NULL, grant_json TEXT NOT NULL,
                size INTEGER NOT NULL, data BLOB NOT NULL,
                published INTEGER NOT NULL CHECK(published IN (0,1)),
                receipt_json TEXT);
            CREATE TABLE IF NOT EXISTS chunks(
                tid TEXT NOT NULL REFERENCES transfers(tid),
                offset INTEGER NOT NULL, length INTEGER NOT NULL,
                sha TEXT NOT NULL, PRIMARY KEY(tid,offset));
            CREATE TABLE IF NOT EXISTS clock_floor(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), now INTEGER NOT NULL);
            INSERT OR IGNORE INTO clock_floor VALUES(1,0);
        """)

    def close(self):
        self.db.close()

    def dispatch(self, route, m, data):
        require(route in ROUTES)
        tid, g = m["transfer_id"], m["grant"]
        gj = canonical(g)
        require(self.grants.get(tid) == gj, "forbidden")
        now = self.clock()
        number(now)
        require(now < m["deadline"] <= now + 30000, "expired")
        # Persist observed time independently of the mutation's success.
        with transaction(self.db):
            floor = self.db.execute("SELECT now FROM clock_floor").fetchone()[0]
            self.db.execute("UPDATE clock_floor SET now=?", (max(floor, now),))
        if route != "lookup":
            require(now >= floor and now < g["lease"]["expires_at"], "expired")
            require(tid in self.active, "forbidden")
            # Reject inconsistent current authority for the same job, even if the
            # trusted harness accidentally marks conflicting lease identities active.
            for other in self.active:
                require(other in self.grants, "forbidden")
                active_grant = decode(self.grants[other].encode())
                if active_grant["job_id"] == g["job_id"]:
                    require(active_grant["lease"] == g["lease"], "forbidden")
        a = g["artifact"]
        with transaction(self.db):
            row = self.db.execute(
                "SELECT grant_json,size,data,published,receipt_json,gid,scope FROM transfers WHERE tid=?",
                (tid,)).fetchone()
            if row is not None:
                require(row[0] == gj and row[1] == a["size"] and
                        row[5:] == (g["grant_id"], grant_scope(g)), "conflict")
            if route == "lookup":
                if row is None:
                    return {"state": "unknown"}
                require(row[0] == gj, "conflict")
                if not row[3]:
                    return {"state": "unknown"}
                check_grant(g)
                require(len(row[2]) == a["size"] and digest(row[2]) == a["sha256"], "conflict")
                require(row[4] == canonical(receipt(g)), "conflict")
                return {"state": "published", "receipt": receipt(g)}
            if route == "begin":
                require(row is None, "conflict")
                count, total = self.db.execute(
                    "SELECT count(*),coalesce(sum(size),0) FROM transfers").fetchone()
                require(count < COUNT and total + a["size"] <= TOTAL, "quota_exceeded")
                try:
                    self.db.execute("INSERT INTO transfers VALUES(?,?,?,?,?,?,0,NULL)",
                                    (tid, g["grant_id"], grant_scope(g), gj, a["size"], b""))
                except sqlite3.IntegrityError:
                    raise Rejected("conflict") from None
                return {"state": "staged", "offset": 0}
            require(row is not None and row[0] == gj and row[1] == a["size"], "conflict")
            require(not row[3] and row[4] is None, "conflict")
            existing = row[2]
            require(len(existing) <= a["size"], "conflict")
            if route == "chunk":
                offset = m["offset"]
                # Fixed chunk grid bounds metadata and makes exact replay unambiguous.
                require(offset % CHUNK == 0 and offset < a["size"], "conflict")
                require(len(data) == min(CHUNK, a["size"] - offset), "conflict")
                if offset < len(existing):
                    old = self.db.execute(
                        "SELECT length,sha FROM chunks WHERE tid=? AND offset=?", (tid, offset)
                    ).fetchone()
                    require(old == (len(data), digest(data)) and
                            existing[offset:offset + len(data)] == data, "conflict")
                else:
                    require(offset == len(existing), "conflict")
                    self.db.execute("INSERT INTO chunks VALUES(?,?,?,?)",
                                    (tid, offset, len(data), digest(data)))
                    self.db.execute("UPDATE transfers SET data=? WHERE tid=?",
                                    (existing + data, tid))
                return {"state": "staged", "offset": offset + len(data)}
            require(route == "commit")
            require(len(existing) == a["size"] and digest(existing) == a["sha256"], "conflict")
            self.db.execute("UPDATE transfers SET published=1,receipt_json=? WHERE tid=?",
                            (canonical(receipt(g)), tid))
            return {"state": "published", "receipt": receipt(g)}


class Handler(http.server.BaseHTTPRequestHandler):
    # No keepalive, no log of tokens or grants.
    protocol_version = "HTTP/1.0"

    def log_message(self, *_):
        pass

    def do_POST(self):
        self.close_connection = True
        try:
            require(self.path in [PREFIX + r for r in ROUTES])
            route = self.path[len(PREFIX):]
            auth = self.headers.get_all("Authorization") or []
            require(len(auth) == 1 and auth[0].isascii() and
                    hmac.compare_digest(auth[0], TOKEN), "unauthorized")
            require(self.headers.get_all("Content-Type") == ["application/octet-stream"])
            require(not self.headers.get_all("Transfer-Encoding") and
                    not self.headers.get_all("Content-Encoding"))
            lengths = self.headers.get_all("Content-Length") or []
            require(len(lengths) == 1 and lengths[0].isascii() and
                    lengths[0].isdigit() and len(lengths[0]) <= 6)
            length = int(lengths[0])
            require(4 <= length <= 4 + META + CHUNK, "quota_exceeded")
            raw = self.rfile.read(length)
            require(len(raw) == length)
            m, data = parse_frame(raw, route)
            payload = self.server.ledger.dispatch(route, m, data)
            if route == "commit" and self.server.drop_commit:
                self.server.drop_commit = False
                return  # transaction committed; deliberately lose response
            if route == "commit" and self.server.bad_receipt:
                self.server.bad_receipt = False
                payload["receipt"]["grant_id"] = "mismatched"
            result = canonical({"request_id": m["request_id"], "transfer_id": m["transfer_id"],
                                "payload": payload}).encode()
            require(len(result) <= META)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)
        except (Rejected, sqlite3.Error, OSError, ValueError, TypeError, KeyError):
            # All failures are ambiguous to the client; never acknowledge a mutation.
            try:
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
            except OSError:
                pass


class FixtureServer(http.server.HTTPServer):
    def __init__(self, ledger, cert, key, drop_commit=False, bad_receipt=False):
        super().__init__(("127.0.0.1", 0), Handler)
        self.ledger = ledger
        self.drop_commit = drop_commit
        self.bad_receipt = bad_receipt
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(cert, key)

    def get_request(self):
        s, addr = super().get_request()
        s.settimeout(2)
        try:
            return self.context.wrap_socket(s, server_side=True), addr
        except OSError:
            s.close()
            raise


class Unknown(Exception):
    """No positive correlated receipt; not proof of absent effect."""


class Client:
    """Dedicated synchronous worker ONLY, never called on an async scheduler thread."""
    def __init__(self, port, ca, path):
        require(type(port) is int and 0 < port <= 65535)
        self.port = port
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_verify_locations(cafile=ca)
        self.db = database(path)
        self.db.execute("""CREATE TABLE IF NOT EXISTS attempts(
            tid TEXT PRIMARY KEY, gid TEXT UNIQUE NOT NULL, scope TEXT UNIQUE NOT NULL,
            grant_json TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('attempted','confirmed')),
            receipt_json TEXT)""")

    def close(self):
        self.db.close()

    def exchange(self, route, tid, g, deadline, data=b"", offset=0, monotonic_end=None):
        m = {"request_id": secrets.token_hex(16), "deadline": deadline,
             "transfer_id": tid, "grant": g}
        if route == "chunk":
            m.update(offset=offset, length=len(data), sha256=digest(data))
        remaining = (deadline - wall_time()) / 1000
        if monotonic_end is not None:
            remaining = min(remaining, monotonic_end - time.monotonic())
        if remaining <= 0:
            raise Unknown()
        conn = http.client.HTTPSConnection("127.0.0.1", self.port,
                                            timeout=min(2, remaining), context=self.context)
        try:
            conn.request("POST", PREFIX + route, frame(m, data),
                         {"Authorization": TOKEN, "Content-Type": "application/octet-stream",
                          "Accept-Encoding": "identity"})
            response = conn.getresponse()
            require(response.status == 200 and
                    response.headers.get_all("Content-Type") == ["application/json"])
            require(not response.headers.get_all("Content-Encoding") and
                    not response.headers.get_all("Transfer-Encoding"))
            lengths = response.headers.get_all("Content-Length") or []
            require(len(lengths) == 1 and lengths[0].isdigit() and len(lengths[0]) <= 4)
            length = int(lengths[0])
            require(0 < length <= META)
            raw = response.read(length)
            require(len(raw) == length and wall_time() < deadline)
            require(monotonic_end is None or time.monotonic() < monotonic_end)
            result = decode(raw)
            shape(result, "request_id", "transfer_id", "payload")
            require(result["request_id"] == m["request_id"] and result["transfer_id"] == tid)
            return result["payload"]
        except (OSError, http.client.HTTPException, Rejected, ValueError, TypeError) as exc:
            raise Unknown() from exc
        finally:
            conn.close()

    def confirm(self, tid, g, p):
        if canonical(p) != canonical({"state": "published", "receipt": receipt(g)}):
            raise Unknown()
        try:
            with transaction(self.db):
                n = self.db.execute(
                    "UPDATE attempts SET state='confirmed',receipt_json=? WHERE tid=? AND grant_json=?",
                    (canonical(p["receipt"]), tid, canonical(g))).rowcount
                require(n == 1, "conflict")
        except (sqlite3.Error, Rejected) as exc:
            raise Unknown() from exc
        return p["receipt"]

    def publish(self, tid, g, data):
        identifier(tid)
        check_grant(g)
        require(type(data) is bytes and len(data) == g["artifact"]["size"] and
                digest(data) == g["artifact"]["sha256"])
        deadline = min(wall_time() + 15000, g["lease"]["expires_at"])
        monotonic_end = time.monotonic() + max(0, deadline - wall_time()) / 1000
        # Entire transfer attempted BEFORE any network effect. Concurrent publishers
        # and every subsequent boot cannot resend, even if the first send never happened.
        with transaction(self.db):
            require(self.db.execute("SELECT count(*) FROM attempts").fetchone()[0] < COUNT,
                    "quota_exceeded")
            try:
                self.db.execute("INSERT INTO attempts VALUES(?,?,?,?,'attempted',NULL)",
                                (tid, g["grant_id"], grant_scope(g), canonical(g)))
            except sqlite3.IntegrityError:
                raise Unknown() from None
        if canonical(self.exchange("begin", tid, g, deadline, monotonic_end=monotonic_end)) != canonical(
                {"state": "staged", "offset": 0}):
            raise Unknown()
        for offset in range(0, len(data), CHUNK):
            chunk = data[offset:offset + CHUNK]
            if canonical(self.exchange("chunk", tid, g, deadline, chunk, offset, monotonic_end)) != canonical(
                    {"state": "staged", "offset": offset + len(chunk)}):
                raise Unknown()
        return self.confirm(tid, g, self.exchange("commit", tid, g, deadline, monotonic_end=monotonic_end))

    def recover(self, tid, g):
        identifier(tid)
        check_grant(g)
        row = self.db.execute("SELECT grant_json,state,receipt_json FROM attempts WHERE tid=?",
                              (tid,)).fetchone()
        require(row is not None and row[0] == canonical(g), "conflict")
        if row[1] == "confirmed":
            require(row[2] == canonical(receipt(g)), "conflict")
            return receipt(g)
        return self.confirm(tid, g, self.exchange("lookup", tid, g, wall_time() + 5000,
                                                   monotonic_end=time.monotonic() + 5))
