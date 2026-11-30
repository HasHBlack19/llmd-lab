"""Session journal, inert regression path and explicit installed backend entrypoint.
The legacy test dispatcher never attests containment. Production uses session_systemd.
"""
import contextlib
import json
import os
import re
import socket
import sqlite3
import struct
import sys
import time
import uuid

MAX_LINE = 140000
MAX_RECORDS = 32
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
HEX = re.compile(r"[0-9a-f]{2,131072}\Z")


def require(ok):
    if not ok:
        raise ValueError("denied")


def integer(value):
    require(re.fullmatch(r"0|[1-9][0-9]*", value) is not None)
    n = int(value)
    require(0 <= n <= 9007199254740991)
    return n


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result)
        result[k] = v
    return result


def keys(obj, fields):
    require(isinstance(obj, dict) and set(obj) == set(fields.split()))


def invalid_number(value):
    raise ValueError("noninteger")


def strict_job_json(wire):
    require(isinstance(wire, str) and HEX.fullmatch(wire) and len(wire) % 2 == 0)
    return json.loads(bytes.fromhex(wire).decode("utf-8"), object_pairs_hook=unique,
                      parse_int=integer, parse_float=invalid_number,
                      parse_constant=invalid_number)


def version(value):
    keys(value, "major minor")
    require(type(value["major"]) is int and type(value["minor"]) is int
            and value == {"major": 0, "minor": 2})


def job(wire):
    j = strict_job_json(wire)
    keys(j, "request lease")
    r, l = j["request"], j["lease"]
    keys(r, "protocol_version request_id agent_id job_id deadline operation")
    keys(l, "lease_id fencing_token expires_at")
    version(r["protocol_version"])
    for v in (r["request_id"], r["agent_id"], r["job_id"], l["lease_id"]):
        require(isinstance(v, str) and ID.fullmatch(v))
    for v in (r["deadline"], l["expires_at"], l["fencing_token"]):
        require(type(v) is int and 0 < v <= 9007199254740991)
    require(l["expires_at"] <= r["deadline"])
    op = r["operation"]
    keys(op, "kind payload")
    p = op["payload"]
    keys(p, "profile_id rows cols ttl_ms")
    require(op["kind"] == "terminal_open" and p["profile_id"] == "personal-shell")
    for v in (p["rows"], p["cols"]):
        require(type(v) is int and 1 <= v <= 500)
    require(type(p["ttl_ms"]) is int and 1 <= p["ttl_ms"] <= 300000)
    return j


def wall():
    return time.time_ns() // 1000000


def mono():
    return time.monotonic_ns() // 1000000


def open_db(path, initialize=False):
    # Existing journal required except explicit test/provisioning initialization.
    require(initialize or os.path.isfile(path))
    db = sqlite3.connect(path, timeout=0.2, isolation_level=None)
    db.execute("PRAGMA synchronous=FULL")
    if initialize:
        db.execute("""CREATE TABLE records (
            session TEXT PRIMARY KEY, scope TEXT UNIQUE NOT NULL,
            actor TEXT NOT NULL, wire TEXT NOT NULL, binding TEXT,
            state TEXT NOT NULL, expires INTEGER, mono_end INTEGER,
            UNIQUE(actor, wire))""")
    return db


@contextlib.contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def recover(db):
    # No adoption. Missing kernel proof means UNKNOWN, even for old allocations.
    with transaction(db):
        db.execute("UPDATE records SET state='UNKNOWN'")


def guardian_tick(db, previous):
    current = (wall(), mono())
    with transaction(db):
        # No authenticated heartbeat/policy source is wired. Never synthesize
        # freshness. The independent lane latches any pending binding UNKNOWN.
        db.execute("""UPDATE records SET state='UNKNOWN'
                      WHERE state='BOUND' OR state='ATTEMPTED'""")
        if current[0] < previous[0] or current[1] < previous[1]:
            db.execute("UPDATE records SET state='UNKNOWN'")
        db.execute("""UPDATE records SET state='UNKNOWN'
                      WHERE expires <= ? OR mono_end <= ?""", current)
    return current


def guardian(path):
    with contextlib.closing(open_db(path)) as db:
        previous = (wall(), mono())
        while True:
            previous = guardian_tick(db, previous)
            time.sleep(0.05)


def dispatch(db, parts):
    require(parts and all(parts))
    op = parts[0]
    if op == "ALLOC":
        require(len(parts) == 3 and ID.fullmatch(parts[1]))
        actor, wire = parts[1:]
        j = job(wire)
        require(wall() < j["lease"]["expires_at"])
        with transaction(db):
            require(db.execute("SELECT COUNT(*) FROM records").fetchone()[0] < MAX_RECORDS)
            require(db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0)
            session, scope = uuid.uuid4().hex, uuid.uuid4().hex
            require(session != scope)
            db.execute("INSERT INTO records VALUES(?,?,?,?,NULL,'ALLOCATED',NULL,NULL)",
                       (session, scope, actor, wire))
        return "ALLOC " + session + " " + scope
    require(op in ("BIND", "ARM", "OBSERVE", "START", "STOP") and len(parts) == 12)
    actor, session, scope, boot, broker, policy = parts[1:7]
    require(all(ID.fullmatch(v) for v in parts[1:7]))
    issued, issued_mono, expires, mono_end = map(integer, parts[7:11])
    wire = parts[11]
    j = job(wire)
    ttl = j["request"]["operation"]["payload"]["ttl_ms"]
    require(expires - issued == ttl and mono_end - issued_mono == ttl)
    require(issued < j["lease"]["expires_at"])
    encoded = " ".join(parts[1:])
    with transaction(db):
        row = db.execute("SELECT actor,scope,wire,binding,state FROM records WHERE session=?",
                         (session,)).fetchone()
        require(row is not None and row[:3] == (actor, scope, wire))
        old, state = row[3:]
        if op == "BIND":
            require(old is None and state == "ALLOCATED")
            require(issued <= wall() < min(expires, j["lease"]["expires_at"]))
            require(issued_mono <= mono() < mono_end)
            db.execute("""UPDATE records SET binding=?,state='BOUND',expires=?,mono_end=?
                          WHERE session=?""", (encoded, expires, mono_end, session))
        elif op == "STOP" and old is None and state == "ALLOCATED":
            db.execute("UPDATE records SET binding=?,state='UNKNOWN' WHERE session=?",
                       (encoded, session))
        else:
            require(old == encoded)
            # No trusted authority and no kernel scope: deny launch and never
            # claim verified stop. UNKNOWN is sticky; no retry or reuse.
            db.execute("UPDATE records SET state='UNKNOWN' WHERE session=?", (session,))
    return "UNKNOWN"


def serve_connection(db, conn, allowed_uid):
    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(uid == allowed_uid)
    conn.settimeout(0.2)
    data = bytearray()
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline and len(data) <= MAX_LINE:
        chunk = conn.recv(min(4096, MAX_LINE + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    else:
        raise ValueError("bounded request")
    require(0 < len(data) <= MAX_LINE and data.endswith(b"\n") and data.count(b"\n") == 1)
    result = dispatch(db, data[:-1].decode("ascii").split(" "))
    conn.sendall((result + "\n").encode("ascii"))


def serve_fixture(path, endpoint, uid):
    # Ordinary local IPC only. No service installation, no privileged code.
    require(os.geteuid() != 0)
    with contextlib.closing(open_db(path)) as db, socket.socket(socket.AF_UNIX) as listener:
        recover(db)
        listener.bind(endpoint)
        os.chmod(endpoint, 0o600)
        listener.listen(4)
        while True:
            conn, _ = listener.accept()
            with conn:
                try:
                    serve_connection(db, conn, uid)
                except (OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error):
                    try:
                        conn.sendall(b"UNKNOWN\n")
                    except OSError:
                        pass


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] in ("serve", "guard", "expire"):
        # Explicit installed service path, not the inert fixture dispatcher.
        if sys.flags.isolated:
            sys.path.insert(0, "/usr/local/libexec/llmd-personal")
        import session_systemd
        session_systemd.main()
    else:
        require(len(sys.argv) == 3 and sys.argv[1] == "guardian")
        guardian(sys.argv[2])
