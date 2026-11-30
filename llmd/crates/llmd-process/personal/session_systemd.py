"""Explicit session backend; reuses the reviewed finite gate and bounded relay.
Never invoked by hosted tests with real systemd or privileges."""
import array
import contextlib
import fcntl
import hashlib
import errno
import json
import os
import pathlib
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid
from urllib.parse import urlsplit
import sqlite3

# Isolated Python omits the script directory. Only the root-owned install
# directory may be added by the installed entrypoint.
if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, "/usr/local/libexec/llmd-personal")
import broker as finite
import session_broker as journal

RUN = pathlib.Path("/run/llmd-session")
STATE = pathlib.Path("/var/lib/llmd-session")
CG = pathlib.Path("/sys/fs/cgroup/llmdsession.slice")
DB = STATE / "journal.sqlite"
BROKER = "llmd-session-broker.service"
GUARD = "llmd-session-guardian.service"
CHILD_USER = "llmd-session"
SLICE = "llmdsession.slice"
MAX_FRESH = 30000
ACCEPTANCE_READ_WAIT_MS = 200
MAX_SAFE = 9007199254740991
# Retain exact replay evidence; resource budgets, not TTLs.
MAX_AUTH_RECEIPTS = 65536
MAX_EFFECT_ATTEMPTS = 8192
MAX_ALLOCATIONS = 256
JOURNAL_ADMISSION_BYTES = 240 * 1024 * 1024
ADMISSION_HEADROOM_BYTES = 1024 * 1024
require = journal.require
wall = journal.wall
mono = journal.mono
transaction = journal.transaction


def failure_location(exc):
    # Only trusted source locations and a fixed exception taxonomy; never
    # format the exception, request, environment, subprocess output or locals.
    if isinstance(exc, sqlite3.Error):
        kind = "sqlite"
    elif isinstance(exc, subprocess.TimeoutExpired):
        kind = "subprocess_timeout"
    elif isinstance(exc, subprocess.SubprocessError):
        kind = "subprocess"
    elif isinstance(exc, OSError):
        kind = "os"
    elif isinstance(exc, ValueError):
        kind = "denied"
    else:
        kind = "other"
    locations = []
    tb = exc.__traceback__
    while tb is not None:
        for module, namespace in (("session_systemd", globals()),
                                  ("finite", vars(finite)),
                                  ("journal", vars(journal))):
            if tb.tb_frame.f_globals is namespace:
                locations.append(module + ":" + str(tb.tb_lineno))
                break
        tb = tb.tb_next
    return kind + "@" + ",".join(locations[-8:])


def failure_diagnostic(event, exc=None, detail=""):
    # Called after the existing fail-closed action/attempt. Logging failure
    # cannot change a broker result, restart a session, or bypass a check.
    try:
        location = failure_location(exc) if exc is not None else "none"
        print("llmd-session diagnostic event=" + event + " failure=" + location
              + " " + detail, file=sys.stderr, flush=True)
    except Exception:
        pass


def start_diagnostic(exc, observed, poll_error):
    # Only enumerated systemd states, never arbitrary property values or PTY
    # content. A last sampled state is not a reap or containment certificate.
    try:
        obs = observed or {}
        fields = []
        for key, allowed in (
                ("LoadState", ("loaded", "not-found", "error", "masked")),
                ("ActiveState", ("active", "activating", "inactive", "failed", "deactivating")),
                ("SubState", ("running", "dead", "failed", "start", "start-pre", "exited", "stop"))):
            value = obs.get(key)
            fields.append(key + "=" + (value if value in allowed else "unobserved"))
        pid = obs.get("MainPID")
        fields.append("main_pid=" + ("zero" if pid == "0" else
                      "positive" if isinstance(pid, str) and pid.isdecimal() and int(pid) > 0
                      else "unobserved"))
        fields.append("poll_failure=" + (failure_location(poll_error) if poll_error is not None else "none"))
        failure_diagnostic("start", exc, " ".join(fields))
    except Exception:
        pass


def unit(scope):
    require(finite.GEN.fullmatch(scope))
    return "llmdsess-" + scope + ".service"


def scope_slice(scope):
    require(finite.GEN.fullmatch(scope))
    return "llmdsession-" + scope + ".slice"


def scope_path(b):
    return CG / scope_slice(b["scope"])


def scope_record(scope):
    require(finite.GEN.fullmatch(scope))
    return STATE / ("scope-" + scope + ".json")


def stop_record(b):
    return STATE / ("stop-" + b["scope"])


def durable_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def register_scope(b, inode):
    # Publish only a complete fsynced record, without replacing an identity.
    path = scope_record(b["scope"])
    tmp = STATE / (".scope-" + uuid.uuid4().hex)
    try:
        durable_file(tmp, json.dumps(dict(binding=b["binding"], inode=inode)))
        os.link(tmp, path, follow_symlinks=False)
        fd = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.lexists(tmp):
            tmp.unlink()

def read_scope(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_mode & 0o777 == 0o600 and info.st_size <= journal.MAX_LINE * 2)
    value = json.loads(path.read_text())
    require(set(value) == {"binding", "inode"} and type(value["inode"]) is int
            and value["inode"] > 0)
    b = parse_binding(value["binding"].split(" "))
    require(path == scope_record(b["scope"]))
    return b, dict(inode=value["inode"])


def latch_stop(b):
    try:
        durable_file(stop_record(b), b["binding"])
    except FileExistsError:
        pass  # Even a partial marker irreversibly denies further admission.


def stopped_intent(b):
    return os.path.lexists(stop_record(b))


def local_id():
    return finite.boot()


def generation():
    path = STATE / "generation"
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o777 == 0o600)
    value = path.read_text().strip()
    require(finite.GEN.fullmatch(value))
    return value


def rotate_generation():
    value = uuid.uuid4().hex
    require(value != generation())
    path = STATE / "generation.next"
    # Called under broker.lock. Unlink only the private staging name; never
    # follow a stale symlink or truncate the committed generation.
    if os.path.lexists(path):
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(path, STATE / "generation")
    fd = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def timer(scope):
    require(finite.GEN.fullmatch(scope))
    return "llmdsesswatch-" + scope


def ctl(*args):
    return finite.command([finite.SYSTEMCTL, *args])


def properties(scope):
    names = ("LoadState ActiveState SubState MainPID ExecMainPID ExecMainCode "
             "ExecMainStatus InvocationID ControlGroup User NoNewPrivileges "
             "ProtectControlGroups Delegate KillMode Job").split()
    raw = ctl("show", "--no-pager", *["-p" + x for x in names], unit(scope))
    result = {}
    for line in raw.splitlines():
        k, v = line.split("=", 1)
        require(k not in result)
        result[k] = v
    require(set(result) == set(names))
    return result


def no_unit_work(v):
    return (v["LoadState"] in ("loaded", "not-found")
            and v["ActiveState"] in ("inactive", "failed")
            and v["MainPID"] == "0" and v["Job"] in ("", "0"))


def process_identity(v, scope):
    pid = int(v["MainPID"])
    require(pid > 0)
    proc = pathlib.Path("/proc") / str(pid)
    child = pwd.getpwnam(CHILD_USER)
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines()
                  if ":" in line)
    require([int(x) for x in status["Uid"].split()] == [child.pw_uid]*4)
    require([int(x) for x in status["Gid"].split()] == [child.pw_gid]*4)
    require(status["NoNewPrivs"].strip() == "1" and int(status["CapEff"], 16) == 0)
    require((proc / "cgroup").read_text().splitlines() == ["0::/" + SLICE + "/" + scope_slice(scope) + "/" + unit(scope)])


def identity_ok(v, scope):
    return (v["ControlGroup"] == "/" + SLICE + "/" + scope_slice(scope) + "/" + unit(scope)
            and v["User"] == CHILD_USER
            and v["NoNewPrivileges"] == "yes"
            and v["ProtectControlGroups"] == "yes"
            and v["Delegate"] == "no" and v["KillMode"] == "control-group"
            and finite.GEN.fullmatch(v["InvocationID"]) is not None)


def opening_job(wire):
    j = journal.strict_job_json(wire)
    journal.keys(j, "request lease")
    r, l = j["request"], j["lease"]
    journal.keys(r, "protocol_version request_id agent_id job_id deadline operation")
    journal.keys(l, "lease_id fencing_token expires_at")
    journal.version(r["protocol_version"])
    for v in (r["request_id"], r["agent_id"], r["job_id"], l["lease_id"]):
        require(isinstance(v, str) and journal.ID.fullmatch(v))
    for v in (r["deadline"], l["expires_at"], l["fencing_token"]):
        require(type(v) is int and 0 < v <= MAX_SAFE)
    require(l["expires_at"] <= r["deadline"])
    op = r["operation"]
    journal.keys(op, "kind payload")
    if op["kind"] == "terminal_open":
        return journal.job(wire)
    require(op["kind"] == "terminal_open_live")
    p = op["payload"]
    journal.keys(p, "profile_id rows cols")
    require(p["profile_id"] == "personal-shell")
    require(all(type(p[k]) is int and 1 <= p[k] <= 500 for k in ("rows", "cols")))
    return j


def parse_binding(fields):
    require(len(fields) == 11 and all(journal.ID.fullmatch(x) for x in fields[:6]))
    actor, session, scope, boot, broker, policy = fields[:6]
    require(finite.GEN.fullmatch(session) and finite.GEN.fullmatch(scope))
    issued, tick = map(journal.integer, fields[6:8])
    j = opening_job(fields[10])
    payload = j["request"]["operation"]["payload"]
    live = j["request"]["operation"]["kind"] == "terminal_open_live"
    if live and fields[8:10] == ["-", "-"]:
        expires = end = None
    else:
        expires, end = map(journal.integer, fields[8:10])
        require(0 < expires-issued == end-tick)
        if not live:
            require(expires-issued == payload["ttl_ms"])
    lease = j["lease"]["expires_at"]
    require(issued < lease)
    opening_wall = min(lease, expires) if expires is not None else lease
    opening_mono = tick + opening_wall-issued
    require(tick < opening_mono <= MAX_SAFE)
    return dict(actor=actor, session=session, scope=scope, boot=boot, broker=broker,
                policy=policy, issued=issued, tick=tick, expires=expires, end=end,
                lease=lease, live=live, opening_wall=opening_wall, opening_mono=opening_mono,
                rows=payload["rows"], cols=payload["cols"],
                wire=fields[10], binding=" ".join(fields))


def decode_data(data):
    journal.keys(data, "encoding data")
    value = data["data"]
    require(isinstance(value, str))
    if data["encoding"] == "hex":
        require(re.fullmatch(r"[0-9a-f]{2,8192}", value) and len(value) % 2 == 0)
        raw = bytes.fromhex(value)
    else:
        require(data["encoding"] == "utf8")
        raw = value.encode("utf-8")
    require(0 < len(raw) <= 4096)
    return raw


def followup(b, wire):
    require(journal.HEX.fullmatch(wire) and len(wire) % 2 == 0)
    j = journal.strict_job_json(wire)
    journal.keys(j, "request lease")
    r, l = j["request"], j["lease"]
    journal.keys(r, "protocol_version request_id agent_id job_id deadline operation")
    journal.keys(l, "lease_id fencing_token expires_at")
    journal.version(r["protocol_version"])
    for v in (r["request_id"], r["agent_id"], r["job_id"], l["lease_id"]):
        require(isinstance(v, str) and journal.ID.fullmatch(v))
    for v in (r["deadline"], l["expires_at"], l["fencing_token"]):
        require(type(v) is int and 0 < v <= 9007199254740991)
    require(l["expires_at"] <= r["deadline"])
    old = opening_job(b["wire"])
    require(r["agent_id"] == old["request"]["agent_id"])
    require(r["request_id"] != old["request"]["request_id"] and r["job_id"] != old["request"]["job_id"]
            and l["lease_id"] != old["lease"]["lease_id"])
    journal.keys(r["operation"], "kind payload")
    op, p = r["operation"]["kind"], r["operation"]["payload"]
    if op == "terminal_write":
        journal.keys(p, "session_id write_id data")
        require(isinstance(p["write_id"], str) and journal.ID.fullmatch(p["write_id"]))
        decode_data(p["data"])
    elif op == "terminal_resize":
        journal.keys(p, "session_id rows cols")
        require(all(type(p[k]) is int and 1 <= p[k] <= 500 for k in ("rows", "cols")))
    elif op == "terminal_read":
        journal.keys(p, "session_id cursor max_bytes")
        require(type(p["cursor"]) is int and 0 <= p["cursor"] <= 9007199254740991
                and type(p["max_bytes"]) is int and 4 <= p["max_bytes"] <= 4096)
    else:
        raise ValueError("operation")
    require(p["session_id"] == b["session"])
    return j


def open_production(path, initialize=False):
    db = journal.open_db(path, initialize)
    db.row_factory = sqlite3.Row
    if initialize:
        # Fresh, local, root-owned production journal. Readers (notably the
        # independent guardian with timeout=0) must see committed state while
        # the broker writes, rather than treating a normal rollback-journal
        # exclusive commit lock as unavailable authority. FULL durability
        # remains in force; existing journals are not migrated online.
        require(db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal")
        require(db.execute("PRAGMA synchronous").fetchone()[0] == 2)
        db.execute("""CREATE TABLE scope_meta (
            session TEXT PRIMARY KEY, inode INTEGER NOT NULL,
            guardian TEXT NOT NULL DEFAULT '',
            mem INTEGER NOT NULL, tasks INTEGER NOT NULL, cpu INTEGER NOT NULL,
            seq INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0,
            seen_wall INTEGER NOT NULL DEFAULT 0, handoff INTEGER NOT NULL DEFAULT 0,
            invocation TEXT NOT NULL DEFAULT '', attempted INTEGER NOT NULL DEFAULT 0,
            released INTEGER NOT NULL DEFAULT 0)""")
        db.execute("CREATE TABLE accepted_receipts (session TEXT NOT NULL, receipt TEXT NOT NULL, PRIMARY KEY(session, receipt))")
    # Additive evidence tables. Legacy STOPPED labels without evidence remain
    # blocking; never manufacture proof during migration or restart.
    db.execute("""CREATE TABLE IF NOT EXISTS verified_stops (
        session TEXT PRIMARY KEY, binding TEXT NOT NULL, inode INTEGER NOT NULL,
        invocation TEXT NOT NULL, attempted INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS effect_attempts (
        session TEXT NOT NULL, request_id TEXT NOT NULL, job_id TEXT NOT NULL,
        lease_id TEXT NOT NULL, fence INTEGER NOT NULL, write_id TEXT,
        wire TEXT NOT NULL, outcome TEXT,
        PRIMARY KEY(session, request_id), UNIQUE(request_id), UNIQUE(job_id),
        UNIQUE(lease_id), UNIQUE(session, write_id))""")
    db.execute("""CREATE TABLE IF NOT EXISTS quarantined (
        session TEXT PRIMARY KEY)""")
    db.execute("""CREATE TABLE IF NOT EXISTS cancelled_allocations (
        session TEXT PRIMARY KEY, scope TEXT NOT NULL, actor TEXT NOT NULL, wire TEXT NOT NULL)""")
    # Intent precedes systemd; these rows are retained even for cancellation.
    db.execute("""CREATE TABLE IF NOT EXISTS bind_intents (
        session TEXT PRIMARY KEY, binding TEXT NOT NULL, guardian TEXT NOT NULL,
        mem INTEGER NOT NULL, tasks INTEGER NOT NULL, cpu INTEGER NOT NULL)""")
    # Reap evidence must survive unit GC; cleanup evidence must survive slice GC.
    db.execute("""CREATE TABLE IF NOT EXISTS stop_progress (
        session TEXT PRIMARY KEY, binding TEXT NOT NULL, inode INTEGER NOT NULL,
        invocation TEXT NOT NULL, attempted INTEGER NOT NULL,
        cleanup INTEGER NOT NULL DEFAULT 0)""")
    db.execute("""CREATE TABLE IF NOT EXISTS site_acceptance_pins (
        session TEXT PRIMARY KEY, namespace TEXT NOT NULL UNIQUE,
        marker TEXT NOT NULL UNIQUE, peer_pid INTEGER NOT NULL,
        peer_identity TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS receipt_identity ON accepted_receipts(receipt)")
    return db


def journal_admission(db, table, limit):
    # Call only under the writer transaction, never for cleanup.
    require(table in ("records", "accepted_receipts", "effect_attempts"))
    require(db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] < limit)
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    size = db.execute("PRAGMA page_size").fetchone()[0]
    require(0 < pages * size <= JOURNAL_ADMISSION_BYTES - ADMISSION_HEADROOM_BYTES)


def cancelled_allocation(db, r):
    p = db.execute("SELECT * FROM cancelled_allocations WHERE session=?", (r["session"],)).fetchone()
    return (r["state"] == "CANCELLED" and r["binding"] is None and p is not None
            and (p["scope"], p["actor"], p["wire"]) == (r["scope"], r["actor"], r["wire"])
            and not db.execute("SELECT 1 FROM scope_meta WHERE session=?", (r["session"],)).fetchone()
            and not db.execute("SELECT 1 FROM effect_attempts WHERE session=?", (r["session"],)).fetchone()
            and not db.execute("SELECT 1 FROM accepted_receipts WHERE session=?", (r["session"],)).fetchone())


def cancel_unbound(db, r):
    require(r["state"] == "ALLOCATED" and r["binding"] is None
            and r["expires"] is None and r["mono_end"] is None)
    for table in ("scope_meta", "effect_attempts", "accepted_receipts",
                  "verified_stops", "quarantined", "cancelled_allocations"):
        require(not db.execute("SELECT 1 FROM " + table + " WHERE session=?",
                               (r["session"],)).fetchone())
    require(not os.path.lexists(scope_record(r["scope"]))
            and not os.path.lexists(STATE / ("stop-" + r["scope"]))
            and not os.path.lexists(CG / scope_slice(r["scope"])))
    require(properties(r["scope"])["LoadState"] == "not-found")
    require(slice_idle(r["scope"]))
    db.execute("INSERT INTO cancelled_allocations VALUES(?,?,?,?)",
               (r["session"], r["scope"], r["actor"], r["wire"]))
    db.execute("UPDATE records SET state='CANCELLED' WHERE session=?", (r["session"],))


def recover_unbound(db):
    # Never fail startup merely because one allocation cannot be reconciled.
    # No START can occur before the PREPARED binding commit. Only a durable
    # exact intent permits reconstruction of a never-started slice.
    for r in db.execute("SELECT * FROM records WHERE state='ALLOCATED'").fetchall():
        try:
            with transaction(db):
                intent = db.execute("SELECT * FROM bind_intents WHERE session=?",
                                    (r["session"],)).fetchone()
                if intent is None:
                    cancel_unbound(db, r)
                    continue
                b = parse_binding(intent["binding"].split(" "))
                require((b["session"], b["scope"], b["actor"], b["wire"]) ==
                        (r["session"], r["scope"], r["actor"], r["wire"]))
                require(b["boot"] == local_id() and r["binding"] is None)
                for table in ("scope_meta", "effect_attempts", "accepted_receipts",
                              "verified_stops", "stop_progress"):
                    require(not db.execute("SELECT 1 FROM " + table + " WHERE session=?",
                                           (r["session"],)).fetchone())
                require(properties(b["scope"])["LoadState"] == "not-found")
                path = scope_path(b)
                record = scope_record(b["scope"])
                if not os.path.lexists(path):
                    require(not os.path.lexists(record))
                    # A cancelled systemd caller may have left a pending
                    # start. Never certify cancellation while it is queued.
                    require(slice_idle(b["scope"]))
                    cancel_unbound(db, r)
                    continue
                finite.root_dir(path)
                require(not finite.populated(path))
                inode = path.stat().st_ino
                if os.path.lexists(record):
                    original, meta = read_scope(record)
                    require(original["binding"] == b["binding"] and meta["inode"] == inode)
                else:
                    register_scope(b, inode)
                latch_stop(b)
                db.execute("INSERT INTO scope_meta(session,inode,guardian,mem,tasks,cpu) VALUES(?,?,?,?,?,?)",
                           (b["session"], inode, intent["guardian"], intent["mem"],
                            intent["tasks"], intent["cpu"]))
                db.execute("UPDATE records SET binding=?,state='STOPPING',expires=?,mono_end=? WHERE session=?",
                           (b["binding"], b["expires"], b["end"], b["session"]))
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError):
            # Preserve every identity and permit diagnostics on the socket.
            # A malformed or unproven scope is never silently adopted.
            with transaction(db):
                db.execute("INSERT OR IGNORE INTO quarantined VALUES(?)", (r["session"],))

def verified_stop(db, r):
    p = db.execute("SELECT * FROM verified_stops WHERE session=?", (r["session"],)).fetchone()
    m = db.execute("SELECT * FROM scope_meta WHERE session=?", (r["session"],)).fetchone()
    return (r["state"] == "STOPPED" and p is not None and m is not None
            and r["binding"] is not None and p["binding"] == r["binding"]
            and p["inode"] == m["inode"] and p["invocation"] == m["invocation"]
            and p["attempted"] == m["attempted"]
            and (not m["attempted"] or finite.GEN.fullmatch(m["invocation"])))


def allocate(db, actor, wire, site=None):
    require(journal.ID.fullmatch(actor))
    job = opening_job(wire)
    with transaction(db):
        require(wall() < job["lease"]["expires_at"])
        journal_admission(db, "records", MAX_ALLOCATIONS)
        sessions = [r[0] for r in db.execute("SELECT session FROM records")]
        require(not db.execute("SELECT 1 FROM quarantined LIMIT 1").fetchone())
        require(not db.execute("SELECT 1 FROM effect_attempts WHERE outcome IS NULL LIMIT 1").fetchone())
        require(not db.execute("SELECT 1 FROM effect_attempts WHERE request_id=? OR job_id=? OR lease_id=?",
                               (job["request"]["request_id"], job["request"]["job_id"], job["lease"]["lease_id"])).fetchone())
        identities = set()
        for session_id in sessions:
            r = db.execute("SELECT * FROM records WHERE session=?", (session_id,)).fetchone()
            if r["state"] == "ALLOCATED" and wall() >= opening_job(r["wire"])["lease"]["expires_at"]:
                cancel_unbound(db, r)
                r = db.execute("SELECT * FROM records WHERE session=?", (r["session"],)).fetchone()
            require(verified_stop(db, r) or cancelled_allocation(db, r))
            old = opening_job(r["wire"])
            # Semantic identity, not JSON spelling. Never reuse a retained job,
            # request, or lease for the same authenticated agent.
            if old["request"]["agent_id"] == job["request"]["agent_id"]:
                require(all(old["request"][k] != job["request"][k]
                            for k in ("request_id", "job_id")))
                require(old["lease"]["lease_id"] != job["lease"]["lease_id"])
            identities.update((r["session"], r["scope"]))
        session, scope = uuid.uuid4().hex, uuid.uuid4().hex
        require(session != scope and session not in identities and scope not in identities)
        db.execute("INSERT INTO records VALUES(?,?,?,?,NULL,'ALLOCATED',NULL,NULL)",
                   (session, scope, actor, wire))
        if site is not None:
            acceptance_open(actor, job, site)
            require(site_authority(site["_peer_pid"], site["agent_uid"], site["agent_gid"]) == site)
            db.execute("INSERT INTO site_acceptance_pins VALUES(?,?,?,?,?)",
                       (session, site["_namespace"], site["_marker"], site["_peer_pid"],
                        site["_peer_identity"]))
    return "ALLOC " + session + " " + scope


def lookup(db, b):
    r = db.execute("SELECT * FROM records WHERE session=?", (b["session"],)).fetchone()
    require(r is not None and (r["actor"], r["scope"], r["wire"]) ==
            (b["actor"], b["scope"], b["wire"]))
    require(r["binding"] == b["binding"])
    m = db.execute("SELECT * FROM scope_meta WHERE session=?", (b["session"],)).fetchone()
    require(m is not None)
    return r, m


def within_lifetime(b, now, tick, handoff):
    return (b["issued"] <= now <= MAX_SAFE and b["tick"] <= tick <= MAX_SAFE
            and (b["expires"] is None or (now < b["expires"] and tick < b["end"]))
            and (handoff or (now < b["opening_wall"] and tick < b["opening_mono"])))


def fresh(b, m, now, tick):
    return (within_lifetime(b, now, tick, m["handoff"])
            and m["seq"] > 0 and m["seen"] <= tick < m["seen"] + MAX_FRESH <= MAX_SAFE
            and m["seen_wall"] <= now < m["seen_wall"] + MAX_FRESH <= MAX_SAFE
            and abs((now-m["seen_wall"]) - (tick-m["seen"])) <= 2)


def scope_ok(b, m):
    return b["boot"] == local_id() and m["inode"] == scope_path(b).stat().st_ino


def guard_identity():
    require(ctl("is-active", GUARD).strip() == "active")
    value = ctl("show", "-p", "InvocationID", "--value", GUARD).strip()
    require(finite.GEN.fullmatch(value))
    return value


def guard_active():
    return bool(guard_identity())


def guard_matches(m):
    return m["guardian"] == guard_identity()


def stop_timer(scope):
    for name in (timer(scope)+".timer", timer(scope)+".service"):
        def state():
            raw = ctl("show", "-pLoadState", "-pActiveState", "-pJob", name)
            values = dict(line.split("=", 1) for line in raw.splitlines())
            require(set(values) == {"LoadState", "ActiveState", "Job"})
            return values
        before = state()
        if before["LoadState"] != "not-found":
            ctl("stop", name)
        after = state()
        require(after["LoadState"] in ("loaded", "not-found")
                and after["ActiveState"] in ("inactive", "failed")
                and after["Job"] in ("", "0"))


def session_properties(r, budget, live, lifetime=None):
    excluded = ("Slice=", "User=", "Group=", "TemporaryFileSystem=/work:")
    if live or lifetime is not None:
        excluded += ("RuntimeMaxSec=",)
    props = [x for x in finite.properties(r, budget) if not x.startswith(excluded)]
    if not live and lifetime is not None:
        require(lifetime > 0)
        props.append("RuntimeMaxSec=" + str(lifetime) + "ms")
    return props


def launch_budgets(b, now, tick):
    gate_end, gate_wall = b["opening_mono"], b["opening_wall"]
    budget = min(gate_end-tick, gate_wall-now)
    require(budget > 0)
    lifetime = None if b["live"] else min(b["end"]-tick, b["expires"]-now)
    require(lifetime is None or lifetime >= budget)
    return gate_end, gate_wall, budget, lifetime


def slice_status(scope):
    raw = ctl("show", "-pLoadState", "-pActiveState", "-pJob", scope_slice(scope))
    values = dict(line.split("=", 1) for line in raw.splitlines())
    require(set(values) == {"LoadState", "ActiveState", "Job"})
    return values


def slice_idle(scope):
    v = slice_status(scope)
    return (v["LoadState"] in ("loaded", "not-found")
            and v["ActiveState"] in ("inactive", "failed")
            and v["Job"] in ("", "0"))


def finish_slice(b, m):
    path = scope_path(b)
    if os.path.lexists(path):
        require(scope_ok(b, m) and not finite.populated(path))
        original, registered = read_scope(scope_record(b["scope"]))
        require(original["binding"] == b["binding"] and registered["inode"] == m["inode"])
        ctl("stop", scope_slice(b["scope"]))
    require(slice_idle(b["scope"]) and not os.path.lexists(path))


def progress(db, b, m):
    p = db.execute("SELECT * FROM stop_progress WHERE session=?", (b["session"],)).fetchone()
    if p is not None:
        require((p["binding"], p["inode"], p["invocation"], p["attempted"]) ==
                (b["binding"], m["inode"], m["invocation"], m["attempted"]))
        require(not m["attempted"] or finite.GEN.fullmatch(m["invocation"]))
    return p


def limits(m):
    return dict(mem=m["mem"], tasks=m["tasks"], cpu=m["cpu"])


def seal(db, b):
    with transaction(db):
        r, m = lookup(db, b)
        if r["state"] != "STOPPED":
            if r["state"] == "UNKNOWN":
                db.execute("INSERT OR IGNORE INTO quarantined VALUES(?)", (b["session"],))
            db.execute("UPDATE records SET state='STOPPING' WHERE session=?", (b["session"],))
    return m


def kill_exact(b, m):
    # The per-session slice name is never reused. Check durable original
    # identity and the actual opened cgroup descriptor, not its parent.
    m = dict(m)
    original, registered = read_scope(scope_record(b["scope"]))
    require(original["binding"] == b["binding"] and registered["inode"] == m["inode"])
    require(b["boot"] == local_id())
    fd = os.open(scope_path(b), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(os.fstat(fd).st_ino == m["inode"])
        k = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            require(os.write(k, b"1") == 1)
        finally:
            os.close(k)
    finally:
        os.close(fd)
    # A start without recorded invocation is ambiguous. Cancel only the
    # unique unit; do not certify it from an empty slice.
    if m.get("attempted", True) and not m.get("invocation"):
        ctl("--no-block", "stop", unit(b["scope"]))


def emergency_stop(db, b, m, kill):
    try:
        try:
            latch_stop(b)
        finally:
            kill(b, m)
    finally:
        try:
            seal(db, b)
        except sqlite3.Error:
            pass


def emergency_fallback(db, kill):
    for path in sorted(STATE.glob("scope-*.json")):
        try:
            b, m = read_scope(path)
            if b["boot"] == local_id() and scope_path(b).exists():
                emergency_stop(db, b, m, kill)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue


@contextlib.contextmanager
def read_snapshot(db):
    db.execute("BEGIN")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def guardian_step(db, previous, now, tick, identity, kill, clock=None):
    # The explicit clock injection is for deterministic tests. Production
    # samples only AFTER the coherent record/metadata snapshot.
    sample = clock if clock is not None else lambda: (now, tick)
    def rollback(current, old):
        return (current[0] < old[0] or current[1] < old[1]
                or abs((current[0]-old[0]) - (current[1]-old[1])) > 2)
    try:
        with read_snapshot(db):
            rows = db.execute("SELECT binding FROM records WHERE binding IS NOT NULL AND state != 'STOPPED'").fetchall()
            snapshots = [(b, *lookup(db, b)) for b in
                         (parse_binding(row["binding"].split(" ")) for row in rows)]
        current = sample()
        clock_bad = rollback(current, previous)
        for b, r, m in snapshots:
            while True:
                valid_identity = identity(b, m) if not stopped_intent(b) else False
                with read_snapshot(db):
                    actual_r, actual_m = lookup(db, b)
                    latest = sample()
                    clock_bad = clock_bad or rollback(latest, current)
                    current = latest
                    if actual_r["state"] == "STOPPED":
                        break
                    # Current absolute/authority expiry is irreversible
                    # even if AUTH or HANDOFF changed the observed revision.
                    already_latched = stopped_intent(b)
                    irrevocable = (clock_bad or already_latched
                                   or actual_r["state"] in ("STOPPING", "UNKNOWN")
                                   or not within_lifetime(b, *current, actual_m["handoff"])
                                   or ((actual_r["state"] != "PREPARED" or actual_m["seq"])
                                       and not fresh(b, actual_m, *current)))
                    if not irrevocable and (tuple(actual_r) != tuple(r) or tuple(actual_m) != tuple(m)):
                        # AUTH/HANDOFF committed between observation and
                        # decision. Re-evaluate identity and current authority.
                        r, m = actual_r, actual_m
                        continue
                    r, m = actual_r, actual_m
                    stop = (irrevocable or not valid_identity
                            or ((r["state"] != "PREPARED" or m["seq"])
                                and not fresh(b, m, *current))
                            or not within_lifetime(b, *current, m["handoff"]))
                    if stop:
                        # Record the predicate from the same coherent snapshot;
                        # do not make a second identity or clock decision.
                        reason = ("clock" if clock_bad else
                                  "latched" if already_latched else
                                  "state" if r["state"] in ("STOPPING", "UNKNOWN") else
                                  "lifetime" if not within_lifetime(b, *current, m["handoff"]) else
                                  "freshness" if (r["state"] != "PREPARED" or m["seq"]) and
                                  not fresh(b, m, *current) else "identity")
                        # Latch under the coherent read snapshot, no writer
                        # lock before independent exact-scope signal.
                        try:
                            latch_stop(b)
                        except OSError:
                            pass
                if stop:
                    try:
                        emergency_stop(db, b, m, kill)
                    finally:
                        if not already_latched:
                            failure_diagnostic("guardian_stop", detail="reason=" + reason)
                break
        return current
    except sqlite3.Error as error:
        try:
            emergency_fallback(db, kill)
        finally:
            failure_diagnostic("guardian_fallback_sqlite", error)
        return sample()

class Backend:
    def __init__(self, db, installed=False):
        self.db = db
        self.installed = installed
        self.relays = {}
        self.children = {}
        self.terminals = {}
        self.clock_sample = (wall(), mono())

    def authority(self, b):
        if self.installed:
            hosted = site_pin_check(self.db, b)
            if hosted:
                self.clock()
            return hosted
        return False

    def bind(self, b, lim):
        self.authority(b)
        require(b["boot"] == local_id() and b["broker"] == generation())
        require(within_lifetime(b, wall(), mono(), False))
        finite.root_dir(CG)
        require(not finite.populated(CG))
        guardian_id = guard_identity()
        with transaction(self.db):
            r = self.db.execute("SELECT * FROM records WHERE session=?", (b["session"],)).fetchone()
            require(r is not None and r["state"] == "ALLOCATED" and r["binding"] is None)
            require((r["actor"], r["scope"], r["wire"]) == (b["actor"], b["scope"], b["wire"]))
            path = scope_path(b)
            require(not os.path.lexists(path) and not os.path.lexists(scope_record(b["scope"]))
                    and not stopped_intent(b))
            self.db.execute("INSERT INTO bind_intents VALUES(?,?,?,?,?,?)",
                            (b["session"], b["binding"], guardian_id,
                             lim["mem"], lim["tasks"], lim["cpu"]))
        # The exact intent is now durable before any external creation.
        with transaction(self.db):
            require(within_lifetime(b, wall(), mono(), False))
            require(not stopped_intent(b))
            self.authority(b)
            ctl("start", scope_slice(b["scope"]))
            ctl("set-property", "--runtime", scope_slice(b["scope"]), *finite.limit_props(lim))
            finite.root_dir(path)
            finite.finite_limits(path, lim)
            require(not finite.populated(path))
            inode = path.stat().st_ino
            register_scope(b, inode)
            self.authority(b)
            require(not stopped_intent(b) and within_lifetime(b, wall(), mono(), False))
            self.db.execute("INSERT INTO scope_meta(session,inode,guardian,mem,tasks,cpu) VALUES(?,?,?,?,?,?)",
                            (b["session"], inode, guardian_id, lim["mem"], lim["tasks"], lim["cpu"]))
            self.db.execute("UPDATE records SET binding=?,state='PREPARED',expires=?,mono_end=? WHERE session=?",
                            (b["binding"], b["expires"], b["end"], b["session"]))
        return "PREPARED", []

    def revoke(self, b, seq):
        # A trusted exact revoke reduces authority. Validate the committed
        # snapshot without requesting a writer lock; uncertainty denies.
        try:
            r, m = lookup(self.db, b)
        except (sqlite3.Error, ValueError):
            original, m = read_scope(scope_record(b["scope"]))
            require(original["binding"] == b["binding"])
            emergency_stop(self.db, b, m, kill_exact)
            raise
        require(r["state"] in ("PREPARED", "ARMED", "STARTING", "RUNNING"))
        require(scope_ok(b, m) and b["broker"] == generation() and seq > m["seq"])
        # Revocation only reduces authority, even after expiry.
        try:
            latch_stop(b)
        finally:
            kill_exact(b, m)
        with transaction(self.db):
            r, current = lookup(self.db, b)
            require(seq > current["seq"] and r["state"] != "STOPPED")
            self.db.execute("UPDATE scope_meta SET seq=? WHERE session=?", (seq, b["session"]))
            if r["state"] == "UNKNOWN":
                self.db.execute("INSERT OR IGNORE INTO quarantined VALUES(?)", (b["session"],))
            self.db.execute("UPDATE records SET state='STOPPING' WHERE session=?", (b["session"],))
        return "CONTROL", []

    def control(self, b, verb, seq, receipt=None, mono_end=None, wall_end=None):
        if verb == "REVOKE":
            return self.revoke(b, seq)
        require(verb in ("AUTH", "HANDOFF"))
        self.authority(b)
        # This is a trusted local agent endpoint, not remote authentication.
        # I01 must call only from the accepted D13 feed/current policy path.
        with transaction(self.db):
            r, m = lookup(self.db, b)
            require(not stopped_intent(b) and r["state"] in ("PREPARED", "ARMED", "STARTING", "RUNNING"))
            require(scope_ok(b, m) and b["broker"] == generation())
            require(m["seq"] < seq <= MAX_SAFE)
            self.authority(b)
            # Sample only after acquiring the writer transaction.
            now, tick = self.clock()
            require(within_lifetime(b, now, tick, m["handoff"]))
            require(not m["seq"] or (m["seen"] <= tick and m["seen_wall"] <= now))
            if verb == "AUTH":
                require(not m["seq"] or fresh(b, m, now, tick))
                require(within_lifetime(b, now, tick, m["handoff"]))
                require(receipt is not None and journal.ID.fullmatch(receipt))
                require(type(mono_end) is int and type(wall_end) is int
                        and MAX_FRESH <= mono_end <= MAX_SAFE and MAX_FRESH <= wall_end <= MAX_SAFE)
                source_tick, source_wall = mono_end-MAX_FRESH, wall_end-MAX_FRESH
                require(source_tick <= tick < mono_end and source_wall <= now < wall_end)
                require(abs((now-source_wall) - (tick-source_tick)) <= 2)
                require(not m["seq"] or (source_tick >= m["seen"] and source_wall >= m["seen_wall"]))
                journal_admission(self.db, "accepted_receipts", MAX_AUTH_RECEIPTS)
                require(self.db.execute("SELECT 1 FROM accepted_receipts WHERE receipt=?",
                                        (receipt,)).fetchone() is None)
                self.db.execute("INSERT INTO accepted_receipts VALUES(?,?)", (b["session"], receipt))
                self.db.execute("UPDATE scope_meta SET seq=?,seen=?,seen_wall=? WHERE session=?",
                                (seq, source_tick, source_wall, b["session"]))
            elif verb == "HANDOFF":
                require(r["state"] == "RUNNING" and not m["handoff"] and fresh(b, m, now, tick))
                # Handoff never refreshes heartbeat or extends TTL.
                self.db.execute("UPDATE scope_meta SET seq=?,handoff=1 WHERE session=?",
                                (seq, b["session"]))
        if verb == "HANDOFF" and b["live"]:
            now, tick = self.clock()
            if stopped_intent(b) or not fresh(b, m, now, tick):
                self.latch_effect(b)
                raise ValueError("late handoff")
        return "CONTROL", []

    def active(self, b, expected):
        self.authority(b)
        r, m = lookup(self.db, b)
        require(not stopped_intent(b))
        require(r["state"] == expected)
        require(scope_ok(b, m))
        require(b["broker"] == generation())
        require(guard_matches(m))
        now, tick = self.clock()
        require(not stopped_intent(b) and fresh(b, m, now, tick))
        return m

    def arm(self, b):
        m = self.active(b, "PREPARED")
        require(not finite.populated(scope_path(b)))
        finite.finite_limits(scope_path(b), limits(m))
        # Both independent wall and monotonic timer triggers are immutable.
        # The timer callback latches and signals before sealing the journal.
        if b["expires"] is not None:
            finite.command([finite.SYSTEMDRUN, "--quiet", "--unit="+timer(b["scope"]),
                        "--on-boot="+str(b["end"])+"ms", "--on-calendar="+finite.calendar(b["expires"]),
                        "--timer-property=AccuracySec=1ms", "--timer-property=RemainAfterElapse=yes",
                        "--timer-property=RandomizedDelaySec=0", "--property=Type=oneshot",
                        "--property=TimeoutStartSec=2s", "/usr/bin/python3", "-I",
                        "/usr/local/libexec/llmd-personal/session_broker.py", "expire", b["scope"]])
            require(ctl("is-active", timer(b["scope"])+".timer").strip() == "active")
        with transaction(self.db):
            self.active(b, "PREPARED")
            require(not finite.populated(scope_path(b)))
            self.db.execute("UPDATE records SET state='ARMED' WHERE session=?", (b["session"],))
        return "ARMED", []

    def start(self, b):
        with transaction(self.db):
            m = self.active(b, "ARMED")
            require(not m["attempted"] and not finite.populated(scope_path(b)))
            if b["expires"] is not None:
                require(ctl("is-active", timer(b["scope"])+".timer").strip() == "active")
            finite.finite_limits(scope_path(b), limits(m))
            self.db.execute("UPDATE scope_meta SET attempted=1 WHERE session=?", (b["session"],))
            self.db.execute("UPDATE records SET state='STARTING' WHERE session=?", (b["session"],))
        master = slave = None
        outer = []
        last_observation = last_poll_error = None
        try:
            master, slave = os.openpty()
            import tty
            tty.setraw(slave)
            fcntl.ioctl(slave, 0x5414, struct.pack("HHHH", b["rows"], b["cols"], 0, 0))
            hosted = self.authority(b)
            gate_end, gate_wall, budget, lifetime = launch_budgets(b, *self.clock())
            r = dict(limits(m), profile="tty", rows=b["rows"], cols=b["cols"],
                     end=gate_end, deadline=gate_wall)
            props = session_properties(r, budget, b["live"], lifetime)
            workspace = "rw,size=64M,nr_inodes=8192,mode=0700,uid=" + str(pwd.getpwnam(CHILD_USER).pw_uid)
            props += ["User="+CHILD_USER, "Group="+CHILD_USER, "TemporaryFileSystem=/work:"+workspace,
                      "Slice=" + scope_slice(b["scope"]), "BindsTo=" + GUARD + " " + BROKER,
                      "After=" + GUARD + " " + BROKER]
            if hosted:
                props = [p for p in props if not p.startswith("ProtectHome=")]
                props += ["ProtectHome=yes", "PrivateNetwork=yes",
                          "RestrictAddressFamilies=AF_UNIX",
                          "InaccessiblePaths=/run/llmd-session -/run/llmd-personal"]
            args = [finite.SYSTEMDRUN, "--quiet", "--pipe", "--unit=" + unit(b["scope"]),
                    *["--property=" + x for x in props], "--", finite.GATE,
                    "tty", str(gate_end), str(gate_wall), "0"]
            child = subprocess.Popen(args, env=finite.ENV, stdin=slave, stdout=slave,
                                     stderr=slave, close_fds=True)
            self.children[b["session"]] = child
            os.close(slave)
            slave = None
            until = min(gate_end, mono()+1200)
            v = None
            while mono() < until:
                try:
                    obs = properties(b["scope"])
                    last_observation = obs
                    if obs["ActiveState"] == "active" and int(obs["MainPID"]) > 0:
                        v = obs
                        break
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    last_poll_error = error
                time.sleep(.01)
            require(v is not None and identity_ok(v, b["scope"]))
            process_identity(v, b["scope"])
            if hosted:
                pid = int(v["MainPID"])
                require(os.stat("/proc/%d/ns/net" % pid).st_ino != os.stat("/proc/self/ns/net").st_ino)
                require(ctl("show", "-p", "PrivateNetwork", "--value", unit(b["scope"])).strip() == "yes")
                require(ctl("show", "-p", "ProtectHome", "--value", unit(b["scope"])).strip() == "yes")
            finite.finite_limits(scope_path(b) / unit(b["scope"]), r)
            require(finite.populated(scope_path(b)))
            with transaction(self.db):
                self.active(b, "STARTING")
                self.db.execute("UPDATE scope_meta SET invocation=? WHERE session=?",
                                (v["InvocationID"], b["session"]))
            # The old bidirectional outer relay was an uncontrolled second
            # input/resize path. Keep the actual master exclusively in this
            # broker. The frozen OwnedIo ABI receives an isolated PTY token:
            # no relay, no data or window-size forwarding, no inner fd.
            gate_fd = master
            token, token_slave = os.openpty()
            outer = [token]
            os.close(token_slave)
            os.set_blocking(token, False)
            os.set_blocking(master, False)
            self.terminals[b["session"]] = [master, 0, False]
            master = None
            # Persist release marker before the gate write. Guardian state CAS
            # and the gate's own absolute/monotonic deadline both constrain it.
            with transaction(self.db):
                self.active(b, "STARTING")
                self.db.execute("UPDATE scope_meta SET released=1 WHERE session=?", (b["session"],))
            with transaction(self.db):
                self.active(b, "STARTING")
                require(os.write(gate_fd, b"G") == 1)
                self.db.execute("UPDATE records SET state='RUNNING' WHERE session=?", (b["session"],))
            result, outer = outer, []
            return "TERMINAL", result
        except BaseException as error:
            try:
                self.stop(b)
            except Exception as cleanup_error:
                failure_diagnostic("start_cleanup", cleanup_error)
            start_diagnostic(error, last_observation, last_poll_error)
            raise
        finally:
            for fd in [master, slave, *outer]:
                if fd is not None:
                    os.close(fd)

    def clock(self):
        now, tick = wall(), mono()
        old_wall, old_tick = self.clock_sample
        require(old_wall <= now <= MAX_SAFE and old_tick <= tick <= MAX_SAFE)
        # A backward wall adjustment hidden between samples must not create
        # new budget. Tolerate only millisecond sampling granularity.
        require(abs((now-old_wall) - (tick-old_tick)) <= 2)
        self.clock_sample = now, tick
        return now, tick

    def signal_stop(self, b):
        # Exact registry fallback on unreadable SQLite, no writer before signal.
        try:
            r, m = lookup(self.db, b)
            if r["state"] == "STOPPED" and verified_stop(self.db, r):
                return
        except sqlite3.Error:
            original, m = read_scope(scope_record(b["scope"]))
            require(original["binding"] == b["binding"])
        try:
            latch_stop(b)
        finally:
            kill_exact(b, m)

    def latch_effect(self, b):
        try:
            self.signal_stop(b)
        except (OSError, ValueError, subprocess.SubprocessError):
            # Missing physical proof never becomes STOPPED.
            pass
        with transaction(self.db):
            r, _ = lookup(self.db, b)
            self.db.execute("INSERT OR IGNORE INTO quarantined VALUES(?)", (b["session"],))
            if r["state"] != "STOPPED":
                self.db.execute("UPDATE records SET state='UNKNOWN' WHERE session=?", (b["session"],))
        try:
            self.stop(b)
        except Exception:
            pass

    def effect(self, b, actor, deadline, wire, acceptance=False):
        # Only the existing trusted local UID and borrowed permit adapter
        # supply these fields; wire identifiers alone never grant authority.
        require(actor == b["actor"])
        job = followup(b, wire)
        request, lease = job["request"], job["lease"]
        op, payload = request["operation"]["kind"], request["operation"]["payload"]
        require(0 < deadline <= min(request["deadline"], lease["expires_at"]))
        require(b["expires"] is None or deadline <= b["expires"])
        terminal = self.terminals.get(b["session"])
        require(terminal is not None)
        try:
            # Re-observe exact live kernel identity, invocation and limits.
            self.observe(b)
            with transaction(self.db):
                m = self.active(b, "RUNNING")
                require(m["handoff"] and m["released"] and m["attempted"])
                now, tick = self.clock()
                require(now < deadline)
                end = tick + deadline-now
                require(tick < end <= MAX_SAFE)
                if b["end"] is not None:
                    end = min(b["end"], end)
                if self.authority(b):
                    # Only the three fixed hosted effects, once in order.
                    # The trusted Rust scheduler still owns cloud receipt and
                    # fence correlation; local success never mints a receipt.
                    prior = self.db.execute(
                        "SELECT wire,outcome FROM effect_attempts WHERE session=? ORDER BY rowid",
                        (b["session"],)).fetchall()
                    sequence = ("terminal_write", "terminal_read", "terminal_resize")
                    require(len(prior) < len(sequence) and op == sequence[len(prior)])
                    require(all(row["outcome"] is not None
                                and followup(b, row["wire"])["request"]["operation"]["kind"] == sequence[i]
                                for i, row in enumerate(prior)))
                journal_admission(self.db, "effect_attempts", MAX_EFFECT_ATTEMPTS)
                for row in self.db.execute("SELECT wire FROM records"):
                    old = opening_job(row["wire"])
                    require(request["request_id"] != old["request"]["request_id"]
                            and request["job_id"] != old["request"]["job_id"]
                            and lease["lease_id"] != old["lease"]["lease_id"])
                self.db.execute("INSERT INTO effect_attempts VALUES(?,?,?,?,?,?,?,NULL)",
                                (b["session"], request["request_id"], request["job_id"],
                                 lease["lease_id"], lease["fencing_token"],
                                 payload.get("write_id"), wire))
            # The single reviewed acceptance read waits outside a journal
            # writer transaction. No second operation or write is issued.
            collected = None
            if acceptance and op == "terminal_read":
                require(not b["live"] and payload["cursor"] == 0 and payload["max_bytes"] == 256)
                require(terminal[1] == 0)
                def read_checkpoint():
                    self.authority(b)
                    r, current = lookup(self.db, b)
                    now, tick = self.clock()
                    require(r["state"] == "RUNNING" and current["handoff"]
                            and not stopped_intent(b) and fresh(b, current, now, tick)
                            and now < deadline and tick < end)
                    return tick
                collected = acceptance_read(terminal[0], terminal[2], read_checkpoint,
                                            min(end, tick + ACCEPTANCE_READ_WAIT_MS))
                if self.authority(b):
                    require(re.search(rb"(?:^|\n)LLMD_OK\r?\n", collected[0]))
            # Attempt is durable before entering the effect transaction.
            # The independent stop latch is checked even if journal seal
            # is blocked by this transaction.
            with transaction(self.db):
                self.active(b, "RUNNING")
                def checkpoint():
                    self.authority(b)
                    r, m = lookup(self.db, b)
                    now, tick = self.clock()
                    require(not stopped_intent(b) and r["state"] == "RUNNING" and m["handoff"]
                            and fresh(b, m, now, tick) and now < deadline and tick < end)
                checkpoint()
                fd, cursor, eof = terminal
                if op == "terminal_write":
                    data = decode_data(payload["data"])
                    checkpoint()
                    n = os.write(fd, data)
                    require(n == len(data))
                    result = dict(session_id=b["session"], write_id=payload["write_id"], bytes=n)
                    kind = "terminal_written"
                elif op == "terminal_resize":
                    size = struct.pack("HHHH", payload["rows"], payload["cols"], 0, 0)
                    checkpoint()
                    fcntl.ioctl(fd, 0x5414, size)
                    require(fcntl.ioctl(fd, 0x5413, bytes(8)) == size)
                    result = dict(session_id=b["session"], rows=payload["rows"], cols=payload["cols"])
                    kind = "terminal_resized"
                else:
                    require(payload["cursor"] == cursor)
                    checkpoint()
                    data = b""
                    if collected is not None:
                        data, eof = collected
                    elif not eof:
                        try:
                            data = os.read(fd, min(payload["max_bytes"], finite.OUTPUT_LIMIT-cursor+1))
                            eof = not data
                        except BlockingIOError:
                            pass
                        except OSError as e:
                            if e.errno != errno.EIO:
                                raise
                            eof = True
                    require(cursor + len(data) <= finite.OUTPUT_LIMIT)
                    terminal[1:] = [cursor+len(data), eof]
                    result = dict(cursor=cursor, next_cursor=cursor+len(data),
                                  data=dict(encoding="hex", data=data.hex()), eof=eof)
                    kind = "terminal_read"
                checkpoint()
                encoded = json.dumps(dict(kind=kind, payload=result), separators=(",", ":"))
                self.db.execute("UPDATE effect_attempts SET outcome=? WHERE session=? AND request_id=?",
                                (encoded, b["session"], request["request_id"]))
            # A late commit/response or independently latched stop is not
            # a positive observation, even before the operation deadline.
            self.authority(b)
            now, tick = self.clock()
            require(not stopped_intent(b) and fresh(b, m, now, tick)
                    and now < deadline and tick < end)
            return " ".join(("EFFECT", request["request_id"], request["job_id"],
                             lease["lease_id"], str(lease["fencing_token"]),
                             encoded.encode("ascii").hex())), []
        except Exception:
            self.latch_effect(b)
            raise

    def observe(self, b):
        self.authority(b)
        r, m = lookup(self.db, b)
        state = r["state"]
        require(not stopped_intent(b) and state in ("PREPARED", "ARMED", "RUNNING"))
        require(scope_ok(b, m) and b["broker"] == generation() and guard_matches(m))
        if state == "PREPARED":
            require(within_lifetime(b, wall(), mono(), False))
            require(not m["attempted"] and not finite.populated(scope_path(b)))
            finite.finite_limits(scope_path(b), limits(m))
        elif state == "ARMED":
            self.active(b, state)
            require(not m["attempted"] and not finite.populated(scope_path(b)))
            if b["expires"] is not None:
                require(ctl("is-active", timer(b["scope"])+".timer").strip() == "active")
            finite.finite_limits(scope_path(b), limits(m))
        else:
            self.active(b, state)
            v = properties(b["scope"])
            require(identity_ok(v, b["scope"]) and v["InvocationID"] == m["invocation"])
            require(v["ActiveState"] == "active" and int(v["MainPID"]) > 0 and finite.populated(scope_path(b)))
            process_identity(v, b["scope"])
            finite.finite_limits(scope_path(b) / unit(b["scope"]), limits(m))
        return state, []

    def stop(self, b):
        try:
            row = self.db.execute("SELECT * FROM records WHERE session=?", (b["session"],)).fetchone()
            if row is not None and row["state"] == "ALLOCATED":
                intent = self.db.execute("SELECT binding FROM bind_intents WHERE session=?",
                                         (b["session"],)).fetchone()
                require(intent is not None and intent["binding"] == b["binding"])
                recover_unbound(self.db)
            r, m = lookup(self.db, b)
            if r["state"] == "STOPPED":
                require(verified_stop(self.db, r))
                return "STOPPED", []
            p = progress(self.db, b, m)
        except sqlite3.Error:
            # A direct STOP must preserve the registry-only emergency
            # signal even when the journal cannot be read.
            self.signal_stop(b)
            raise
        if p is None or not p["cleanup"] or os.path.lexists(scope_path(b)):
            self.signal_stop(b)
        latch_stop(b)
        m = seal(self.db, b)
        terminal = self.terminals.pop(b["session"], None)
        if terminal is not None:
            os.close(terminal[0])
        relay = self.relays.pop(b["session"], None)
        if relay is not None:
            # A relay that failed before its thread started still owns FDs.
            if relay.thread.ident is None:
                for fd in list(relay.fds):
                    relay.close_fd(fd)
            else:
                relay.stop()
        if p is None or not p["cleanup"]:
            require(scope_ok(b, m))
            until = mono() + 500
            while finite.populated(scope_path(b)) and mono() < until:
                time.sleep(.01)
            require(not finite.populated(scope_path(b)))
            if m["attempted"] and not m["invocation"]:
                # The attempt is durable but exact invocation is unknown.
                # Signal/cancel is safe; absence is not a reap certificate.
                with transaction(self.db):
                    self.db.execute("INSERT OR IGNORE INTO quarantined VALUES(?)", (b["session"],))
                raise ValueError("unknown invocation")
            if p is None:
                v = properties(b["scope"])
                require(finite.reap_proof(v, m["invocation"]) if m["attempted"]
                        else v["LoadState"] == "not-found")
                with transaction(self.db):
                    self.db.execute("INSERT INTO stop_progress VALUES(?,?,?,?,?,0)",
                                    (b["session"], b["binding"], m["inode"], m["invocation"], m["attempted"]))
            # Reap is durable before systemd can discard InvocationID.
            v = properties(b["scope"])
            if not no_unit_work(v):
                require(m["attempted"] and finite.reap_proof(v, m["invocation"]))
                ctl("stop", unit(b["scope"]))
            elif v["LoadState"] != "not-found" and m["attempted"]:
                require(v["InvocationID"] == m["invocation"])
                ctl("stop", unit(b["scope"]))
            child = self.children.get(b["session"])
            if child is not None:
                child.wait(timeout=1)
                self.children.pop(b["session"], None)
            require(scope_ok(b, m) and not finite.populated(scope_path(b)))
            require(no_unit_work(properties(b["scope"])))
            stop_timer(b["scope"])
            require(scope_ok(b, m) and not finite.populated(scope_path(b)))
            with transaction(self.db):
                self.db.execute("UPDATE stop_progress SET cleanup=1 WHERE session=?", (b["session"],))
        else:
            # A missing cgroup is admissible only with earlier exact durable
            # reap/empty/no-work evidence; still recheck unit/timer no-work.
            require(no_unit_work(properties(b["scope"])))
            stop_timer(b["scope"])
        finish_slice(b, m)
        with transaction(self.db):
            r, _ = lookup(self.db, b)
            require(r["state"] == "STOPPING")
            self.db.execute("INSERT INTO verified_stops VALUES(?,?,?,?,?)",
                            (b["session"], b["binding"], m["inode"], m["invocation"], m["attempted"]))
            self.db.execute("UPDATE records SET state='STOPPED' WHERE session=?", (b["session"],))
        return "STOPPED", []

    def dispatch(self, parts, acceptance=False, site=None):
        require(parts and all(parts))
        verb = parts[0]
        if verb == "ALLOC":
            require(len(parts) == 3)
            if site is not None:
                self.clock()
            return allocate(self.db, parts[1], parts[2], site), []
        if verb == "IDENTITY":
            require(len(parts) == 1)
            return "IDENTITY " + local_id() + " " + generation(), []
        b = parse_binding(parts[1:12])
        if verb == "EFFECT":
            require(len(parts) == 15)
            return self.effect(b, parts[12], journal.integer(parts[13]), parts[14], acceptance)
        if verb == "BIND":
            require(len(parts) == 15)
            mem = finite.integer(parts[12], 1, 536870912)
            tasks = finite.integer(parts[13], 1, 128)
            cpu = finite.integer(parts[14], 1, 1000)
            return self.bind(b, dict(mem=mem, tasks=tasks, cpu=cpu))
        if verb == "AUTH":
            require(len(parts) == 16)
            return self.control(b, verb, journal.integer(parts[12]), parts[13],
                                journal.integer(parts[14]), journal.integer(parts[15]))
        if verb in ("HANDOFF", "REVOKE"):
            require(len(parts) == 13)
            return self.control(b, verb, journal.integer(parts[12]))
        require(len(parts) == 12)
        if verb == "ARM":
            return self.arm(b)
        if verb == "START":
            return self.start(b)
        if verb == "OBSERVE":
            return self.observe(b)
        if verb == "AMBIGUOUS":
            self.latch_effect(b)
            return "UNKNOWN", []
        if verb in ("STOP", "RECOVER"):
            return self.stop(b)
        raise ValueError("denied")


def check_install():
    require(os.geteuid() == 0)
    for path in (STATE, RUN, CG, pathlib.Path("/usr/local/libexec/llmd-personal")):
        finite.root_dir(path)
    for path in (STATE / "approved", DB):
        s = path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o777 == 0o600)
    require((STATE / "approved").read_text() == "llmd-session-v1\n")
    uid = pwd.getpwnam("llmd-client").pw_uid
    child = pwd.getpwnam(CHILD_USER)
    require(uid != 0 and child.pw_uid not in (0, uid, pwd.getpwnam("llmd-personal").pw_uid)
            and child.pw_gid != 0)
    require(os.getgrouplist(child.pw_name, child.pw_gid) == [child.pw_gid])
    generation()
    return uid



# Operator-owned evidence is an explicit bounded admission gate, never a
# substitute for physical guest acceptance. Cleanup does not need approval.
def acceptance_file(name, limit):
    fd = os.open(RUN / name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o022 and 0 < s.st_size <= limit)
        data = f.read(limit + 1)
        require(0 < len(data) <= limit)
        return data


def validate_acceptance(c, now):
    journal.keys(c, "version source_sha client_sha256 evidence_sha256 ca_sha256 boot broker guardian "
                 "broker_pid agent_uid agent_gid session_uid operator_uid time_namespace port expires_at")
    require(c["version"] == "llmd-session-acceptance-v1")
    require(re.fullmatch(r"[a-f0-9]{40}", c["source_sha"]))
    for key in ("client_sha256", "evidence_sha256", "ca_sha256"):
        require(re.fullmatch(r"[a-f0-9]{64}", c[key]))
    for key in ("broker", "guardian"):
        require(finite.GEN.fullmatch(c[key]))
    for key in ("broker_pid", "agent_uid", "agent_gid", "session_uid", "operator_uid", "time_namespace", "port", "expires_at"):
        require(type(c[key]) is int and 0 < c[key] <= MAX_SAFE)
    require(c["broker_pid"] > 1 and 1024 <= c["port"] <= 65535
            and now < c["expires_at"] <= now + 120000)
    require(len({c["agent_uid"], c["session_uid"], c["operator_uid"]}) == 3)



SITE_MARKER = "site-acceptance-v1.json"
SITE_VERSION = "llmd-session-site-acceptance-v1"
SITE_EVIDENCE = "site-evidence-v1"
_site_exe_cache = None


def site_file(name, limit):
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    fd = os.open(RUN / name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
                and not s.st_mode & 0o022 and 0 < s.st_size <= limit)
        data = f.read(limit + 1)
        stamp = identity(s)
        require(len(data) == s.st_size and identity(os.fstat(f.fileno())) == stamp
                and identity((RUN / name).lstat()) == stamp)
        return data, stamp


def validate_site_acceptance(c, now):
    journal.keys(c, "version source_sha client_sha256 evidence_sha256 boot broker guardian "
                 "broker_pid agent_uid agent_gid session_uid operator_uid time_namespace expires_at "
                 "origin actor agent epoch operator_generation device_generation device_hash profile")
    require(c["version"] == SITE_VERSION and c["profile"] == "fixed-real-v1")
    require(isinstance(c["source_sha"], str) and re.fullmatch(r"[a-f0-9]{40}", c["source_sha"]))
    for key in ("client_sha256", "evidence_sha256", "device_hash"):
        require(isinstance(c[key], str) and re.fullmatch(r"[a-f0-9]{64}", c[key]))
    for key in ("boot", "actor", "agent", "epoch", "operator_generation", "device_generation"):
        require(isinstance(c[key], str) and journal.ID.fullmatch(c[key]))
    for key in ("broker", "guardian"):
        require(isinstance(c[key], str) and finite.GEN.fullmatch(c[key]))
    for key in ("broker_pid", "agent_uid", "agent_gid", "session_uid", "operator_uid", "time_namespace", "expires_at"):
        require(type(c[key]) is int and 0 < c[key] <= MAX_SAFE)
    require(c["broker_pid"] > 1 and now < c["expires_at"] <= now + 120000)
    require(len({c["agent_uid"], c["session_uid"], c["operator_uid"]}) == 3)
    require(c["actor"] != "actor-a" and c["agent"] != "device-a")
    origin = c["origin"]
    require(isinstance(origin, str) and 0 < len(origin) <= 261)
    u = urlsplit(origin)
    require(u.scheme == "https" and u.hostname and origin == "https://" + u.hostname
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", u.hostname)
            and "." in u.hostname
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in u.hostname.split("."))
            and not u.hostname.split(".")[-1].isdigit())


def proc_start(pid):
    raw = pathlib.Path("/proc/%d/stat" % pid).read_text()
    parts = raw.rsplit(")", 1)
    require(len(parts) == 2)
    fields = parts[1].split()
    require(len(fields) > 19 and fields[0] not in ("Z", "X", "x"))
    return journal.integer(fields[19])


def site_peer_identity(c, pid, uid, gid, guardian_pid):
    global _site_exe_cache
    require(pid > 1 and guardian_pid > 1)
    start = proc_start(pid)
    require(uid == c["agent_uid"] == pwd.getpwnam("llmd-client").pw_uid
            and gid == c["agent_gid"] == pwd.getpwnam("llmd-client").pw_gid
            and c["session_uid"] == pwd.getpwnam(CHILD_USER).pw_uid)
    require(pwd.getpwuid(c["operator_uid"]).pw_uid == c["operator_uid"]
            and c["operator_uid"] != pwd.getpwnam("llmd-personal").pw_uid)
    child = pwd.getpwnam(CHILD_USER)
    require(child.pw_gid not in (0, gid)
            and os.getgrouplist(child.pw_name, child.pw_gid) == [child.pw_gid]
            and os.getgrouplist("llmd-client", gid) == [gid])
    for member in (pid, c["broker_pid"], guardian_pid):
        require(os.stat("/proc/%d/ns/time" % member).st_ino == c["time_namespace"])
    status = dict(line.split(":", 1) for line in pathlib.Path("/proc/%d/status" % pid).read_text().splitlines())
    require(status["Uid"].split() == [str(uid)] * 4 and status["Gid"].split() == [str(gid)] * 4
            and all(v == str(gid) for v in status["Groups"].split())
            and status["NoNewPrivs"].strip() == "1"
            and all(int(status[k].strip(), 16) == 0 for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")))
    def exe_stamp(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    exe_path = "/proc/%d/exe" % pid
    with open(exe_path, "rb") as exe:
        s = os.fstat(exe.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0
                and not s.st_mode & 0o6022 and 0 < s.st_size <= 128 * 1024 * 1024)
        stamp = exe_stamp(s)
        cache_key = (pid, start, stamp)
        # Each broker/guardian process independently hashes the protected
        # executable; cache only unchanged inode metadata and PID start time.
        if _site_exe_cache is None or _site_exe_cache[0] != cache_key:
            digest = hashlib.sha256()
            for chunk in iter(lambda: exe.read(65536), b""):
                digest.update(chunk)
            require(exe_stamp(os.fstat(exe.fileno())) == stamp)
            _site_exe_cache = (cache_key, digest.hexdigest())
        require(_site_exe_cache[1] == c["client_sha256"])
    require(proc_start(pid) == start and exe_stamp(os.stat(exe_path)) == stamp)
    return hashlib.sha256(repr(cache_key).encode("ascii")).hexdigest()


def site_authority(pid, uid, gid, guardian=False):
    finite.root_dir(RUN)
    require(not os.path.lexists(RUN / "acceptance-v1.json"))
    data, stamp = site_file(SITE_MARKER, 8192)
    c = json.loads(data.decode("utf-8"), object_pairs_hook=finite.unique,
                   parse_int=journal.integer, parse_float=journal.invalid_number,
                   parse_constant=journal.invalid_number)
    validate_site_acceptance(c, wall())
    require(c["boot"] == local_id() and c["broker"] == generation())
    if guardian:
        require(c["guardian"] == os.environ.get("INVOCATION_ID"))
        require(c["broker_pid"] == int(ctl("show", "-p", "MainPID", "--value", BROKER).strip()))
        guardian_pid = os.getpid()
    else:
        require(c["broker_pid"] == os.getpid() and c["guardian"] == guard_identity())
        guardian_pid = int(ctl("show", "-p", "MainPID", "--value", GUARD).strip())
    require(os.stat("/proc/self/ns/time").st_ino == c["time_namespace"])
    evidence, evidence_stamp = site_file(SITE_EVIDENCE, 65536)
    require(hashlib.sha256(evidence).hexdigest() == c["evidence_sha256"])
    peer_identity = site_peer_identity(c, pid, uid, gid, guardian_pid)
    require(site_file(SITE_MARKER, 8192) == (data, stamp)
            and site_file(SITE_EVIDENCE, 65536) == (evidence, evidence_stamp)
            and not os.path.lexists(RUN / "acceptance-v1.json"))
    validate_site_acceptance(c, wall())
    c["_marker"] = hashlib.sha256(data + repr((stamp, evidence_stamp)).encode("ascii")).hexdigest()
    namespace = [c[k] for k in ("actor", "agent", "epoch", "operator_generation", "device_generation")]
    c["_namespace"] = hashlib.sha256(json.dumps(namespace).encode("ascii")).hexdigest()
    c["_peer_pid"] = pid
    c["_peer_identity"] = peer_identity
    return c


def site_pin_check(db, b, guardian=False, peer_config=None):
    row = db.execute("SELECT * FROM site_acceptance_pins WHERE session=?", (b["session"],)).fetchone()
    if row is None:
        # A missing pin cannot reinterpret any hosted binding as legacy,
        # even after marker removal or partial journal corruption.
        require(not os.path.lexists(RUN / SITE_MARKER)
                and b["actor"] == "actor-a"
                and opening_job(b["wire"])["request"]["agent_id"] == "device-a")
        return False
    client = pwd.getpwnam("llmd-client")
    c = site_authority(row["peer_pid"], client.pw_uid, client.pw_gid, guardian)
    require((c["_namespace"], c["_marker"], c["_peer_pid"], c["_peer_identity"]) ==
            (row["namespace"], row["marker"], row["peer_pid"], row["peer_identity"]))
    if peer_config is not None:
        require(c == peer_config)
    acceptance_binding(b, c)
    return True


def acceptance_peer(pid, uid, gid):
    if os.path.lexists(RUN / SITE_MARKER):
        return site_authority(pid, uid, gid)
    finite.root_dir(RUN)
    c = json.loads(acceptance_file("acceptance-v1.json", 8192), object_pairs_hook=finite.unique)
    validate_acceptance(c, wall())
    require((c["broker_pid"], c["boot"], c["broker"], c["guardian"]) ==
            (os.getpid(), local_id(), generation(), guard_identity()))
    require(uid == c["agent_uid"] == pwd.getpwnam("llmd-client").pw_uid
            and gid == c["agent_gid"] == pwd.getpwnam("llmd-client").pw_gid
            and c["session_uid"] == pwd.getpwnam(CHILD_USER).pw_uid)
    require(pwd.getpwuid(c["operator_uid"]).pw_uid == c["operator_uid"]
            and c["operator_uid"] != pwd.getpwnam("llmd-personal").pw_uid)
    require(os.getgrouplist("llmd-client", gid) == [gid])
    guardian_pid = int(ctl("show", "-p", "MainPID", "--value", GUARD).strip())
    require(guardian_pid > 1 and pid > 1)
    for member in (pid, os.getpid(), guardian_pid):
        require(os.stat("/proc/%d/ns/time" % member).st_ino == c["time_namespace"])
    status = dict(line.split(":", 1) for line in pathlib.Path("/proc/%d/status" % pid).read_text().splitlines())
    require(status["Uid"].split() == [str(uid)] * 4 and status["Gid"].split() == [str(gid)] * 4
            and all(v == str(gid) for v in status["Groups"].split())
            and status["NoNewPrivs"].strip() == "1"
            and all(int(status[k].strip(), 16) == 0 for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")))
    with open("/proc/%d/exe" % pid, "rb") as exe:
        s = os.fstat(exe.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0
                and not s.st_mode & 0o6022 and 0 < s.st_size <= 128 * 1024 * 1024)
        digest = hashlib.sha256()
        for chunk in iter(lambda: exe.read(65536), b""):
            digest.update(chunk)
        require(digest.hexdigest() == c["client_sha256"])
    require(hashlib.sha256(acceptance_file("evidence-v1", 65536)).hexdigest() == c["evidence_sha256"])
    require(hashlib.sha256(acceptance_file("acceptance-ca.pem", 16384)).hexdigest() == c["ca_sha256"])
    return c


FIXED_WRITE = b"printf 'LLMD_%s\\n' OK\n"


def acceptance_read(fd, eof, checkpoint, wait_end):
    data = bytearray()
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    while not eof and len(data) < 256:
        tick = checkpoint()
        if tick >= wait_end:
            break
        try:
            chunk = os.read(fd, 256-len(data))
            eof = not chunk
            data.extend(chunk)
        except BlockingIOError:
            pass
        except OSError as exc:
            if exc.errno != errno.EIO:
                raise
            eof = True
        tick = checkpoint()
        if re.search(rb"(?:^|\n)LLMD_OK\r?\n", data) or eof or len(data) == 256:
            break
        if tick < wait_end:
            poller.poll(min(10, wait_end-tick))
            checkpoint()
    checkpoint()
    return bytes(data), eof


def acceptance_open(actor, job, config=None):
    request = job["request"]
    if config is not None and config["version"] == SITE_VERSION:
        require(actor == config["actor"] and request["agent_id"] == config["agent"])
    else:
        require(actor == "actor-a" and request["agent_id"] == "device-a")
    require(request["operation"] == dict(kind="terminal_open",
            payload=dict(profile_id="personal-shell", rows=24, cols=80, ttl_ms=30000)))


def acceptance_binding(b, config):
    require(not b["live"] and b["expires"] is not None
            and b["expires"] <= config["expires_at"])
    require((b["boot"], b["broker"], b["policy"]) ==
            (config["boot"], config["broker"], config["guardian"]))
    acceptance_open(b["actor"], opening_job(b["wire"]), config)


def acceptance_guard(b, db=None):
    # The guardian independently denies removed/expired review authority,
    # even if the client cannot poll or deliver a revoke.
    try:
        if db is not None and site_pin_check(db, b, guardian=True):
            return True
        require(not os.path.lexists(RUN / SITE_MARKER))
        finite.root_dir(RUN)
        c = json.loads(acceptance_file("acceptance-v1.json", 8192), object_pairs_hook=finite.unique)
        validate_acceptance(c, wall())
        require(c["boot"] == local_id() and c["broker"] == generation()
                and c["guardian"] == os.environ.get("INVOCATION_ID"))
        require(os.stat("/proc/self/ns/time").st_ino == c["time_namespace"])
        require(hashlib.sha256(acceptance_file("evidence-v1", 65536)).hexdigest() == c["evidence_sha256"])
        require(hashlib.sha256(acceptance_file("acceptance-ca.pem", 16384)).hexdigest() == c["ca_sha256"])
        acceptance_binding(b, c)
        return True
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
        return False


def acceptance_operation(parts, binding, effect_binding, config):
    if parts[0] == "ALLOC":
        require(len(parts) == 3)
        acceptance_open(parts[1], opening_job(parts[2]), config)
    elif binding is not None or effect_binding is not None:
        b = binding if binding is not None else effect_binding
        acceptance_binding(b, config)
        if parts[0] == "BIND":
            require(parts[12:] == ["134217728", "16", "500"])
        if parts[0] == "EFFECT":
            op = followup(b, parts[14])["request"]["operation"]
            payload = op["payload"]
            if op["kind"] == "terminal_write":
                require(payload["write_id"] == "write-fixed" and decode_data(payload["data"]) == FIXED_WRITE)
                if config["version"] == SITE_VERSION:
                    require(payload["data"] == dict(encoding="hex", data=FIXED_WRITE.hex()))
            elif op["kind"] == "terminal_read":
                require(payload["cursor"] == 0 and payload["max_bytes"] == 256)
            else:
                require(op["kind"] == "terminal_resize" and payload["rows"] == 30 and payload["cols"] == 90)


def serve(db, uid):
    backend = Backend(db, installed=True)
    recover_unbound(db)
    # Restart never adopts live state. Stop exact old binding only.
    for r in db.execute("SELECT binding FROM records WHERE binding IS NOT NULL AND state != 'STOPPED'").fetchall():
        try:
            backend.stop(parse_binding(r["binding"].split(" ")))
        except Exception:
            pass
    path = RUN / "broker.sock"
    if path.exists():
        s = path.lstat()
        require(stat.S_ISSOCK(s.st_mode) and s.st_uid == 0)
        path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        os.chown(path, 0, pwd.getpwnam("llmd-client").pw_gid)
        os.chmod(path, 0o660)
        listener.listen(4)
        while True:
            conn, _ = listener.accept()
            with conn:
                fds = []
                effect_binding = None
                control_binding = None
                diagnostic_verb = None
                try:
                    peer_pid, peer, peer_gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    require(peer == uid)
                    conn.settimeout(.2)
                    data = bytearray()
                    until = mono()+500
                    while len(data) <= journal.MAX_LINE and mono() < until:
                        chunk = conn.recv(min(4096, journal.MAX_LINE+1-len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                    else:
                        raise ValueError("request bound")
                    require(0 < len(data) <= journal.MAX_LINE and data.endswith(b"\n") and data.count(b"\n") == 1)
                    parts = data[:-1].decode("ascii").split(" ")
                    if parts[0] in ("ALLOC", "BIND", "AUTH", "ARM", "START", "OBSERVE", "HANDOFF", "REVOKE", "STOP", "RECOVER", "AMBIGUOUS", "EFFECT", "IDENTITY"):
                        diagnostic_verb = parts[0]
                    if parts[0] == "EFFECT":
                        effect_binding = parse_binding(parts[1:12])
                    if parts[0] in ("BIND", "ARM", "START", "OBSERVE", "AUTH", "HANDOFF", "REVOKE", "STOP", "RECOVER", "AMBIGUOUS"):
                        control_binding = parse_binding(parts[1:12])
                    # Live activation is withheld at installed IPC until phase B.
                    if parts[0] == "ALLOC":
                        require(len(parts) == 3 and opening_job(parts[2])["request"]["operation"]["kind"] == "terminal_open")
                    if control_binding is not None and control_binding["live"]:
                        require(parts[0] in ("STOP", "RECOVER", "AMBIGUOUS", "REVOKE"))
                    if effect_binding is not None:
                        require(not effect_binding["live"])
                    site = None
                    if parts[0] not in ("STOP", "RECOVER", "AMBIGUOUS", "REVOKE"):
                        config = acceptance_peer(peer_pid, peer, peer_gid)
                        acceptance_operation(parts, control_binding, effect_binding, config)
                        if config["version"] == SITE_VERSION:
                            site = config
                        binding = control_binding if control_binding is not None else effect_binding
                        if binding is not None:
                            require(site_pin_check(db, binding, peer_config=config) == (site is not None))
                    reply, fds = backend.dispatch(parts, acceptance=effect_binding is not None, site=site)
                    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
                    require(conn.sendmsg([reply[:1].encode()], anc) == 1)
                    conn.sendall(reply[1:].encode()+b"\n")
                except Exception as error:
                    if control_binding is not None:
                        try:
                            original, meta = read_scope(scope_record(control_binding["scope"]))
                            require(original["binding"] == control_binding["binding"]
                                    and original["boot"] == local_id()
                                    and original["broker"] == generation())
                            emergency_stop(db, original, meta, kill_exact)
                        except Exception:
                            pass
                    if effect_binding is not None:
                        try:
                            backend.latch_effect(effect_binding)
                        except Exception:
                            pass
                    try:
                        conn.sendall(b"UNKNOWN\n")
                    except OSError:
                        pass
                    if diagnostic_verb is not None:
                        failure_diagnostic("ipc_unknown", error, "verb=" + diagnostic_verb)
                finally:
                    for fd in fds:
                        os.close(fd)


def main():
    require((len(sys.argv) == 2 and sys.argv[1] in ("serve", "guard"))
            or (len(sys.argv) == 3 and sys.argv[1] == "expire" and finite.GEN.fullmatch(sys.argv[2])))
    uid = check_install()
    mode = sys.argv[1]
    if mode != "serve":
        db = sqlite3.connect(DB, timeout=0, isolation_level=None)
        db.row_factory = sqlite3.Row
    else:
        db = open_production(DB)
    with contextlib.closing(db):
        if mode == "serve":
            with (STATE / "broker.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rotate_generation()
                serve(db, uid)
        elif sys.argv[1] == "expire":
            b, m = read_scope(scope_record(sys.argv[2]))
            try:
                r, current = lookup(db, b)
                if r["state"] == "STOPPED":
                    return
                require(current["inode"] == m["inode"])
                m = current
            except sqlite3.Error:
                pass
            emergency_stop(db, b, m, kill_exact)
        else:
            previous = wall(), mono()
            while True:
                try:
                    previous = guardian_step(db, previous, wall(), mono(),
                                             lambda b, m: scope_ok(b, m) and b["broker"] == generation()
                                             and m["guardian"] == os.environ.get("INVOCATION_ID")
                                             and acceptance_guard(b, db), kill_exact,
                                             clock=lambda: (wall(), mono()))
                except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
                    try:
                        emergency_fallback(db, kill_exact)
                    finally:
                        failure_diagnostic("guardian_fallback_outer", error)
                time.sleep(.05)


if __name__ == "__main__":
    main()
