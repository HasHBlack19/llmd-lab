"""Reconcile independent observations, fixture receipts and two read-only journals."""
from contextlib import closing
import json
import os
import pwd
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
MAX_ROWS = 1024
MAX_ERRORS = 128
errors = []
EVIDENCE_ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError,
                   StopIteration, AttributeError, OverflowError, RecursionError, sqlite3.Error)

# Only the original acceptance evidence columns, not arbitrary extra columns
# (which may contain credentials in a future schema).
BROKER_COLUMNS = {
    "records": "session,scope,actor,wire,binding,state,expires,mono_end",
    "scope_meta": "session,inode,guardian,mem,tasks,cpu,seq,seen,seen_wall,handoff,invocation,attempted,released",
    "stop_progress": "session,binding,inode,invocation,attempted,cleanup",
    "verified_stops": "session,binding,inode,invocation,attempted",
    "effect_attempts": "session,request_id,job_id,lease_id,fence,write_id,wire,outcome",
    "site_acceptance_pins": "session,namespace,marker,peer_pid,peer_identity",
    "quarantined": "session",
    "cancelled_allocations": "session,scope,actor,wire",
}


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON member")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("non-finite JSON number")


def load_json(value):
    return json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_constant)


def blob_json(value):
    if isinstance(value, bytes):
        return {"$sqlite_blob_hex": value.hex()}
    raise TypeError("unsupported diagnostic value type")


def diagnostic_json(value):
    return json.dumps(value, default=blob_json, indent=2, sort_keys=True,
                      ensure_ascii=True, allow_nan=False) + "\n"


def write_atomic(path, text):
    payload = text.encode("utf-8")
    if len(payload) > MAX_EVIDENCE_BYTES:
        raise ValueError("diagnostic exceeds byte limit")
    name = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
            name = file.name
            file.write(payload)
        os.replace(name, path)
    finally:
        if name is not None and os.path.exists(name):
            os.unlink(name)


def diagnostic(path, value):
    try:
        write_atomic(path, diagnostic_json(value))
    except EVIDENCE_ERRORS as exc:
        check(False, f"{path.name}: unavailable ({type(exc).__name__})")
        # Explicitly incomplete, never a truncated or silently lossy snapshot.
        try:
            write_atomic(path, diagnostic_json({"incomplete": True, "error": type(exc).__name__}))
        except EVIDENCE_ERRORS:
            check(False, f"{path.name}: fallback unavailable")


def read_rows(conn, sql):
    rows = conn.execute(sql + f" LIMIT {MAX_ROWS + 1}").fetchall()
    if len(rows) > MAX_ROWS:
        raise ValueError("journal row limit")
    return [dict(row) for row in rows]


def collect_journals(client_path, broker_path):
    summary, data = {}, {}
    # Keep each successful query even when another table/journal is absent.
    def collect(path, queries, target, label):
        try:
            with closing(db(path)) as conn:
                conn.execute("BEGIN")
                for key, query in queries.items():
                    try:
                        target[key] = read_rows(conn, query)
                    except EVIDENCE_ERRORS as exc:
                        check(False, f"{label}.{key}: unavailable ({type(exc).__name__})")
        except EVIDENCE_ERRORS as exc:
            check(False, f"{label}: unavailable ({type(exc).__name__})")
    collect(client_path, {
        "client_sessions": "SELECT id,scope,state,stop_proof,quarantined FROM sessions ORDER BY rowid",
        "jobs": "SELECT id,terminal FROM jobs ORDER BY rowid",
        "claims": "SELECT c.status,c.leased FROM claims c JOIN outbox o ON c.id=o.id ORDER BY o.ord",
    }, summary, "client")
    collect(broker_path, {table: "SELECT " + columns + " FROM " + table + " ORDER BY rowid"
                          for table, columns in BROKER_COLUMNS.items()}, data, "broker")
    return summary, data


def scope_matches(session, sid, scope, opening):
    # The Rust store persists w::encode(ScopeIdentity), not a scalar scope.
    raw = session["scope"]
    if not isinstance(raw, bytes):
        return False
    identity = load_json(raw)
    request, lease = opening["request"], opening["lease"]
    expected = {"agent_id": request["agent_id"], "job_id": request["job_id"],
                "lease_id": lease["lease_id"], "fencing_token": lease["fencing_token"],
                "generation": scope}
    return (session["id"] == sid and type(identity) is dict
            and identity == expected
            and type(identity["fencing_token"]) is int
            and type(lease["fencing_token"]) is int and lease["fencing_token"] > 0)



def check(ok, detail):
    if not ok:
        if len(errors) < MAX_ERRORS:
            errors.append(detail)
        elif len(errors) == MAX_ERRORS:
            errors.append("additional failures omitted; evidence incomplete")


def db(path):
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def wire(value):
    return load_json(bytes.fromhex(value))


def receipt(file):
    return [load_json(line.removeprefix("COMMITTED ")) for line in file.read_text().splitlines()
            if line.startswith("COMMITTED ")]


def split_fields(text):
    return {k: v.split() for line in text.splitlines() if ":" in line for k, v in [line.split(":", 1)]}


def empty(group):
    return (group is not None and "populated 0" in (group["files"]["cgroup.events"] or "").splitlines()
            and group["files"]["cgroup.procs"] == "")


def enforced(group):
    if group is None:
        return False
    files = group["files"]
    try:
        quota, period = map(int, files["cpu.max"].split())
        return (0 < int(files["memory.max"]) <= 134217728 and files["memory.swap.max"] == "0"
                and 0 < int(files["pids.max"]) <= 16 and 0 < quota * 2 <= period)
    except (ValueError, TypeError, AttributeError):
        return False


def idle(unit):
    return (unit.get("LoadState") in ("loaded", "not-found")
            and unit.get("ActiveState") in ("inactive", "failed")
            and unit.get("MainPID", "0") == "0" and unit.get("Job") in ("0", ""))


def duration_seconds(value):
    scales = {"min": 60, "s": 1, "ms": .001, "us": .000001, "µs": .000001}
    parts = re.findall(r"(\d+(?:\.\d+)?)(min|ms|us|µs|s)", value)
    if not parts or "".join(number + scale for number, scale in parts) != "".join(value.split()):
        return 0
    return sum(float(number) * scales[scale] for number, scale in parts)


def identity(proc, uid, gid):
    s = split_fields(proc["status"])
    return (s.get("Uid") == [str(uid)] * 4 and s.get("Gid") == [str(gid)] * 4
            and all(group == str(gid) for group in s.get("Groups", []))
            and s.get("NoNewPrivs") == ["1"]
            and all(s.get(cap) == ["0000000000000000"] for cap in ("CapEff", "CapPrm", "CapInh", "CapAmb")))


def get_unit(sample, name):
    return sample["units"].get(name, {})


# S13: hosted evidence is obtained independently of the caller and checked
# against actual local SQLite receipts. No cross-host monotonic comparison.
from hosted import verify_hosted, bounded_json
from evidence import verify_pin, verify_effective_unit, verify_native, verify_guest_timing


def verify(out, client_db, summary, data, timeline):
    check((out / "client-exit").read_text().strip() == "0", "nonzero client exit")
    check("bounded" in (out / "client.log").read_text() and "completed=5;" in (out / "client.log").read_text(), "client did not report 5")
    raw = (out / "observations.jsonl").open("rb").read(MAX_EVIDENCE_BYTES + 1)
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("observer evidence limit")
    observations = [load_json(line) for line in raw.splitlines()]
    if not 2 <= len(observations) <= 32768:
        raise ValueError("observer sample count")
    config = bounded_json(out / "marker.json", 16384)
    baseline, final = observations[0], observations[-1]
    check(empty(baseline.get("baseline")) and baseline["processes"] == [], "initial slice or identities not empty")
    check(empty(final.get("final")) and final["processes"] == [], "final slice or identities not empty")
    check(final.get("surviving_processes") == [], "surviving or missing recorded PID/start evidence")
    seen_client = [p for row in observations for p in row.get("processes", [])
                   if p["exe"] == "/opt/llmd-astra03/llmd-cli"]
    check(bool(seen_client) and all(identity(p, config["agent_uid"], config["agent_gid"])
                                    and p["time_ns"] == f"time:[{config['time_namespace']}]"
                                    for p in seen_client), "client process identity or observation")
    records = verify_hosted(out, client_db, config)
    verify_native(out, config)
    verify_pin(out, config, data, observations)
    verify_guest_timing(records, observations)
    expected = ["open", "write", "read", "resize", "close"]
    check([r["request"]["payload"]["job_id"] for r in records] == expected, "fixture completion sequence")
    completions = {r["request"]["payload"]["job_id"]: r for r in records}
    leases = [r["request"]["payload"]["lease"] for r in records]
    fences = [l["fencing_token"] for l in leases]
    check(len(set(fences)) == 5 and fences == sorted(fences)
          and len({l["lease_id"] for l in leases}) == 5, "fixture lease/fence identities")
    for r in records:
        request, rec = r["request"], r["receipt"]
        original, reply = rec["original"], rec["reply"]
        check(original == dict(request, payload={"route": "complete", "payload": request["payload"]})
              and reply["request_id"] == request["request_id"] and reply["agent_id"] == request["agent_id"]
              and reply["payload"] == {"route": "complete", "payload": {"accepted": True}}
              and request["payload"]["body"]["status"] == "succeeded", "uncorrelated completion receipt")
    with closing(db(client_db)) as client:
        sessions = summary["client_sessions"]
        check(len(sessions) == 1 and all((s["state"], s["stop_proof"], s["quarantined"]) == (6, 1, 0)
                                         for s in sessions), "client sessions unresolved")
        check([j["id"] for j in summary["jobs"]] == expected
              and all(j["terminal"] == 1 for j in summary["jobs"]), "client jobs unresolved")
        claims = summary["claims"]
        claim_wires = [load_json(c["leased"]) for c in claims]
        check(all(c["status"] == 2 for c in claims)
              and [w["request"]["job_id"] for w in claim_wires] == expected
              and [w["lease"] for w in claim_wires] == leases, "client claims or lease/fence mismatch")
        check(client.execute("SELECT count(*) FROM outbox WHERE receipt IS NULL OR quarantined!=0").fetchone()[0] == 0,
              "client outbox pending or quarantined")
        for item in records:
            stored = client.execute("SELECT receipt FROM outbox WHERE id=?", (item["request"]["request_id"],)).fetchone()
            check(stored is not None and stored[0] is not None and load_json(stored[0]) == item["receipt"],
                  "client/fixture receipt mismatch")
    check(not data["quarantined"] and not data["cancelled_allocations"], "broker quarantine/cancellation")
    check(all(len(data[k]) == 1 for k in ("records", "scope_meta", "stop_progress", "verified_stops"))
          and len(data["effect_attempts"]) == 3, "broker journal row counts")
    openings = {wire(r["wire"])["request"]["job_id"]: r for r in data["records"]}
    from hosted import snapshot
    jobs = snapshot(bounded_json(out / "cloud-final.json"), config)["jobs"]
    exact = {j["request"]["job_id"]: j["request"] for j in jobs}
    checked_scopes = []
    previous_clear = 0
    previous_close = 0
    for suffix in ("",):
        row = openings["open" + suffix]
        sid, scope = row["session"], row["scope"]
        if not isinstance(scope, str) or not re.fullmatch("[a-f0-9]{32}", scope):
            raise ValueError("invalid broker scope")
        check(sid != scope and any(scope_matches(s, sid, scope, wire(row["wire"])) for s in sessions),
              "cross-journal session/scope")
        checked_scopes.append(scope)
        meta, progress, proof = (next(s for s in data[k] if s["session"] == sid)
                                 for k in ("scope_meta", "stop_progress", "verified_stops"))
        inv = meta["invocation"]
        check(row["state"] == "STOPPED" and progress["cleanup"] == 1
              and re.fullmatch("[a-f0-9]{32}", inv) and meta["attempted"] == meta["released"] == 1
              and meta["guardian"] == config["guardian"]
              and all((p["binding"], p["inode"], p["invocation"], p["attempted"]) ==
                      (row["binding"], meta["inode"], inv, 1) for p in (proof, progress)), f"{scope}: durable stop proof")
        opening = completions["open" + suffix]["request"]["payload"]
        closing_job = completions["close" + suffix]["request"]["payload"]
        check(wire(row["wire"])["request"] == exact["open"] and
              opening["lease"] == wire(row["wire"])["lease"] and
              opening["body"]["value"]["payload"]["session_id"] == sid and
              closing_job["body"]["value"] == {"kind": "terminal_closed",
                  "payload": {"session_id": sid, "state": "stopped_verified"}}, f"{scope}: open/close correlation")
        for verb in ("write", "read", "resize"):
            job = verb + suffix
            attempt = next(a for a in data["effect_attempts"] if a["job_id"] == job)
            j = wire(attempt["wire"])
            completed = completions[job]["request"]["payload"]
            result = load_json(attempt["outcome"])
            check(attempt["session"] == sid and j["request"] == exact[job] and
                  j["request"]["operation"]["payload"]["session_id"] == sid and
                  attempt["write_id"] == ("write-fixed" if verb == "write" else None) and
                  j["request"]["job_id"] == job and
                  j["request"]["request_id"] == attempt["request_id"] and
                  j["lease"] == completed["lease"] and
                  (attempt["lease_id"], attempt["fence"]) == (j["lease"]["lease_id"], j["lease"]["fencing_token"])
                  and result == completed["body"]["value"], f"{job}: broker effect/fixture receipt correlation")
            if verb == "read":
                payload = result["payload"]
                raw = bytes.fromhex(payload["data"]["data"])
                check(j["request"]["operation"]["payload"]["max_bytes"] == 256 and
                      payload["cursor"] == 0 and payload["eof"] is False and
                      0 < len(raw) == payload["next_cursor"] <= 256 and
                      re.search(rb"(?:^|\n)LLMD_OK\r?\n", raw) is not None, f"{job}: actual standalone marker")
        name = f"llmdsess-{scope}.service"
        timer = f"llmdsesswatch-{scope}.timer"
        timer_service = f"llmdsesswatch-{scope}.service"
        slice_name = f"llmdsession-{scope}.slice"
        cgpath = f"/llmdsession.slice/{slice_name}/{name}"
        samples = [r["sample"] for r in observations if r.get("sample", {}).get("scope") == scope]
        started = [s for s in samples if get_unit(s, name).get("InvocationID") == inv
                   and int(get_unit(s, name).get("MainPID", "0")) > 0]
        check(bool(started), f"{scope}: active invocation missing")
        if not started:
            continue
        first = started[0]
        pid = int(get_unit(first, name)["MainPID"])
        props = get_unit(first, name)
        for sample in started:
            verify_effective_unit(get_unit(sample, name))
        check(all(int(get_unit(s, name)["MainPID"]) == pid for s in started)
              and props["ControlGroup"] == cgpath and props["User"] == props["Group"] == "llmd-session"
              and props["NoNewPrivileges"] == props["ProtectControlGroups"] == props["Transient"] == "yes"
              and props["Delegate"] == "no" and props["KillMode"] == "control-group"
              and 0 < duration_seconds(props["RuntimeMaxUSec"]) <= 30 and not props["DropInPaths"],
              f"{scope}: effective service restrictions")
        if previous_clear:
            check(min(s["mono_ns"] for s in samples) > previous_clear and
                  min(s["mono_ns"] for s in samples) > previous_close,
                  f"{scope}: successor began before first close")
        check(any(s["before"] and s["before"]["inode"] == meta["inode"] and enforced(s["before"])
                  and enforced(s["child"]) and get_unit(s, timer).get("ActiveState") == "active"
                  for s in started), f"{scope}: kernel controller values or timer missing")
        procs = [p for s in started for p in s["processes"] if p["pid"] == pid]
        tty = [p for p in procs if p["exe"] == os.path.realpath("/bin/sh") and p["tty_nr"] != 0
               and p["stdio"][0] is not None and p["stdio"][0].startswith("/dev/pts/")
               and len(set(p["stdio"])) == 1 and p["cgroup"] == "0::" + cgpath]
        gates = [p for p in procs if p["exe"] == "/usr/local/libexec/llmd-personal/gate"]
        check(bool(gates) and bool(tty) and len({p["start"] for p in gates + tty}) == 1,
              f"{scope}: gate-to-shell PID/start/controlling PTY proof")
        check(tty and all(identity(p, config["session_uid"], pwd.getpwnam("llmd-session").pw_gid)
                          for p in tty), f"{scope}: shell identity")
        quota_limits = {"work": (64 * 1024**2, 8192), "tmp": (32 * 1024**2, 4096),
                        "dev/shm": (32 * 1024**2, 4096)}
        check(any(all(0 < p.get("quotas", {}).get(mount, [0, 0])[i] <= limit[i]
                      for mount, limit in quota_limits.items() for i in (0, 1))
                  and len(p.get("mounts", [])) == 3
                  and all(" - tmpfs " in m for m in p["mounts"]) for p in tty),
              f"{scope}: tmpfs mount bounds missing")
        check({tuple(p.get("winsize", [])) for p in tty} >= {(24, 80), (30, 90)}, f"{scope}: kernel PTY resize evidence")
        reaped = [s for s in samples if s["mono_ns"] > first["mono_ns"]
                  and (empty(s["before"]) or empty(s["after"]))
                  and get_unit(s, name).get("InvocationID") == inv
                  and get_unit(s, name).get("MainPID") == "0"
                  and get_unit(s, name).get("ExecMainPID") == str(pid)
                  and get_unit(s, name).get("ExecMainCode") in ("1", "2", "3")]
        check(bool(reaped), f"{scope}: independent exact empty/reap evidence missed")
        if reaped:
            evidence = reaped[0]
            groups = [g for g in (evidence["before"], evidence["after"]) if empty(g)]
            check(all(g["inode"] == meta["inode"] for g in groups), f"{scope}: different cgroup inode")
            previous_clear = max(g["mono_ns"] for g in groups)
        retired = next((r for r in observations if r.get("retired") == scope), None)
        check(retired is not None and all(idle(retired["units"].get(u, {}))
                                         for u in (name, timer, timer_service, slice_name)),
              f"{scope}: independent post-cleanup unit/timer idle evidence")
        previous_close = completions["close" + suffix]["mono_ns"]
        timeline.append(dict(scope=scope, session=sid, invocation=inv, inode=meta["inode"],
                             main_pid=pid, start_ticks=sorted({p["start"] for p in gates + tty}),
                             first_running_observed_ns=first["mono_ns"],
                             latch_wall_ns=next((s["latch_wall_ns"] for s in samples if s["latch_wall_ns"]), None),
                             reap_observed_ns=reaped[0]["mono_ns"] if reaped else None,
                             reap_manager_mono_usec=get_unit(reaped[0], name).get("ExecMainExitTimestampMonotonic")
                             if reaped else None,
                             retired_observed_ns=retired["mono_ns"] if retired else None,
                             local_receipt_observed_ns={job + suffix: completions[job + suffix]["mono_ns"]
                                                     for job in ("open", "write", "read", "resize", "close")}))
        check(reaped and 0 < reaped[0]["mono_ns"] - first["mono_ns"] <= 30_000_000_000,
              f"{scope}: guest observed lifetime exceeds bound")
        check(previous_clear and previous_clear < previous_close, f"{scope}: missing stop observation before local close receipt observation")
        if retired is not None:
            previous_clear = max(previous_clear, retired["mono_ns"])
        check(all(idle(final.get("units", {}).get(scope, {}).get(u, {}))
                  for u in (name, timer, timer_service, slice_name)), f"{scope}: service/timer/slice work remains")
        check(not (Path("/sys/fs/cgroup/llmdsession.slice") / slice_name).exists(), f"{scope}: cgroup remains")
    check(len(set(checked_scopes)) == 1 and set(final.get("units", {})) == set(checked_scopes),
          "unexpected or missing observed scope")


def main(out, broker_db, client_db):
    errors.clear()
    # Never leave a stale PASS behind when a subsequent run fails.
    try:
        write_atomic(out / "scope-verdict.txt", "NO-GO\nverification incomplete\n")
        for name in ("sqlite-evidence.json", "timeline.json"):
            (out / name).unlink(missing_ok=True)
    except EVIDENCE_ERRORS as exc:
        print("NO-GO: diagnostic initialization failed", type(exc).__name__)
        return 1
    summary, data = collect_journals(client_db, broker_db)
    # Raw SQLite values are never converted for comparisons. Decode claims
    # only in a separate diagnostic view; retain their exact bytes as well.
    view = dict(summary, broker=data)
    if "claims" in summary:
        view["claims"] = []
        for claim in summary["claims"]:
            entry = dict(claim)
            try:
                entry["leased_decoded"] = load_json(claim["leased"])
            except EVIDENCE_ERRORS as exc:
                check(False, f"client.claims: invalid leased JSON ({type(exc).__name__})")
            view["claims"].append(entry)
    if errors:
        view["incomplete"] = True
    diagnostic(out / "sqlite-evidence.json", view)
    timeline = []
    try:
        verify(out, client_db, summary, data, timeline)
    except EVIDENCE_ERRORS as exc:
        # Exception strings may include arbitrary evidence or secrets.
        check(False, f"evidence unavailable or malformed ({type(exc).__name__})")
    diagnostic(out / "timeline.json", timeline)
    report = (["NO-GO"] + errors) if errors else ["LOCAL-PASS: structural positive evidence only; external gate required"]
    try:
        write_atomic(out / "scope-verdict.txt", "\n".join(report) + "\n")
    except EVIDENCE_ERRORS as exc:
        print("NO-GO: verdict write failed", type(exc).__name__)
        return 1
    print("\n".join(report))
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main(*map(Path, sys.argv[1:])))
