"""S14 independent acceptance evidence. Structural checks are not authentication.

No provider connection, credential, network, or mutable DB operation here.
Only an independently implemented and reviewed TrustedSource adapter can
supply authenticated bytes. The default CLI is deliberately BLOCKED.
"""
import hashlib
import json
import re
import tempfile
from pathlib import Path
from hosted import bounded_json, decode, read_log, snapshot

LIMIT = 8 * 1024 * 1024
JOBS = ("open", "write", "read", "resize", "close")
NEGATIVE = ("revoke", "heartbeat_loss", "marker_stale", "marker_replaced",
            "lost_committed_response", "client_failure", "broker_failure")
NS_KEYS = ("actor", "agent", "epoch", "operator_generation", "device_generation")
PIN_KEYS = {"session", "namespace", "marker", "peer_pid", "peer_identity"}
AUTH_KEYS = {"agent_id", "actor", "owner_id", "epoch", "operator_generation",
             "device_generation", "bound_operator_generation", "bound_device_generation",
             "device_hash", "operator_enabled", "device_enabled", "profile"}
# One SELECT in a provider-supported first-primary session. Never implement an
# arbitrary SQL operator tool or query a replica. The adapter is NOT supplied.
PRIMARY_SQL = """SELECT a.agent_id,a.actor,a.owner_id,a.epoch,a.operator_generation,
a.device_generation,a.bound_operator_generation,a.bound_device_generation,
a.device_hash,a.operator_enabled,a.device_enabled,a.profile,
s.rev,s.data,s.profile AS snapshot_profile
FROM llmd_site_authority a LEFT JOIN llmd_v2_device_state s
ON s.agent_id=a.agent_id WHERE a.agent_id IN (?,?) ORDER BY a.agent_id"""


def need(ok):
    if not ok:
        raise ValueError("S14 independent evidence invariant")


def exact(obj, keys):
    need(type(obj) is dict and set(obj) == set(keys))


def integer(v):
    return type(v) is int and v > 0


def hexval(v, n=64):
    return type(v) is str and re.fullmatch("[a-f0-9]{%d}" % n, v) is not None


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def raw_file(path):
    with Path(path).open("rb") as f:
        raw = f.read(LIMIT + 1)
    need(0 < len(raw) <= LIMIT)
    return raw


def namespace(c):
    return sha(json.dumps([c[k] for k in NS_KEYS]).encode("ascii"))


def verify_pin(out, c, data, observations):
    pins = data["site_acceptance_pins"]
    need(len(pins) == len(data["records"]) == 1)
    pin = pins[0]
    exact(pin, PIN_KEYS)
    p = bounded_json(out / "peer-pin.json", 16384)
    exact(p, ("marker_stamp", "evidence_stamp", "peer_pid", "peer_start", "exe_stamp"))
    for name, length in (("marker_stamp",9), ("evidence_stamp",9), ("exe_stamp",7)):
        need(type(p[name]) is list and len(p[name]) == length and
             all(type(n) is int and n >= 0 for n in p[name]))
    marker = raw_file(out / "marker.json")
    ev = raw_file(out / "site-evidence-v1")
    need(decode(marker) == c and sha(ev) == c["evidence_sha256"])
    need(p["marker_stamp"][6] == len(marker) and p["evidence_stamp"][6] == len(ev))
    stamps = tuple(p["marker_stamp"]), tuple(p["evidence_stamp"])
    need(all(s[3] == 0 and s[5] == 1 and not s[2] & 0o022 for s in stamps))
    need(p["exe_stamp"][3] == 0 and not p["exe_stamp"][2] & 0o6022)
    need(integer(p["peer_pid"]) and integer(p["peer_start"]))
    peer = sha(repr((p["peer_pid"], p["peer_start"], tuple(p["exe_stamp"]))).encode("ascii"))
    need(pin == dict(session=data["records"][0]["session"], namespace=namespace(c),
                     marker=sha(marker + repr(stamps).encode("ascii")),
                     peer_pid=p["peer_pid"], peer_identity=peer))
    need(any(x["pid"] == p["peer_pid"] and str(x["start"]) == str(p["peer_start"])
             and x["exe"] == "/opt/llmd-astra03/llmd-cli"
             and x["time_ns"] == "time:[%d]" % c["time_namespace"]
             and x.get("exe_stamp") == p["exe_stamp"]
             for row in observations for x in row.get("processes", [])))


def verify_effective_unit(props):
    need(props["PrivateNetwork"] == props["ProtectHome"] == "yes")
    need(props["RestrictAddressFamilies"].split() == ["AF_UNIX"])
    paths = {p.removeprefix("-") for p in props["InaccessiblePaths"].split()}
    need({"/run/llmd-session", "/run/llmd-personal"} <= paths)


def verify_native(out, c):
    # Owned by 02; no duplicate implementation or fallback parser.
    from hosted import verify_native_transcript
    need(verify_native_transcript(out, c) == read_log(out / "driver.jsonl"))


def verify_guest_timing(records, observations):
    times = [r["mono_ns"] for r in records]
    need(len(times) == 5 and all(integer(t) for t in times))
    need(all(a < b for a,b in zip(times,times[1:])))
    need(times[-1] - times[0] < 30_000_000_000)
    obs = [row["mono_ns"] for row in observations]
    need(all(integer(t) for t in obs) and obs == sorted(obs))
    need(obs[0] <= times[0] < times[-1] <= obs[-1])


def authority(row, c, owner, enabled, profile="fixed-real-v1"):
    exact(row, AUTH_KEYS)
    expected = dict(agent_id=c["agent"], actor=c["actor"], owner_id=owner,
                    epoch=c["epoch"], operator_generation=c["operator_generation"],
                    device_generation=c["device_generation"],
                    bound_operator_generation=c["operator_generation"],
                    bound_device_generation=c["device_generation"],
                    device_hash=c["device_hash"], operator_enabled=enabled,
                    device_enabled=enabled, profile=profile)
    need(type(enabled) is int and enabled in (0,1))
    need(hexval(owner) and hexval(c["device_hash"]))
    need(row == expected and type(row["operator_enabled"]) is int and
         type(row["device_enabled"]) is int)


def primary_projection(export, c, plan, phase, projection, enabled):
    exact(export, ("database_id","deployment_sha256","run_id","phase","primary",
                   "statement","authority","snapshot_profile","snapshot","legacy_authority"))
    need(export["run_id"] == plan["run_id"] and export["phase"] == phase
         and export["database_id"] == plan["database_id"]
         and export["deployment_sha256"] == plan["deployment_sha256"]
         and export["primary"] == "first-primary" and export["statement"] == PRIMARY_SQL)
    authority(export["authority"], c, plan["owner"], enabled)
    need(export["snapshot_profile"] == "fixed-real-v1")
    need(export["snapshot"] == projection)
    snapshot(projection,c)
    legacy = export["legacy_authority"]
    exact(legacy, AUTH_KEYS)
    need(legacy == plan["legacy_authority"] and legacy["profile"] == "synthetic"
         and type(legacy["operator_enabled"]) is int and type(legacy["device_enabled"]) is int
         and legacy["operator_enabled"] == legacy["device_enabled"] == 0
         and legacy["agent_id"] != c["agent"] and legacy["epoch"] != c["epoch"])


class TrustedSource:
    """Boundary contract, NOT an implementation of provider provenance.

    read_verified must retrieve and authenticate the exact bytes independently
    of client, driver, evidence directory and any evidence-supplied key.
    It must reject stale or replayed run ids, untrusted origin, wrong source,
    incomplete collection, and any unverified provider or guest identity.
    """
    def read_verified(self, origin, run_id, artifact):
        raise NotImplementedError("independent trusted source unavailable")


def authenticated(source, origin, plan, out, name):
    expected = source.read_verified(origin, plan["run_id"], name)
    need(type(expected) is bytes and 0 < len(expected) <= LIMIT)
    need(expected == raw_file(out / name))
    return expected


def binding(out, plan, source):
    exact(plan, ("run_id","database_id","deployment_sha256","owner","legacy_authority",
                 "guest_id","native_clock","guest_clock","marker","trial"))
    need(all(type(plan[k]) is str and plan[k] for k in
             ("run_id","database_id","guest_id","native_clock","guest_clock")))
    need(plan["native_clock"] != plan["guest_clock"] and hexval(plan["deployment_sha256"]))
    c = decode(authenticated(source,"guest",plan,out,"marker.json"))
    need(c == plan["marker"] and c["profile"] == "fixed-real-v1"
         and c["version"] == "llmd-session-site-acceptance-v1"
         and hexval(c["source_sha"],40) and hexval(c["client_sha256"]))
    need(plan["guest_clock"] == c["boot"] + ":" + str(c["time_namespace"]))
    return c


def boundary(out, plan, c, source):
    b = decode(authenticated(source,"boundary",plan,out,"boundary.json"))
    exact(b, ("run_id","guest_id","source_sha","client_sha256","boot","execution_uid",
              "config_denied","socket_denied","network_denied","host_shares",
              "runner_credentials","firewall","ingress_identity","probe_evidence"))
    need((b["run_id"],b["guest_id"],b["source_sha"],b["client_sha256"],b["boot"],b["execution_uid"])
         == (plan["run_id"],plan["guest_id"],c["source_sha"],c["client_sha256"],c["boot"],c["session_uid"]))
    for k in ("config_denied","socket_denied","network_denied","ingress_identity"):
        need(b[k] is True)
    need(b["host_shares"] == [] and b["runner_credentials"] == [])
    exact(b["firewall"], ("external","default_deny","inbound_denied","allowed_origin","alternate_paths_denied"))
    f=b["firewall"]
    need(all(f[k] is True for k in ("external","default_deny","inbound_denied","alternate_paths_denied"))
         and f["allowed_origin"] == c["origin"])
    # Actual protected probe records, not just the booleans in this projection.
    exact(b["probe_evidence"], ("execution_uid","hypervisor","firewall","ingress"))
    for k,digest in b["probe_evidence"].items():
        need(hexval(digest) and sha(authenticated(source,"boundary",plan,out,"probe-"+k+".json")) == digest)


def guest_clock(out, plan, c, source):
    g=decode(authenticated(source,"guest",plan,out,"guest-clock.json"))
    exact(g,("run_id","clock","boot","time_namespace","receipt_observer_pid",
             "receipt_observer_uid","scope_observer_pid","scope_observer_uid"))
    need((g["run_id"],g["clock"],g["boot"],g["time_namespace"]) ==
         (plan["run_id"],plan["guest_clock"],c["boot"],c["time_namespace"]))
    need(g["receipt_observer_uid"] == g["scope_observer_uid"] == 0
         and type(g["receipt_observer_uid"]) is type(g["scope_observer_uid"]) is int
         and integer(g["receipt_observer_pid"]) and integer(g["scope_observer_pid"])
         and g["receipt_observer_pid"] != g["scope_observer_pid"])


def positive(out, plan, source):
    c = binding(out,plan,source)
    need(plan["trial"] == "positive")
    boundary(out,plan,c,source)
    guest_clock(out,plan,c,source)
    for phase in ("initial","final","revoked"):
        cloud = decode(authenticated(source,"primary",plan,out,"cloud-"+phase+".json"))
        exp = decode(authenticated(source,"primary",plan,out,"primary-"+phase+".json"))
        primary_projection(exp,c,plan,phase,cloud,0 if phase=="revoked" else 1)
    initial,final,revoked = (bounded_json(out/("cloud-"+p+".json")) for p in ("initial","final","revoked"))
    need(initial["rev"] < final["rev"] and final == revoked)
    for name in ("native-transcript.jsonl","driver.jsonl"):
        authenticated(source,"platform",plan,out,name)
    verify_native(out,c)
    clock = decode(authenticated(source,"platform",plan,out,"native-clock.json"))
    exact(clock, ("run_id","clock","namespace","owner","no_retry","complete"))
    need(clock == dict(run_id=plan["run_id"],clock=plan["native_clock"],
                       namespace=[c[k] for k in ("agent","actor","epoch")],
                       owner=plan["owner"],no_retry=True,complete=True))
    for name in ("peer-pin.json","site-evidence-v1","observations.jsonl","sqlite-evidence.json",
                 "timeline.json","receipt-observed.jsonl","scope-verdict.txt"):
        authenticated(source,"guest",plan,out,name)
    need(raw_file(out/"scope-verdict.txt") ==
         b"LOCAL-PASS: structural positive evidence only; external gate required\n")
    j=bounded_json(out/"sqlite-evidence.json",LIMIT)
    observations=[decode(line) for line in raw_file(out/"observations.jsonl").splitlines()]
    verify_pin(out,c,j["broker"],observations)
    t=bounded_json(out/"timeline.json")
    need(len(t)==1 and 0 < t[0]["reap_observed_ns"]-t[0]["first_running_observed_ns"] <= 30_000_000_000)
    need(t[0]["retired_observed_ns"] >= t[0]["reap_observed_ns"])
    receipt=read_log(out/"receipt-observed.jsonl")
    verify_guest_timing(receipt,observations)
    need(t[0]["local_receipt_observed_ns"] == dict(zip(JOBS,[r["mono_ns"] for r in receipt],strict=True)))
    return c


def verify_negative_cleanup(before,after):
    need(integer(before["mono_ns"]) and integer(after["mono_ns"])
         and 0 < after["mono_ns"]-before["mono_ns"] <= 30_000_000_000
         and before["cleanup"]=="active" and after["cleanup"]=="stopped_verified")


def negative(out, plan, source):
    """Conservative negative gate: any ambiguous admitted race is BLOCKED.
    Negative exports must be authenticated at the trigger and after cleanup.
    """
    c=binding(out,plan,source)
    case=plan["trial"]
    need(case in NEGATIVE)
    boundary(out,plan,c,source)
    guest_clock(out,plan,c,source)
    for phase in ("trigger","final","revoked"):
        projection=decode(authenticated(source,"primary",plan,out,"cloud-"+phase+".json"))
        exp=decode(authenticated(source,"primary",plan,out,"primary-"+phase+".json"))
        primary_projection(exp,c,plan,phase,projection,
                           0 if phase=="revoked" or (case=="revoke" and phase!="trigger") else 1)
    a,b,z=(bounded_json(out/("cloud-"+p+".json")) for p in ("trigger","final","revoked"))
    aa,bb=snapshot(a,c),snapshot(b,c)
    need(a["rev"] <= b["rev"] and b == z)
    # No extra completion or lease can appear; a case with an in-flight
    # ambiguous transition is not promoted by this conservative verifier.
    need([j["request"] for j in aa["jobs"]] == [j["request"] for j in bb["jobs"]])
    for old,new in zip(aa["jobs"],bb["jobs"],strict=True):
        need(old["history"] == new["history"] and old["completion"] == new["completion"])
    def commits(d):
        return [r for r in d["receipts"] if r["rec"]["original"]["payload"]["route"]=="complete"]
    need(commits(aa)==commits(bb))
    for name in ("negative-trigger.json","negative-final.json","observations.jsonl",
                 "peer-pin.json","site-evidence-v1"):
        authenticated(source,"guest",plan,out,name)
    before,after=(bounded_json(out/n,LIMIT) for n in ("negative-trigger.json","negative-final.json"))
    for e in (before,after):
        exact(e,("run_id","clock","mono_ns","case","broker","scope","invocation","inode","pid","start",
                 "cleanup","client_outbox","client_claims"))
        need(e["run_id"]==plan["run_id"] and e["clock"]==plan["guest_clock"]
             and e["case"]==case and integer(e["mono_ns"]))
    for k in ("scope","invocation","inode","pid","start"):
        need(before[k]==after[k])
    need(hexval(after["scope"],32) and hexval(after["invocation"],32)
         and all(integer(after[k]) for k in ("inode","pid","start")))
    verify_negative_cleanup(before,after)
    for e in (before,after):
        broker=e["broker"]
        need(len(broker["records"])==len(broker["scope_meta"])==1)
        need(broker["records"][0]["scope"]==e["scope"] and
             broker["scope_meta"][0]["inode"]==e["inode"] and
             broker["scope_meta"][0]["invocation"]==e["invocation"])
        attempts=broker["effect_attempts"]
        need(len({x["job_id"] for x in attempts})==len(attempts)
             and len({(x["lease_id"],x["fence"]) for x in attempts})==len(attempts)
             and len({x["request_id"] for x in attempts})==len(attempts))
    need(before["broker"]["effect_attempts"]==after["broker"]["effect_attempts"])
    need(before["broker"]["site_acceptance_pins"]==after["broker"]["site_acceptance_pins"])
    need(before["client_outbox"]==after["client_outbox"] and before["client_claims"]==after["client_claims"])
    broker=after["broker"]
    row,meta=broker["records"][0],broker["scope_meta"][0]
    need(row["state"]=="STOPPED" and meta["released"]==meta["attempted"]==1)
    for table in ("verified_stops","stop_progress"):
        need(len(broker[table])==1)
        s=broker[table][0]
        need((s["session"],s["binding"],s["inode"],s["invocation"],s["attempted"]) ==
             (row["session"],row["binding"],after["inode"],after["invocation"],1))
        if table=="stop_progress":
            need(s["cleanup"]==1)
    observations=[decode(line) for line in raw_file(out/"observations.jsonl").splitlines()]
    verify_pin(out,c,broker,observations)
    name="llmdsess-"+after["scope"]+".service"
    from verify import empty,idle
    samples=[r["sample"] for r in observations if r.get("sample",{}).get("scope")==after["scope"]]
    active=[s for s in samples if s["mono_ns"]<=before["mono_ns"] and
             s["units"][name]["InvocationID"]==after["invocation"] and
             s["units"][name]["MainPID"]==str(after["pid"]) and
             any(p["pid"]==after["pid"] and str(p["start"])==str(after["start"]) for p in s["processes"])]
    need(bool(active))
    for sample in active:
        verify_effective_unit(sample["units"][name])
    need(0 < after["mono_ns"]-min(s["mono_ns"] for s in active) <= 30_000_000_000)
    need(any(before["mono_ns"]<s["mono_ns"]<=after["mono_ns"] and
             s["units"][name]["InvocationID"]==after["invocation"] and
             s["units"][name]["MainPID"]=="0" and
             s["units"][name]["ExecMainPID"]==str(after["pid"]) and
             s["units"][name]["ExecMainCode"] in ("1","2","3") and
             any(empty(g) and g["inode"]==after["inode"] for g in (s["before"],s["after"]))
             for s in samples))
    final=observations[-1]
    need(empty(final.get("final")) and final["processes"]==final["surviving_processes"]==[])
    units=final["units"][after["scope"]]
    need(len(units)==4 and all(idle(u) for u in units.values()))
    # Platform evidence must establish the actual trigger and no repeat;
    # the adapter must authenticate event origin, not trust a driver log.
    fault=decode(authenticated(source,"platform",plan,out,"negative-fault.json"))
    exact(fault,("run_id","case","namespace","clock","trigger_observed","repeat_count","denied_after","raw_sha256"))
    need(hexval(fault["raw_sha256"]) and
         sha(authenticated(source,"platform",plan,out,"negative-fault-raw.jsonl"))==fault["raw_sha256"])
    need(fault["run_id"]==plan["run_id"] and fault["case"]==case
         and fault["namespace"]==[c[k] for k in ("agent","actor","epoch")]
         and fault["clock"]==plan["native_clock"] and fault["trigger_observed"] is True
         and type(fault["repeat_count"]) is int and fault["repeat_count"]==0 and fault["denied_after"] is True)
    return c


def final_gate(trials, source):
    """Only callable by reviewed external controller with trusted plan+adapter.
    Exceptions are BLOCKED; never infer physical execution from synthetic tests.
    """
    need(set(trials)=={"positive",*NEGATIVE})
    namespaces,boots,guests,runs=set(),set(),set(),set()
    for case,(out,plan) in trials.items():
        need(plan["trial"]==case)
        # Bind plan itself to independent coordinator authorization.
        approved=source.read_verified("coordinator",plan["run_id"],"plan.json")
        need(type(approved) is bytes and 0<len(approved)<=LIMIT and decode(approved)==plan)
        # Authenticate once into a private verifier-owned directory. All later
        # parsing uses these exact bytes, not a mutable caller-controlled path.
        with tempfile.TemporaryDirectory(prefix="llmd-s14-") as directory:
            stable=Path(directory)
            class StagedSource(TrustedSource):
                def read_verified(self, origin, run_id, artifact):
                    need(run_id==plan["run_id"] and Path(artifact).name==artifact)
                    raw=source.read_verified(origin,run_id,artifact)
                    need(type(raw) is bytes and 0<len(raw)<=LIMIT)
                    need(raw==raw_file(Path(out)/artifact))
                    dest=stable/artifact
                    if dest.exists():
                        need(raw_file(dest)==raw)
                    else:
                        with dest.open("xb") as f:
                            f.write(raw)
                        dest.chmod(0o400)
                    return raw
            c=(positive if case=="positive" else negative)(stable,plan,StagedSource())
        for value,seen in ((namespace(c),namespaces),(c["boot"],boots),
                           (plan["guest_id"],guests),(plan["run_id"],runs)):
            need(value not in seen)
            seen.add(value)
    return "PASS: independently authenticated fixed-path evidence only"


if __name__=="__main__":
    # No source implementation, trusted key, provider endpoint or platform
    # authentication is known at S14. An arbitrary local file is NOT a source.
    print("BLOCKED: independent primary/platform/guest/boundary adapter not configured")
    raise SystemExit(1)
