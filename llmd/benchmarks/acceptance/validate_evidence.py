"""Offline, bounded evidence format validator. Never executes guest actions."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

BASE = "31b0560168d0a3c4d80504bb284b25958eaf9bd5"
MAX_JSON = 512 * 1024
MAX_ARTIFACT = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_REFS = 256
STAGES = {
    "preflight": ("reviewed_ci", "source_archive", "lock_binary", "boot_identity",
                  "nonroot_no_sudo_docker", "cgroup_v2_limits", "no_host_shares",
                  "no_external_network", "no_credentials", "baseline_restore_control"),
    "A": ("locked_build", "loopback_tls", "wrong_ca_auth_denied", "sqlite_smoke"),
    "B_pty": ("exact_open_profile", "durable_handoff", "correlated_ack",
              "read_write_resize", "open_job_expiry_session_live", "second_open_denied",
              "exact_replay_no_repeat", "close_original_scope"),
    "B_file": ("typed_root_stat", "wrong_root_path_denied", "symlink_traversal_denied",
               "revoked_expired_denied", "bounded_artifact_hash_receipt"),
    "B_fault": ("watchdog_before_launch", "ttl_no_renew", "heartbeat_stale",
                "timeout_no_retry", "lost_ack_no_input", "crash_no_resurrection",
                "restart_recovery_barrier", "unknown_blocks_claim"),
    "C": ("local_origin_only", "isolated_profile", "sandbox_enabled",
          "bounded_png_hash_receipt", "external_navigation_denied"),
    "D": ("independent_operator_auth", "wrong_uid_denied", "mock_privilege_only",
          "disable_distinct_from_stop", "root_executor_disabled"),
    "P": ("release_provenance", "raw_samples", "single_job", "bounded_output",
          "bounded_long_run", "reconnect_cleanup"),
    "restore": ("host_power_off", "overlay_discarded", "baseline_hash_unchanged",
                "fresh_boot_identity", "no_guest_residue"),
    "E": (),  # live cloud is explicitly outside this authorization
}
STOPS = {
    "B_pty": ("close",),
    "B_fault": ("ttl", "heartbeat", "timeout", "lost_ack", "agent_crash", "broker_crash",
                "restart"),
    "C": ("browser_close",),
    "P": ("long_run_end",),
}
AUTH = {"B_pty", "B_file", "B_fault", "C", "D", "P"}
STATUS = {"PASS", "FAIL", "NOT_RUN", "BLOCKED"}
REASONS = {"NOT_RUN": {"not_attempted", "out_of_scope"},
           "BLOCKED": {"missing_authorization", "prerequisite", "unknown_stop",
                       "missing_runtime", "out_of_scope"},
           "FAIL": {"check_failed", "timeout", "crash", "unknown_stop", "measurement_failed"}}


class Invalid(ValueError):
    pass


def require(ok, label):
    if not ok:
        raise Invalid(label)


def exact(obj, keys, label):
    require(type(obj) is dict and set(obj) == set(keys), label)


def hexstr(value, length, label):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length, value)
            is not None, label)
    require(value != "0" * length, label)


def integer(value, low, high, label):
    require(type(value) is int and low <= value <= high, label)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def load(raw):
    require(len(raw) <= MAX_JSON, "JSON byte limit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: require(False, "nonfinite JSON"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Invalid("invalid JSON") from exc


def validate(doc, expected):
    """Return referenced SHA-256 digests; never certify the truth of observations."""
    exact(expected, ("sha", "archive", "lock", "binary"), "expected source fields")
    hexstr(expected["sha"], 40, "expected source SHA")
    for k in ("archive", "lock", "binary"):
        hexstr(expected[k], 64, "expected source digest")
    exact(doc, ("schema", "base", "source", "environment", "stages", "metrics"), "document fields")
    require(type(doc["schema"]) is int and doc["schema"] == 1 and doc["base"] == BASE,
            "schema or S1 base")
    require(doc["source"] == expected, "source mismatch")
    refs = set()

    def ref(value):
        hexstr(value, 64, "evidence digest")
        refs.add(value)
        require(len(refs) <= MAX_REFS, "too many evidence files")

    env = doc["environment"]
    exact(env, ("boot", "guest", "uid", "cgroup", "metadata"), "environment fields")
    for k in ("boot", "guest", "cgroup", "metadata"):
        ref(env[k])
    integer(env["uid"], 1, 2**31 - 1, "nonroot UID")
    require(len({env[k] for k in ("boot", "guest", "cgroup")}) == 3, "distinct identities")
    stages = doc["stages"]
    require(type(stages) is list and len(stages) == len(STAGES), "stage count")
    prior_pass = True
    attempted = False
    authorizations = set()
    observations = set()
    for name, row in zip(STAGES, stages):
        exact(row, ("stage", "status", "reason", "authorization", "checks", "stops"), "stage fields")
        require(row["stage"] == name, "stage order")
        status = row["status"]
        require(type(status) is str and status in STATUS, "stage status")
        passed = status == "PASS"
        ran = status in ("PASS", "FAIL")
        require(row["reason"] is None if passed else row["reason"] in REASONS[status],
                "stage reason")
        if name == "E":
            require(status == "BLOCKED" and row["reason"] == "out_of_scope", "cloud not authorized")
        elif name != "restore" and ran:
            require(prior_pass, "attempt after failed or missing prerequisite")
        if name == "restore" and attempted:
            require(ran, "restore attempt required after guest activity")
        if name in AUTH and ran:
            ref(row["authorization"])
            require(row["authorization"] not in authorizations, "separate stage authorization")
            authorizations.add(row["authorization"])
        else:
            require(row["authorization"] is None, "unexpected authorization")
        checks = row["checks"]
        require(type(checks) is dict and set(checks) <= set(STAGES[name]), "unknown check")
        require(ran or not checks, "unrun stage has observations")
        if passed:
            require(set(checks) == set(STAGES[name]), "missing required check")
        for check in checks.values():
            exact(check, ("ok", "evidence"), "check fields")
            require(type(check["ok"]) is bool and (not passed or check["ok"]), "failed check")
            ref(check["evidence"])
            observations.add(check["evidence"])
        stops = row["stops"]
        require(type(stops) is dict and set(stops) <= set(STOPS.get(name, ())), "unexpected stop case")
        require(ran or not stops, "unrun stage has stop evidence")
        if passed:
            require(set(stops) == set(STOPS.get(name, ())), "missing stop case")
        for stop in stops.values():
            exact(stop, ("state", "scope", "boot", "evidence", "observer", "observed_scope",
                         "sealed_empty", "root_reaped", "cleanup", "independent"), "stop fields")
            ref(stop["scope"])
            ref(stop["evidence"])
            observations.add(stop["evidence"])
            require(stop["boot"] == env["boot"], "wrong original boot")
            state = stop["state"]
            require(state in ("STOPPED_VERIFIED", "UNKNOWN"), "invalid stop state")
            if state == "STOPPED_VERIFIED":
                ref(stop["observer"])
                observations.add(stop["observer"])
                require(stop["observer"] != stop["evidence"] and
                        stop["observed_scope"] == stop["scope"], "independent exact scope")
                require(all(stop[k] is True for k in
                            ("sealed_empty", "root_reaped", "cleanup", "independent")),
                        "stop not independently verified")
            else:
                require(not passed and stop["observer"] is None and
                        stop["observed_scope"] is None and all(stop[k] is None for k in
                        ("sealed_empty", "root_reaped", "cleanup", "independent")),
                        "unknown stop cannot assert proof")
        if name != "restore" and name != "E":
            prior_pass = prior_pass and passed
            attempted = attempted or ran
    require(not authorizations & observations, "authorization reused as observation")
    perf = stages[list(STAGES).index("P")]["status"]
    require(type(doc["metrics"]) is list and len(doc["metrics"]) <= 3, "metrics count")
    if perf == "PASS":
        require(len(doc["metrics"]) == 3, "three independent measurement runs required")
    if perf not in ("PASS", "FAIL"):
        require(not doc["metrics"], "unrun metrics")
    run_ids = set()
    for run in doc["metrics"]:
        exact(run, ("run", "metadata", "startup_ms", "idle_ms", "idle_cpu_ms", "rss_kib",
                    "polls", "window_ms", "samples"), "measurement fields")
        for k in ("run", "metadata"):
            ref(run[k])
        require(run["run"] not in run_ids, "duplicate measurement run")
        run_ids.add(run["run"])
        integer(run["startup_ms"], 0, 300000, "startup duration")
        integer(run["idle_ms"], 60000, 300000, "idle duration")
        integer(run["idle_cpu_ms"], 0, run["idle_ms"] * 128, "idle CPU")
        require(type(run["rss_kib"]) is list and 60 <= len(run["rss_kib"]) <= 301, "RSS samples")
        for sample in run["rss_kib"]:
            integer(sample, 1, 2**31 - 1, "RSS sample")
        integer(run["polls"], 0, 100000, "poll count")
        integer(run["window_ms"], 1, 900000, "measurement duration")
        require(type(run["samples"]) is list and 1 <= len(run["samples"]) <= 1000, "latency samples")
        if perf == "PASS":
            require(len(run["samples"]) >= 100, "minimum sample count")
        duration = 0
        for sample in run["samples"]:
            exact(sample, ("ms", "status"), "latency fields")
            integer(sample["ms"], 0, 300000, "latency duration")
            require(sample["status"] in ("ok", "fail", "timeout", "unknown"), "latency outcome")
            require(perf != "PASS" or sample["status"] == "ok", "failed job in PASS measurement")
            duration += sample["ms"]
        require(duration <= run["window_ms"], "serial samples exceed wall window")
    return refs


def verify_artifacts(directory, refs):
    """Read digest-named regular files only; refuse symlinks and bound total bytes."""
    total = 0
    for digest in sorted(refs):
        fd = os.open(directory / digest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_ARTIFACT,
                    "artifact type or size")
            data = stream.read(MAX_ARTIFACT + 1)
        total += len(data)
        require(len(data) <= MAX_ARTIFACT and total <= MAX_TOTAL, "artifact bytes")
        require(hashlib.sha256(data).hexdigest() == digest, "artifact hash mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("artifacts", type=Path)
    for field in ("sha", "archive", "lock", "binary"):
        parser.add_argument("--" + field, required=True)
    args = parser.parse_args()
    try:
        with args.evidence.open("rb") as stream:
            doc = load(stream.read(MAX_JSON + 1))
        refs = validate(doc, {k: getattr(args, k) for k in ("sha", "archive", "lock", "binary")})
        verify_artifacts(args.artifacts, refs)
    except (Invalid, OSError, TypeError, KeyError, RecursionError):
        # Never print raw input, path, exception payload, or credential-like data.
        print("INVALID evidence", file=sys.stderr)
        return 2
    print("VALID format and evidence hashes only; no guest or release certification")
    for row in doc["stages"]:
        print(row["stage"], row["status"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
