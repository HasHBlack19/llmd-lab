#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset PYTHONPATH PYTHONHOME BASH_ENV ENV
sha=0a6a8cd460b63f17e2da56785323e8fafbe78841
base=/opt/llmd-astra03
lib=/usr/local/libexec/llmd-personal
state=/var/lib/llmd-session
run=/run/llmd-session
work=/var/lib/llmd-astra03
out=$work/evidence
broker=llmd-session-broker.service
guard=llmd-session-guardian.service
slice=llmdsession.slice
client=$base/llmd-client

die() { echo "NO-GO: $*" >&2; exit 1; }
present() { [[ -e $1 || -L $1 ]]; }
new() { if present "$1"; then die "already exists: $1"; fi; }
exec_as() {
    local user=$1
    shift
    exec /usr/bin/python3 -IB -c '
import os, sys
for entry in os.listdir("/proc/self/fd"):
    fd = int(entry)
    if fd > 2:
        try:
            os.close(fd)
        except OSError:
            pass
os.execv("/usr/bin/setpriv", ["/usr/bin/setpriv", *sys.argv[1:]])
' --reuid "$user" --regid "$(id -g "$user")" --clear-groups \
        --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
        /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 HOME=/nonexistent "$@"
}
as() (exec_as "$@")
show() { systemctl show --all --no-pager "$@"; }
fresh_guest() {
    [[ $(cat /proc/1/comm) == systemd ]] || die "systemd is not PID 1"
    [[ $(systemd-detect-virt --vm) == kvm ]] || die "expected a KVM guest"
    [[ $(findmnt -n -o FSTYPE /dev/pts) == devpts && -c /dev/ptmx ]] || die "devpts/ptmx unavailable"
    [[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]] || die "cgroup v2 required"
    [[ $(uname -r) == 6.8.0-147-* ]] || die "kernel differs from reference"
    [[ $(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p') == 255 ]] || die "systemd differs from reference"
    [[ $(/usr/bin/python3 --version) == 'Python 3.12.3' ]] || die "Python differs from reference"
    (. /etc/os-release; [[ $ID == ubuntu && $VERSION_ID == 24.04 ]]) || die "Ubuntu 24.04 required"
    [[ $(ls -1 /sys/class/net) == lo ]] || die "remove external NICs at the VM boundary"
    [[ $(cat /sys/class/net/lo/operstate) != down ]] || die "loopback is down"
    for c in cpu memory pids; do
        [[ " $(cat /sys/fs/cgroup/cgroup.controllers) " == *" $c "* ]] || die "missing controller: $c"
    done
}
wait_ready() {
    for ((i=0;i<160;i++)); do
        kill -0 "$fixture" || die "fixture exited"
        [[ ! -s $1/ready ]] || break
        sleep .25
    done
    port=$(cat "$1/ready")
    [[ $port =~ ^[0-9]{4,5}$ ]] && (( 10#$port >= 1024 && 10#$port <= 65535 )) || die "invalid fixture port"
    ss -H -ltnp "sport = :$port" | tee "$out/$2-listener.txt"
    awk -v p="127.0.0.1:$port" -v pid="pid=$fixture," '
        $4==p && index($0,pid) { good++ } END { exit !(NR==1 && good==1) }
    ' "$out/$2-listener.txt" || die "fixture is not the sole loopback listener"
    openssl verify -purpose sslserver -verify_ip 127.0.0.1 -CAfile "$1/ca.pem" "$1/leaf.pem"
    timeout 5 openssl s_client -brief -verify_return_error -verify_ip 127.0.0.1 \
        -CAfile "$1/ca.pem" -connect "127.0.0.1:$port" </dev/null
}

[[ $EUID == 0 ]] || die "use the trusted guest root console"
cd /
fresh_guest
case ${1:-} in
install)
    [[ $# == 6 && $2 == /* && $3 =~ ^[a-f0-9]{64}$ && $4 == /* && $5 =~ ^[a-f0-9]{64}$ &&
       $6 == --isolated-guest-approved ]] ||
        die "install /absolute/source.tar source-sha256 /absolute/release-client binary-sha256 --isolated-guest-approved"
    archive=$2 archive_digest=$3 binary=$4 digest=$5
    for cmd in cc readelf systemd-analyze openssl ss setpriv getcap; do command -v "$cmd" >/dev/null; done
    [[ $(sha256sum "$archive" | cut -d' ' -f1) == "$archive_digest" ]] || die "source archive digest mismatch"
    [[ $(sha256sum "$binary" | cut -d' ' -f1) == "$digest" ]] || die "release digest mismatch"
    for item in "$state" "$run" "$base" "$work" "$lib" /work \
        "/etc/systemd/system/$broker" "/etc/systemd/system/$guard" "/etc/systemd/system/$slice"; do new "$item"; done
    for user in llmd-client llmd-session llmd-personal llmd-auditop; do
        if getent passwd "$user" >/dev/null || getent group "$user" >/dev/null; then die "identity exists: $user"; fi
    done
    for u in "$guard" "$broker" llmd-personal-broker.service; do
        [[ $(show -p LoadState --value "$u") == not-found ]] || die "unexpected existing unit: $u"
    done
    # systemd can synthesize a loaded but inactive slice without a fragment.
    [[ -z $(show -p FragmentPath --value "$slice") && -z $(show -p DropInPaths --value "$slice") &&
       $(show -p ActiveState --value "$slice") == inactive ]] || die "unexpected existing parent slice"
    for user in llmd-client llmd-session llmd-personal llmd-auditop; do
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
        [[ $(id -G "$user") == "$(id -g "$user")" && $(passwd -S "$user" | awk '{print $2}') == L ]] ||
            die "unexpected credentials for $user"
    done
    [[ $(for u in llmd-client llmd-session llmd-personal llmd-auditop; do id -g "$u"; done | sort -u | wc -l) == 4 ]] ||
        die "primary GIDs must be distinct"
    install -d -m0755 "$base" "$base/src" "$work" "$lib" /work
    install -d -m0700 "$out" "$state"
    install -d -m0700 -o llmd-auditop -g llmd-auditop "$work/build" "$work/stage-a" "$work/fixture"
    install -d -m0700 -o llmd-client -g llmd-client "$work/client-a" "$work/client"
    audit=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    tar --no-same-owner --no-same-permissions -xf "$archive" -C "$base/src"
    [[ -z $(find "$base/src" ! -type f ! -type d -print -quit) ]] || die "unexpected source file type"
    (cd "$base/src"; sha256sum --check --strict "$audit/source.sha256") >"$out/source-check.txt"
    diff -u <(awk '{print $2}' "$audit/source.sha256" | sort) <(cd "$base/src"; find llmd -type f | sort)
    [[ $(find "$base/src" -mindepth 1 -maxdepth 1 -printf '%f\n') == llmd ]] || die "unexpected archive entries"
    chmod -R a+rX,go-w "$base/src"
    install -m0644 "$audit/"{observe.py,fixture-log.py,verify.py,observed-mcp.mjs,mcp-caller.py} "$base/"
    install -m0755 "$audit/llmd-cli" "$base/llmd-cli"
    install -m0755 "$audit/node" "$base/node"
    (cd "$base"; sha256sum --strict -c "$audit/mcp-tools.sha256")
    [[ $(as llmd-auditop "$base/node" --version) == v22.18.0 ]] || die "wrong Node runtime"
    [[ -z $(getcap "$base/llmd-cli" "$base/node") ]] || die "MCP binary capabilities"
    src=$base/src/llmd/crates/llmd-process/personal
    install -m0644 "$src/"{broker.py,session_broker.py,session_systemd.py} "$lib/"
    as llmd-auditop /usr/bin/cc -O2 -Wall -Wextra -Werror "$src/gate.c" -o "$work/build/gate"
    install -m0755 "$work/build/gate" "$lib/gate"
    install -m0755 "$binary" "$client"
    [[ $(sha256sum "$client" | cut -d' ' -f1) == "$digest" ]] || die "installed digest mismatch"
    caps=$(getcap "$client" "$lib/gate")
    [[ -z $caps ]] || die "file capabilities present"
    readelf -h -l -d "$client" >"$out/client-elf.txt"
    as llmd-auditop /usr/bin/ldd "$client" >"$out/client-ldd.txt"
    ! grep -q 'not found' "$out/client-ldd.txt" || die "release dependency missing"
    fixture=; trap 'if [[ -n $fixture ]]; then kill "$fixture" 2>/dev/null || :; wait "$fixture" 2>/dev/null || :; fi' EXIT
    # Launch via exec in a subshell so the PID is the actual fixture process.
    exec_as llmd-auditop /usr/bin/python3 -B "$base/src/llmd/simulator/session_tls_fixture.py" \
        "$work/stage-a" normal --integration-clock </dev/null >"$out/stage-a-fixture.log" 2>&1 &
    fixture=$!
    wait_ready "$work/stage-a" stage-a
    install -m0600 -o llmd-client -g llmd-client "$work/stage-a/ca.pem" "$work/client-a/ca.pem"
    as llmd-client timeout 100 "$client" --session-fixture "$work/client-a" "$port" 12 </dev/null >"$out/stage-a-client.log" 2>&1
    grep -Fq 'completed=11;' "$out/stage-a-client.log" || die "synthetic smoke did not report 11 completions"
    kill "$fixture"
    wait "$fixture" || :
    fixture=
    install -m0644 "$src/$guard" "$src/$broker" "$src/$slice" /etc/systemd/system/
    systemd-analyze verify "/etc/systemd/system/$guard" "/etc/systemd/system/$broker" "/etc/systemd/system/$slice"
    printf 'llmd-session-v1\n' >"$state/approved"
    /usr/bin/python3 -IB - "$lib" "$state" <<'PY'
import contextlib, pathlib, sys, uuid
sys.path.insert(0, sys.argv[1])
import session_systemd as backend
state = pathlib.Path(sys.argv[2])
with (state / "generation").open("x") as stream:
    stream.write(uuid.uuid4().hex + "\n")
with contextlib.closing(backend.open_production(state / "journal.sqlite", initialize=True)):
    pass
PY
    {
        printf '%s  %s\n' "$digest" "$client"
        sha256sum "$lib/"{gate,broker.py,session_broker.py,session_systemd.py} "$src/gate.c" \
            "/etc/systemd/system/$guard" "/etc/systemd/system/$broker" "/etc/systemd/system/$slice" \
            /usr/bin/python3 /usr/bin/systemctl /usr/bin/systemd-run /proc/1/exe /bin/sh \
            "$base/"{fixture-log.py,observe.py,verify.py}
        find "$base/src/llmd/simulator" -type f -name '*.py' -print0 | sort -z | xargs -0 sha256sum
        sha256sum "$base/"{llmd-cli,node,observed-mcp.mjs,mcp-caller.py} "$base/src/llmd/cloud/package.json"
        find "$base/src/llmd/cloud/src" -type f -name '*.ts' -print0 | sort -z | xargs -0 sha256sum
    } >"$out/hashes.txt"
    systemctl daemon-reload
    echo "Installed without starting services. Review $out before invoking trial."
    ;;
trial)
    client=$base/llmd-cli
    [[ $# == 3 && $2 == /* && $3 == --reviewed-preflight ]] ||
        die "trial /absolute/operator-boundary-and-release-evidence.txt --reviewed-preflight"
    [[ -f $2 && -s $2 && ! -L $2 ]] || die "missing operator boundary and release evidence"
    new "$out/trial-started"
    new "$run"
    for u in "$guard" "$broker" "$slice"; do
        [[ $(show -p FragmentPath --value "$u") == "/etc/systemd/system/$u" ]] || die "wrong fragment: $u"
        [[ -z $(show -p DropInPaths --value "$u") ]] || die "unexpected drop-ins: $u"
    done
    sha256sum --check --strict "$out/hashes.txt" >"$out/hash-check.txt"
    initial=$(cat "$state/generation")
    start=$(date +%s)
    cp -- "$2" "$out/operator.txt"
    printf '%s\n' "$start" >"$out/trial-started"
    fixture= observer= client_pid=
    cleanup() {
        local status=$?
        trap - EXIT INT TERM
        rm -f "$run/acceptance-v1.json"
        if [[ -n $client_pid ]]; then kill -TERM "$client_pid" 2>/dev/null || :; wait "$client_pid" 2>/dev/null || :; fi
        if [[ -n $fixture ]]; then kill "$fixture" 2>/dev/null || :; wait "$fixture" 2>/dev/null || :; fi
        if [[ -n $observer ]]; then kill "$observer" 2>/dev/null || :; wait "$observer" 2>/dev/null || :; fi
        journalctl -b --since "@$start" --no-pager -o json \
            -u "$broker" -u "$guard" -u 'llmdsess-*.service' -u 'llmdsesswatch-*' -u 'llmdsession-*.slice' >"$out/journal.jsonl" || :
        if (( status != 0 )); then
            printf 'NO-GO (guest.sh exit %s)\n' "$status" >"$out/verdict.txt"
            echo "NO-GO. Marker removed. Preserve journal and watchdog, inspect containment and use external power-off/restore if uncertain." >&2
        fi
        exit "$status"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    systemctl start "$guard" "$broker"
    for ((i=0;i<100;i++)); do
        [[ ! -S $run/broker.sock ]] || break
        sleep .05
    done
    [[ -S $run/broker.sock && $(stat -c '%u:%g:%a' "$run/broker.sock") == "0:$(id -g llmd-client):660" ]] || die "broker socket"
    [[ $initial != "$(cat "$state/generation")" ]] || die "broker generation did not rotate"
    for u in "$guard" "$broker" "$slice"; do systemctl is-active "$u"; done
    cg=/sys/fs/cgroup/$slice
    [[ -w $cg/cgroup.kill && $(awk '$1=="populated"{print $2}' "$cg/cgroup.events") == 0 ]] || die "slice not ready"
    for c in cpu memory pids; do [[ " $(cat "$cg/cgroup.controllers") " == *" $c "* ]] || die "slice controller $c"; done
    bp=$(show -p MainPID --value "$broker")
    gp=$(show -p MainPID --value "$guard")
    bs=$(awk '{print $22}' "/proc/$bp/stat")
    gs=$(awk '{print $22}' "/proc/$gp/stat")
    gi=$(show -p InvocationID --value "$guard")
    ns=$(stat -Lc %i "/proc/$bp/ns/time")
    {
        date -Ins
        cat /etc/os-release /proc/sys/kernel/random/boot_id
        uname -a
        systemctl --version
        /usr/bin/python3 --version
        cat /sys/fs/cgroup/cgroup.controllers "$cg/cgroup.controllers" "$cg/cgroup.events"
        systemctl cat "$guard" "$broker" "$slice"
        show -p ExecStart -p MainPID -p InvocationID -p ControlGroup -p User -p Group \
            -p ActiveState -p SubState -p FragmentPath -p DropInPaths -p LoadState \
            -p CapabilityBoundingSet -p NoNewPrivileges -p LimitNOFILE -p MemoryMax \
            -p MemorySwapMax -p TasksMax -p CPUAccounting -p MemoryAccounting -p TasksAccounting \
            "$guard" "$broker" "$slice"
        for user in llmd-client llmd-session llmd-personal llmd-auditop; do id "$user"; done
        for p in "$bp" "$gp"; do
            [[ $(readlink -f "/proc/$p/exe") == "$(readlink -f /usr/bin/python3)" ]] || die "unexpected service interpreter"
            [[ $(stat -Lc %i "/proc/$p/ns/time") == "$ns" ]] || die "service clock namespace differs"
            tr '\0' ' ' <"/proc/$p/cmdline"; echo
            cat "/proc/$p/status" "/proc/$p/cgroup"
        done
        [[ $(stat -Lc %i /proc/self/ns/time) == "$ns" ]] || die "launcher clock namespace differs"
        stat -c '%A %u:%g %n' "$run" "$run/broker.sock" "$state" "$state/"{generation,approved,journal.sqlite}
    } >"$out/preflight.txt"
    for pair in "$bp:serve" "$gp:guard"; do
        p=${pair%:*}
        cmd=$(tr '\0' ' ' <"/proc/$p/cmdline")
        [[ $cmd == "/usr/bin/python3 -I $lib/session_broker.py ${pair#*:} " ]] || die "unexpected service command"
    done
    as llmd-auditop /usr/bin/python3 -IB -c 'import sys; sys.path.insert(0,sys.argv[1]); from tls_fixture import make_pki; make_pki(sys.argv[2])' "$base/src/llmd/simulator" "$work/fixture"
    before=$(python3 -IB -c 'import time; print(time.monotonic_ns())')
    exec_as llmd-auditop "$base/node" --experimental-transform-types "$base/observed-mcp.mjs" "$work/fixture" </dev/null >"$out/fixture.log" 2>&1 &
    fixture=$!
    wait_ready "$work/fixture" real
    after=$(python3 -IB -c 'import time; print(time.monotonic_ns())')
    /usr/bin/python3 -IB - "$before" "$after" "$out/fixture.log" <<'PY'
import json, sys
before, after = map(int, sys.argv[1:3])
clocks = [json.loads(line[6:])["mono_ns"] for line in open(sys.argv[3]) if line.startswith("CLOCK ")]
if len(clocks) != 1 or not before <= clocks[0] <= after:
    raise ValueError("Node and observer monotonic domains differ")
PY
    as llmd-session /usr/bin/test ! -r "$work/fixture/state.db"
    as llmd-client /usr/bin/test ! -r "$work/fixture/state.db"
    as llmd-session /usr/bin/test ! -r "$work/fixture/leaf.key"
    as llmd-session /usr/bin/test ! -r "$work/fixture/ca.key"
    as llmd-session /usr/bin/test ! -w "$run/broker.sock"
    as llmd-session /usr/bin/test ! -w "$cg/cgroup.kill"
    as llmd-client /usr/bin/test ! -r "$state/journal.sqlite"
    install -m0644 "$work/fixture/ca.pem" "$run/acceptance-ca.pem"
    # Bind guest observations and operator provenance in a client-readable file.
    cat "$out/hash-check.txt" "$out/preflight.txt" "$out/real-listener.txt" >"$out/public-evidence.txt"
    sha256sum "$out/operator.txt" >>"$out/public-evidence.txt"
    (( $(stat -c %s "$out/public-evidence.txt") <= 65536 )) || die "evidence exceeds client cap"
    install -m0644 "$out/public-evidence.txt" "$run/evidence-v1"
    /usr/bin/python3 -IB "$base/observe.py" "$out" "$client" "$(id -u llmd-session)" </dev/null &
    observer=$!
    for ((i=0;i<100;i++)); do
        kill -0 "$observer" || die "observer exited"
        [[ ! -f $out/observer-ready ]] || break
        sleep .02
    done
    [[ -f $out/observer-ready ]] || die "observer not ready"
    /usr/bin/python3 -IB - "$sha" "$client" "$bp" "$gi" "$ns" "$port" <<'PY'
import hashlib, json, os, pathlib, pwd, sys, time
sha, client, pid, invocation, namespace, port = sys.argv[1:]
run = pathlib.Path("/run/llmd-session")
agent = pwd.getpwnam("llmd-client")
def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
config = dict(version="llmd-session-acceptance-v1", source_sha=sha, client_sha256=digest(client),
              evidence_sha256=digest(run / "evidence-v1"), ca_sha256=digest(run / "acceptance-ca.pem"),
              boot=pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
              broker=pathlib.Path("/var/lib/llmd-session/generation").read_text().strip(),
              guardian=invocation, broker_pid=int(pid), agent_uid=agent.pw_uid, agent_gid=agent.pw_gid,
              session_uid=pwd.getpwnam("llmd-session").pw_uid, operator_uid=pwd.getpwnam("llmd-auditop").pw_uid,
              time_namespace=int(namespace), port=int(port), expires_at=time.time_ns() // 1_000_000 + 110_000)
tmp = run / "acceptance-v1.new"
with tmp.open("x") as stream:
    json.dump(config, stream)
os.chmod(tmp, 0o644)
os.replace(tmp, run / "acceptance-v1.json")
PY
    cp "$run/acceptance-v1.json" "$out/marker.json"
    exec_as llmd-client /usr/bin/timeout --kill-after=3 95 "$client" --session-mcp-acceptance "$work/client" "$sha" </dev/null >"$out/client.log" 2>&1 &
    client_pid=$!
    driver_rc=0
    as llmd-auditop /usr/bin/timeout --kill-after=2 75 /usr/bin/python3 -IB "$base/mcp-caller.py" "$port" </dev/null >"$out/driver.log" 2>&1 || driver_rc=$?
    printf '%s\n' "$driver_rc" >"$out/driver-exit"
    if (( driver_rc != 0 )); then
        rm -f "$run/acceptance-v1.json"
        kill -TERM "$client_pid" 2>/dev/null || :
    fi
    rc=0
    wait "$client_pid" || rc=$?
    client_pid=
    date -Ins >"$out/client-finished"
    printf '%s\n' "$rc" >"$out/client-exit"
    rm -f "$run/acceptance-v1.json"
    kill "$fixture"
    wait "$fixture" || die "MCP server shutdown failed"
    fixture=
    [[ -z $(ss -H -ltn "sport = :$port") ]] || die "MCP listener remains"
    sleep .3
    kill -TERM "$observer"
    wait "$observer"
    observer=
    ss -xlnp >"$out/final-unix.txt"
    systemctl list-units --all --no-pager 'llmdsess*' >"$out/final-units.txt"
    systemctl list-jobs --no-pager >"$out/final-jobs.txt"
    for u in "$guard" "$broker"; do systemctl is-active "$u"; done
    /usr/bin/python3 -IB "$base/verify.py" "$out" "$state/journal.sqlite" "$work/client/session-real.sqlite"
    systemctl stop "$broker"
    systemctl stop "$guard"
    systemctl stop "$slice"
    for u in "$broker" "$guard" "$slice"; do
        [[ $(show -p ActiveState --value "$u") == inactive ]] || die "unit remains active: $u"
    done
    [[ ! -e $cg ]] || die "parent slice still exists"
    ss -H -xlnp >"$out/after-stop-unix.txt"
    ! grep -Fq "$run/broker.sock" "$out/after-stop-unix.txt" || die "broker socket still listening"
    for pair in "$bp:$bs" "$gp:$gs"; do
        p=${pair%:*}
        if [[ -r /proc/$p/stat && $(awk '{print $22}' "/proc/$p/stat" 2>/dev/null) == "${pair#*:}" ]]; then
            die "service process still present: $p"
        fi
    done
    printf 'PASS: fixed MCP-driven one-session trial and service shutdown\n' | tee "$out/verdict.txt"
    echo "Evidence in $out"

    ;;
*) die "expected install or trial" ;;
esac
