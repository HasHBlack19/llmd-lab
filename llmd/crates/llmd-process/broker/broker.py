"""Fixed-fixture privileged broker. Never imported as a service by tests."""
import array
import datetime
import fcntl
import json
import os
import pathlib
import pwd
import re
import socket
import stat
import struct
import subprocess
import time
import tty
import uuid

RUN = pathlib.Path("/run/llmd-fixture")
STATE = pathlib.Path("/var/lib/llmd-fixture")
CG = pathlib.Path("/sys/fs/cgroup/llmdfixture.slice")
ROOT = "/opt/llmd-fixture-root"
SYSTEMCTL = "/usr/bin/systemctl"
SYSTEMDRUN = "/usr/bin/systemd-run"
ENV = {"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C"}
MAX_RECORDS = 32
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
GEN = re.compile(r"[a-f0-9]{32}\Z")
PROFILES = {"echo": "fixture-echo", "tree": "fixture-tree", "tty": "fixture-tty"}


def require(ok):
    if not ok:
        raise ValueError("denied")


def integer(s, lo, hi):
    require(re.fullmatch(r"0|[1-9][0-9]*", s) is not None)
    n = int(s)
    require(lo <= n <= hi)
    return n


def exact_keys(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys.split()))


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result)
        result[k] = v
    return result


def parse_prepare(parts):
    require(len(parts) == 11 and parts[0] == "PREPARE")
    _, actor, profile, rows, cols, mem, tasks, cpu, runtime, deadline, wire = parts
    require(ID.fullmatch(actor) and profile in PROFILES)
    rows = integer(rows, 0, 500)
    cols = integer(cols, 0, 500)
    require((rows > 0 and cols > 0) if profile == "tty" else rows == cols == 0)
    mem = integer(mem, 1, 536870912)
    tasks = integer(tasks, 1, 128)
    cpu = integer(cpu, 1, 1000)
    runtime = integer(runtime, 1, 300000)
    deadline = integer(deadline, 1, 9007199254740991)
    require(re.fullmatch(r"[0-9a-f]{2,7000}", wire) and len(wire) % 2 == 0)
    job = json.loads(bytes.fromhex(wire), object_pairs_hook=unique)
    exact_keys(job, "request lease")
    request, lease = job["request"], job["lease"]
    exact_keys(request, "protocol_version request_id agent_id job_id deadline operation")
    exact_keys(lease, "lease_id fencing_token expires_at")
    version = request["protocol_version"]
    exact_keys(version, "major minor")
    require(type(version["major"]) is int and type(version["minor"]) is int
            and version == {"major": 0, "minor": 2})
    for value in [request["request_id"], request["agent_id"], request["job_id"], lease["lease_id"]]:
        require(isinstance(value, str) and ID.fullmatch(value))
    for value in [request["deadline"], lease["fencing_token"], lease["expires_at"]]:
        require(type(value) is int and 0 < value <= 9007199254740991)
    require(deadline <= lease["expires_at"] <= request["deadline"])
    op = request["operation"]
    exact_keys(op, "kind payload")
    payload = op["payload"]
    if profile == "tty":
        exact_keys(payload, "profile_id rows cols ttl_ms")
        require(op["kind"] == "terminal_open" and payload["profile_id"] == PROFILES[profile])
        require(type(payload["rows"]) is int and type(payload["cols"]) is int
                and payload["rows"] == rows and payload["cols"] == cols)
        require(type(payload["ttl_ms"]) is int and runtime <= payload["ttl_ms"] <= 300000)
    else:
        exact_keys(payload, "profile_id limits")
        require(op["kind"] == "process_start" and payload["profile_id"] == PROFILES[profile])
        limits = payload["limits"]
        exact_keys(limits, "memory_bytes tasks cpu_millis_per_second runtime_ms")
        for key, requested, cap in [("memory_bytes", mem, 536870912), ("tasks", tasks, 128),
                                     ("cpu_millis_per_second", cpu, 1000), ("runtime_ms", runtime, 300000)]:
            require(type(limits[key]) is int and requested <= limits[key] <= cap)
    return dict(actor=actor, profile=profile, rows=rows, cols=cols, mem=mem, tasks=tasks,
                cpu=cpu, runtime=runtime, deadline=deadline, job=job, wire=wire)


def boot():
    return pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def mono():
    return time.monotonic_ns() // 1000000


def wall():
    return time.time_ns() // 1000000


def calendar(deadline):
    seconds, millis = divmod(deadline, 1000)
    stamp = datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%d %H:%M:%S") + ".%03d UTC" % millis


def command(args):
    return subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=2, check=True,
                          text=True).stdout


def unit(r):
    return "llmdfx-" + r["generation"] + ".service"


def timer(r):
    return "llmdwatch-" + r["generation"]


def root_dir(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)


def populated(path):
    fields = {}
    for line in (path / "cgroup.events").read_text().splitlines():
        k, v = line.split()
        require(k not in fields and v.isdecimal())
        fields[k] = v
    require(fields.get("populated") in ("0", "1"))
    return fields["populated"] == "1"


def finite_limits(path, r):
    require(0 < int((path / "memory.max").read_text()) <= r["mem"])
    require(int((path / "memory.swap.max").read_text()) == 0)
    require(0 < int((path / "pids.max").read_text()) <= r["tasks"])
    q, period = map(int, (path / "cpu.max").read_text().split())
    require(q > 0 and period > 0 and q * 1000 <= period * r["cpu"])


def limit_props(r):
    return ["MemoryMax=" + str(r["mem"]), "MemorySwapMax=0", "TasksMax=" + str(r["tasks"]),
            "CPUQuota=" + str(r["cpu"] / 10) + "%"]


def properties(r, budget):
    return limit_props(r) + [
        "Type=exec", "Slice=llmdfixture.slice", "User=llmd-fixture", "Group=llmd-fixture",
        "RootDirectory=" + ROOT, "WorkingDirectory=/", "ProtectSystem=strict",
        "TemporaryFileSystem=/tmp:rw,size=8M,nr_inodes=1024,mode=1777",
        "ProtectHome=yes", "PrivateDevices=yes", "PrivateNetwork=yes",
        "IPAddressDeny=any", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes",
        "NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=",
        "ProtectControlGroups=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
        "LimitNOFILE=32", "LimitFSIZE=8388608", "UMask=0077", "Restart=no",
        "KillMode=control-group", "KillSignal=SIGKILL", "SendSIGKILL=yes",
        "TimeoutStopSec=100ms", "TimeoutStartSec=" + str(budget) + "ms",
        "RuntimeMaxSec=" + str(budget) + "ms", "RemainAfterExit=yes",
        "ProtectProc=invisible", "ProcSubset=pid", "PassEnvironment=",
    ]


def show(r):
    names = "LoadState ActiveState SubState MainPID ExecMainPID ExecMainCode ExecMainStatus InvocationID ControlGroup".split()
    out = command([SYSTEMCTL, "show", "--no-pager", *["-p" + name for name in names], unit(r)])
    values = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    require(set(values) == set(names))
    return values


def reap_proof(values, invocation):
    return (bool(invocation) and values["InvocationID"] == invocation
            and values["LoadState"] == "loaded" and values["MainPID"] == "0"
            and values["ExecMainPID"].isdigit() and int(values["ExecMainPID"]) > 0
            and values["ExecMainCode"] in ("1", "2", "3")
            and values["ActiveState"] in ("active", "failed", "inactive")
            and values["SubState"] in ("exited", "failed", "dead"))


class Broker:
    def __init__(self):
        require(os.geteuid() == 0)
        for path in [RUN, STATE, CG, pathlib.Path(ROOT)]:
            root_dir(path)
        marker = STATE / "approved"
        s = marker.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o777 == 0o600)
        require(marker.read_text() == "llmd-fixture-v1\n")
        self.uid = pwd.getpwnam("llmd-client").pw_uid
        child = pwd.getpwnam("llmd-fixture")
        require(self.uid != 0 and child.pw_uid not in (0, self.uid))
        self.lock = (STATE / "lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.path = STATE / "records.json"
        # Never silently initialize a missing journal at runtime.
        s = self.path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o777 == 0o600)
        require(s.st_size <= 512 * 1024)
        self.records = json.loads(self.path.read_text(), object_pairs_hook=unique)
        require(isinstance(self.records, dict) and len(self.records) <= MAX_RECORDS)
        require(all(GEN.fullmatch(g) and r["generation"] == g for g, r in self.records.items()))
        require(sum(not r["stopped"] for r in self.records.values()) <= 1)
        self.io = {}
        self.children = {}
        self.fresh = set()

    def save(self):
        temp = STATE / "records.tmp"
        data = json.dumps(self.records, separators=(",", ":"), sort_keys=True).encode()
        require(len(data) <= 512 * 1024)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, self.path)
        d = os.open(STATE, os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def same_scope(self, r):
        return r["boot"] == boot() and r["inode"] == CG.stat().st_ino

    def prepare(self, parts):
        r = parse_prepare(parts)
        require(len(self.records) < MAX_RECORDS and all(x["stopped"] for x in self.records.values()))
        require(not populated(CG))
        remaining = min(r["runtime"], r["deadline"] - wall())
        require(0 < remaining <= 300000)
        command([SYSTEMCTL, "set-property", "--runtime", "llmdfixture.slice", *limit_props(r)])
        finite_limits(CG, r)
        require(not populated(CG))
        gen = uuid.uuid4().hex
        require(gen not in self.records)
        r.update(generation=gen, boot=boot(), inode=CG.stat().st_ino, end=mono()+remaining,
                 attempted=False, sealed=False, stopped=False, empty=False, invocation="", io_taken=False,
                 exit_tag="U", exit_value="")
        self.records[gen] = r
        self.save()
        self.fresh.add(gen)
        return "G", gen, []

    def close_io(self, r):
        for fd in self.io.pop(r["generation"], []):
            os.close(fd)

    def start(self, r, budget):
        require(r["generation"] in self.fresh and self.same_scope(r)
                and not r["attempted"] and not r["sealed"] and not r["stopped"])
        require(not populated(CG))
        finite_limits(CG, r)
        end = min(r["end"], mono()+budget, mono()+max(0, r["deadline"]-wall()))
        # Reserve time for arming the independent systemd timer and setup.
        require(end - mono() >= 100)
        self.fresh.discard(r["generation"])
        r.update(attempted=True, end=end)
        self.save()
        command([SYSTEMDRUN, "--quiet", "--unit="+timer(r), "--on-boot="+str(end)+"ms",
                 "--on-calendar="+calendar(r["deadline"]), "--timer-property=AccuracySec=1ms",
                 "--timer-property=RemainAfterElapse=yes", "--timer-property=RandomizedDelaySec=0",
                 "--property=Type=oneshot", "--property=TimeoutStartSec=2s",
                 "/usr/bin/python3", "-I", "/usr/local/libexec/llmd-fixture/watchdog.py", r["generation"]])
        require(command([SYSTEMCTL, "is-active", timer(r)+".timer"]).strip() == "active")
        require(end > mono())
        child_fds, parent_fds = [], []
        try:
            if r["profile"] == "tty":
                master, slave = os.openpty()
                parent_fds.append(master)
                child_fds.append(slave)
                tty.setraw(slave)
                fcntl.ioctl(slave, 0x5414, struct.pack("HHHH", r["rows"], r["cols"], 0, 0))
                stdio = [slave, slave, slave]
            else:
                for idx in range(3):
                    a, b = os.pipe2(os.O_CLOEXEC)
                    child_fds.append(a if idx == 0 else b)
                    parent_fds.append(b if idx == 0 else a)
                stdio = child_fds
            remaining = min(end - mono(), r["deadline"] - wall())
            require(remaining > 0)
            args = [SYSTEMDRUN, "--quiet", "--pipe", "--unit="+unit(r),
                    *["--property="+x for x in properties(r, remaining)],
                    "--", "/fixture", r["profile"], str(end), str(r["deadline"])]
            child = subprocess.Popen(args, env=ENV, stdin=stdio[0], stdout=stdio[1],
                                     stderr=stdio[2], close_fds=True)
            self.children[r["generation"]] = child
            for fd in child_fds:
                os.close(fd)
            child_fds.clear()
            # Only trusted fixture gate code may run before readback.
            until = min(end, mono()+1200)
            observed = None
            while mono() < until:
                try:
                    v = show(r)
                    if v["ActiveState"] == "active" and int(v["MainPID"]) > 0:
                        observed = v
                        break
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
                time.sleep(0.01)
            require(observed is not None)
            require(observed["ControlGroup"] == "/llmdfixture.slice/"+unit(r))
            require(re.fullmatch(r"[0-9a-f]{32}", observed["InvocationID"]))
            finite_limits(CG / unit(r), r)
            require(populated(CG))
            r["invocation"] = observed["InvocationID"]
            self.save()
            for fd in parent_fds:
                os.set_blocking(fd, False)
            require(mono() < end and wall() < r["deadline"])
            # Gate write is one-shot even if delivery or later IPC is ambiguous.
            require(os.write(parent_fds[0], b"G") == 1)
            self.io[r["generation"]] = parent_fds
            parent_fds = []
            return "A", "", []
        finally:
            for fd in child_fds + parent_fds:
                os.close(fd)

    def stop(self, r):
        if r["stopped"]:
            return "A", "", []
        require(self.same_scope(r))
        self.fresh.discard(r["generation"])
        r["sealed"] = True
        self.save()
        self.close_io(r)
        if r["attempted"]:
            # Kill the exclusive slice, never a PID/process group. A pending
            # launch cannot be certified stopped unless the unit is observed.
            (CG / "cgroup.kill").write_text("1")
        return "A", "", []

    def state(self, r):
        if r["stopped"] or r["empty"]:
            return "E", "", []
        if not self.same_scope(r):
            return "U", "", []
        if populated(CG):
            return "R", "", []
        if not r["attempted"] and r["sealed"]:
            return "E", "", []
        if r["attempted"] and r["invocation"]:
            v = show(r)
            if reap_proof(v, r["invocation"]):
                code, status = int(v["ExecMainCode"]), int(v["ExecMainStatus"])
                if (code == 1 and 0 <= status <= 255) or (code in (2, 3) and 1 <= status <= 64):
                    r.update(empty=True, sealed=True, exit_tag="C" if code == 1 else "K", exit_value=str(status))
                    self.save()
                    return "E", "", []
        return "U", "", []

    def cleanup(self, r):
        if r["stopped"]:
            return "S", "", []
        require(self.same_scope(r) and self.state(r)[0] == "E")
        self.close_io(r)
        if r["attempted"]:
            command([SYSTEMCTL, "stop", unit(r)])
            command([SYSTEMCTL, "stop", timer(r)+".timer"])
        require(not populated(CG))
        child = self.children.get(r["generation"])
        if child is not None:
            child.wait(timeout=1)
            self.children.pop(r["generation"])
        r.update(stopped=True, sealed=True)
        self.save()
        return "S", "", []

    def dispatch(self, parts):
        if parts[0] == "PREPARE":
            return self.prepare(parts)
        require(len(parts) >= 2 and GEN.fullmatch(parts[1]))
        r = self.records.get(parts[1])
        require(r is not None)
        op = parts[0]
        if op == "RECOVER":
            require(len(parts) == 6)
            job = r["job"]
            require(parts[2:] == [job["request"]["agent_id"], job["request"]["job_id"],
                                  job["lease"]["lease_id"], str(job["lease"]["fencing_token"])])
            self.stop(r)
            return self.cleanup(r)
        if op == "START":
            require(len(parts) == 3)
            return self.start(r, integer(parts[2], 1, 300000))
        require(len(parts) == 2)
        if op == "STATE":
            return self.state(r)
        if op == "STOP":
            return self.stop(r)
        if op == "CLEANUP":
            return self.cleanup(r)
        if op == "EXIT":
            return r["exit_tag"], r["exit_value"], []
        if op == "IO":
            require(not r["sealed"] and not r["io_taken"] and self.same_scope(r)
                    and mono() < r["end"] and wall() < r["deadline"])
            fds = self.io.pop(r["generation"], [])
            if len(fds) != (1 if r["profile"] == "tty" else 3):
                for fd in fds:
                    os.close(fd)
                raise ValueError("descriptor count")
            r["io_taken"] = True
            try:
                self.save()
            except BaseException:
                for fd in fds:
                    os.close(fd)
                raise
            return ("T" if r["profile"] == "tty" else "P"), "", fds
        raise ValueError("denied")

    def serve(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        path = RUN / "broker.sock"
        if path.exists():
            require(stat.S_ISSOCK(path.lstat().st_mode) and path.lstat().st_uid == 0)
            path.unlink()
        sock.bind(str(path))
        os.chown(path, 0, pwd.getpwnam("llmd-client").pw_gid)
        os.chmod(path, 0o660)
        sock.listen(4)
        while True:
            conn, _ = sock.accept()
            with conn:
                conn.settimeout(2)
                fds = []
                try:
                    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    require(uid == self.uid)
                    data = bytearray()
                    until = mono()+1000
                    eof = False
                    while len(data) <= 8192 and mono() < until:
                        chunk = conn.recv(8193-len(data))
                        if not chunk:
                            eof = True
                            break
                        data.extend(chunk)
                    require(eof and 0 < len(data) <= 8192 and data.endswith(b"\n") and data.count(b"\n") == 1)
                    parts = data[:-1].decode("ascii").split(" ")
                    require(all(parts))
                    tag, text, fds = self.dispatch(parts)
                    ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
                    require(conn.sendmsg([tag.encode()], ancillary) == 1)
                    conn.sendall(text.encode("ascii")+b"\n")
                except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError, subprocess.SubprocessError):
                    try:
                        conn.sendall(b"U\n")
                    except OSError:
                        pass
                finally:
                    for fd in fds:
                        os.close(fd)


if __name__ == "__main__":
    Broker().serve()
