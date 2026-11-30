"""Read-only process, systemd and exact cgroup observations in the guest."""
import fcntl
import json
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import termios
import time
import os
from concurrent.futures import ThreadPoolExecutor

OUT = Path(sys.argv[1])
CLIENT = sys.argv[2]
SESSION_UID = int(sys.argv[3])
CG = Path("/sys/fs/cgroup/llmdsession.slice")
SCOPE = re.compile(r"llmdsession-([0-9a-f]{32})\.slice")
PROPS = ("LoadState ActiveState SubState ControlGroup InvocationID MainPID ExecMainPID "
         "ExecMainCode ExecMainStatus ExecMainExitTimestampMonotonic User Group "
         "RuntimeMaxUSec NoNewPrivileges ProtectControlGroups Delegate KillMode "
         "MemoryMax MemorySwapMax TasksMax CPUQuotaPerSecUSec Job DropInPaths "
         "FragmentPath Transient RemainAfterExit PrivateNetwork ProtectHome RestrictAddressFamilies InaccessiblePaths").split()
CG_FILES = ("cgroup.events", "cgroup.procs", "memory.max", "memory.swap.max",
            "pids.max", "cpu.max", "memory.peak", "pids.peak", "cpu.stat")
active = True


def stop(*_):
    global active
    active = False


def timestamp():
    return dict(wall_ns=time.time_ns(), mono_ns=time.monotonic_ns())


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def link(path):
    try:
        return os.readlink(path)
    except OSError:
        return None


def group(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        return dict(timestamp(), inode=os.fstat(fd).st_ino,
                    files={key: read(Path(f"/proc/self/fd/{fd}") / key) for key in CG_FILES})
    finally:
        os.close(fd)


def proc(pid):
    path = Path("/proc") / str(pid)
    stat = read(path / "stat")
    status = read(path / "status")
    if stat is None or status is None:
        return None
    fields = stat[stat.rfind(")") + 2:].split()
    result = dict(timestamp(), pid=pid, start=fields[19], tty_nr=int(fields[4]),
                  exe=link(path / "exe"), stdio=[link(path / "fd" / str(i)) for i in range(3)],
                  status=status, cgroup=read(path / "cgroup"), time_ns=link(path / "ns/time"))
    if result["exe"] in ("/usr/local/libexec/llmd-personal/gate", os.path.realpath("/bin/sh")):
        result["mounts"] = [line for line in (read(path / "mountinfo") or "").splitlines()
                            if line.split()[4] in ("/work", "/tmp", "/dev/shm")]
        result["quotas"] = {}
        for mount in ("work", "tmp", "dev/shm"):
            try:
                fs = os.statvfs(path / "root" / mount)
                result["quotas"][mount] = [fs.f_blocks * fs.f_frsize, fs.f_files]
            except OSError:
                pass
    if result["stdio"][0] and result["stdio"][0].startswith("/dev/pts/"):
        try:
            fd = os.open(path / "fd/0", os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
            try:
                result["winsize"] = struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, bytes(8)))[:2]
            finally:
                os.close(fd)
        except OSError:
            pass
    try:
        s = (path / "exe").stat()
        result["exe_stamp"] = [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
    except OSError:
        return None
    confirmed = read(path / "stat")
    if confirmed is None or confirmed[confirmed.rfind(")") + 2:].split()[19] != result["start"]:
        return None
    return result


def unit_names(scope):
    return [f"llmdsess-{scope}.service", f"llmdsesswatch-{scope}.timer",
            f"llmdsesswatch-{scope}.service", f"llmdsession-{scope}.slice"]


def units(scope):
    names = unit_names(scope)
    try:
        result = subprocess.run(["systemctl", "show", "--all", "--no-pager",
                                 *("-p" + key for key in PROPS), *names],
                                capture_output=True, text=True, timeout=.8)
        # systemctl may return nonzero for absent units and still emit their properties.
        blocks = result.stdout.strip().split("\n\n")
        data = [dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
                for block in blocks]
        if len(data) != len(names):
            return dict(error=result.stderr, returncode=result.returncode)
        return dict(zip(names, data))
    except subprocess.TimeoutExpired:
        return dict(error="systemctl show timeout")


def process_selected():
    result = []
    for path in Path("/proc").glob("[0-9]*"):
        exe = link(path / "exe")
        uid = next((line.split()[1] for line in (read(path / "status") or "").splitlines()
                    if line.startswith("Uid:")), None)
        launcher = exe == "/usr/bin/systemd-run" and any(
            arg.startswith("--unit=llmdsess-") for arg in (read(path / "cmdline") or "").split("\0"))
        if exe == CLIENT or uid == str(SESSION_UID) or launcher:
            obs = proc(int(path.name))
            if obs is not None:
                result.append(obs)
    return result


def one_scope(scope):
    path = CG / f"llmdsession-{scope}.slice"
    service = path / f"llmdsess-{scope}.service"
    before = group(path)
    child = group(service)
    processes = []
    # Include process identities in descendants, not just the unit main PID.
    if before is not None:
        for entry in path.rglob("cgroup.procs"):
            for pid in (read(entry) or "").split():
                item = proc(int(pid))
                if item is not None:
                    processes.append(item)
    try:
        latch_wall_ns = (Path("/var/lib/llmd-session") / f"stop-{scope}").stat().st_mtime_ns
    except FileNotFoundError:
        latch_wall_ns = None
    return dict(timestamp(), scope=scope, before=before, child=child, processes=processes,
                latch_wall_ns=latch_wall_ns,
                units=units(scope), after=group(path))


def emit(stream, record):
    print(json.dumps(dict(timestamp(), **record)), file=stream, flush=True)


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
known = set()
observed = set()
retired = set()
with (OUT / "observations.jsonl").open("x") as log, ThreadPoolExecutor(max_workers=2) as pool:
    emit(log, dict(baseline=group(CG), processes=process_selected()))
    (OUT / "observer-ready").touch(exist_ok=False)
    while active:
        discovered = {match[1] for node in CG.iterdir() if (match := SCOPE.fullmatch(node.name))}
        for scope in sorted(known - discovered - retired):
            emit(log, dict(retired=scope, units=units(scope)))
            retired.add(scope)
        known |= discovered
        for sample in pool.map(one_scope, sorted(discovered)):
            observed.update((p["pid"], p["start"]) for p in sample["processes"])
            emit(log, dict(sample=sample))
        if not discovered:
            time.sleep(.008)
        selected = process_selected()
        observed.update((p["pid"], p["start"]) for p in selected)
        emit(log, dict(processes=selected))
    survivors = [(pid, start) for pid, start in sorted(observed)
                 if (p := proc(pid)) is not None and p["start"] == start]
    emit(log, dict(surviving_processes=survivors, final=group(CG), processes=process_selected(),
                   units={scope: units(scope) for scope in sorted(known)}))
