"""Independent one-shot systemd timer target; exact generation only."""
import json
import os
import pathlib
import re
import subprocess
import sys

CG = pathlib.Path("/sys/fs/cgroup/llmdpersonal.slice")
STATE = pathlib.Path("/var/lib/llmd-personal/records.json")

def main():
    if os.geteuid() != 0 or len(sys.argv) != 2 or not re.fullmatch(r"[a-f0-9]{32}", sys.argv[1]):
        return 1
    gen = sys.argv[1]
    unit = "llmdvm-" + gen + ".service"
    # Unit name is never reused. Even if the old record is retired while this
    # timer runs, a pinned old unit FD cannot affect the next generation.
    try:
        r = json.loads(STATE.read_text())[gen]
        if (r["generation"] != gen or r["stopped"] or not r["attempted"]
                or r["boot"] != pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                or r["inode"] != CG.stat().st_ino):
            return 1
        d = os.open(CG / unit, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=d)
            try:
                if os.write(fd, b"1") != 1:
                    raise OSError("short cgroup.kill")
            finally:
                os.close(fd)
        finally:
            os.close(d)
        return 0
    except (OSError, ValueError, KeyError, TypeError):
        # Cancel only this unique unit, including a queued start. Never infer
        # verified stop from this request; broker still needs positive proof.
        try:
            return subprocess.run(["/usr/bin/systemctl", "--no-block", "stop", unit],
                                  env={"PATH": "/usr/bin", "LANG": "C"}, stdin=subprocess.DEVNULL,
                                  timeout=2, check=False).returncode
        except (OSError, subprocess.SubprocessError):
            return 1

if __name__ == "__main__":
    sys.exit(main())
