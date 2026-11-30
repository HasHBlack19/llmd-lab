"""Explicit unprivileged fixed-fixture supervisor. Never production attestation.

The supervisor owns the actual child and PTY. No caller receives an inner FD.
The independent authority channel is a trusted inherited local capability;
only an authenticated transport adapter may hold it outside tests.
"""
import contextlib
import fcntl
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time
import tty

import session_broker as journal

MAX_PACKET = 140000
MAX_IO = 4096
MAX_BUFFER = 16384
MAX_OUTPUT = 4 * 1024 * 1024
FRESH_MS = 30000


class Fixture:
    def __init__(self, db, request, authority):
        journal.require(os.geteuid() != 0)
        self.db = db
        self.request = request
        self.authority = authority
        self.fields = None
        self.state = "NEW"
        self.seq = 0
        self.fresh = None
        self.handoff = False
        self.last = (journal.wall(), journal.mono())
        self.child = None
        self.master = None
        self.output = bytearray()
        self.total = 0
        # Never adopt old state, even if a previous child likely exited.
        journal.recover(db)

    def persist(self, state):
        journal.require(self.fields is not None)
        expected = "BOUND" if self.state == "ALLOCATED" else self.state
        with journal.transaction(self.db):
            cur = self.db.execute(
                "UPDATE records SET state=? WHERE session=? AND binding=? AND state=?",
                (state, self.fields[1], " ".join(self.fields), expected),
            )
            journal.require(cur.rowcount == 1)
        self.state = state

    def close_child(self):
        if self.master is not None:
            os.close(self.master)
            self.master = None
        self.output.clear()
        if self.child is not None:
            if self.child.poll() is None:
                self.child.kill()
            self.child.wait(timeout=1)
            self.child = None

    def stop(self):
        if self.state == "FIXTURE_STOPPED":
            return
        if self.state == "UNKNOWN":
            self.close_child()
            return
        if self.fields is None:
            self.state = "UNKNOWN"
            return
        # A failed durable latch must never skip physical cleanup.
        # No new effect is accepted even when the journal is unavailable.
        latched = False
        try:
            self.persist("STOPPING")
            latched = True
        except Exception:
            pass
        try:
            self.close_child()
            if latched:
                # Only fixed /usr/bin/cat was reaped, not a kernel scope.
                self.persist("FIXTURE_STOPPED")
                return
        except Exception:
            pass
        try:
            self.persist("UNKNOWN")
        except Exception:
            pass
        self.state = "UNKNOWN"

    def check_time(self):
        now = (journal.wall(), journal.mono())
        rollback = now[0] < self.last[0] or now[1] < self.last[1]
        self.last = now
        if self.state not in ("PREPARED", "ARMED", "ATTEMPTED", "RUNNING"):
            return
        expires, mono_end = map(int, self.fields[8:10])
        lease = journal.job(self.fields[-1])["lease"]["expires_at"]
        if (rollback or now[0] >= expires or now[1] >= mono_end
                or (not self.handoff and now[0] >= lease)
                or (self.state != "PREPARED"
                    and (self.fresh is None or now[1] - self.fresh >= FRESH_MS))
                or (self.child is not None and self.child.poll() is not None)):
            self.stop()

    def exact(self, fields):
        journal.require(self.fields is not None and fields == self.fields)

    def control(self, msg):
        # This socket is passed only to the trusted local authority producer.
        # No timestamps accepted; local receipt time is the freshness reference.
        journal.require(isinstance(msg, list) and len(msg) == 4)
        op, seq, fields, enabled = msg
        self.exact(fields)
        journal.require(type(seq) is int and self.seq < seq <= 9007199254740991)
        journal.require(type(enabled) is bool)
        self.seq = seq
        self.check_time()
        if op == "REVOKE" or not enabled:
            self.stop()
            return "REVOKED"
        journal.require(self.state in ("PREPARED", "ARMED", "RUNNING"))
        if op == "AUTH":
            self.fresh = journal.mono()
            return "AUTH"
        if op == "HANDOFF":
            journal.require(self.state == "RUNNING" and not self.handoff
                            and self.fresh is not None
                            and journal.mono() - self.fresh < FRESH_MS)
            self.handoff = True
            return "HANDOFF"
        raise ValueError("unknown control")

    def launch(self):
        journal.require(self.state == "ARMED" and self.fresh is not None)
        self.check_time()
        journal.require(self.state == "ARMED")
        self.persist("ATTEMPTED")
        master, slave = os.openpty()
        try:
            self.master = master
            tty.setraw(slave)
            p = journal.job(self.fields[-1])["request"]["operation"]["payload"]
            fcntl.ioctl(slave, 0x5414, struct.pack("HHHH", p["rows"], p["cols"], 0, 0))
            os.set_blocking(master, False)
            self.child = subprocess.Popen(
                ["/usr/bin/cat"], stdin=slave, stdout=slave, stderr=slave,
                close_fds=True, env={"PATH": "/usr/bin", "LANG": "C"},
                cwd="/", start_new_session=True,
            )
        finally:
            os.close(slave)
        self.check_time()
        journal.require(self.state == "ATTEMPTED" and self.child.poll() is None)
        self.persist("RUNNING")

    def dispatch(self, msg):
        journal.require(isinstance(msg, list) and len(msg) >= 2)
        op, fields, *args = msg
        if op == "ALLOC":
            journal.require(self.state == "NEW" and len(fields) == 2 and not args)
            reply = journal.dispatch(self.db, ["ALLOC", *fields])
            self.state = "ALLOCATED"
            return reply
        if op == "BIND":
            journal.require(self.state == "ALLOCATED" and not args)
            journal.dispatch(self.db, ["BIND", *fields])
            self.fields = fields
            self.persist("PREPARED")
            return "PREPARED"
        if op == "RECOVER":
            journal.require(not args)
            row = self.db.execute(
                "SELECT binding,state FROM records WHERE session=?", (fields[1],)
            ).fetchone()
            journal.require(row is not None and row[0] == " ".join(fields))
            # No kernel proof and no adoption. Even FIXTURE_STOPPED is not ABI evidence.
            return "UNKNOWN"
        self.exact(fields)
        self.check_time()
        if op == "OBSERVE" and not args:
            return self.state
        if op == "STOP" and not args:
            self.stop()
            return self.state
        if op == "ARM" and not args:
            journal.require(self.state == "PREPARED" and self.fresh is not None
                            and journal.mono() - self.fresh < FRESH_MS)
            self.persist("ARMED")
            return "ARMED"
        if op == "START" and not args:
            self.launch()
            return "RUNNING"
        journal.require(self.state == "RUNNING" and self.handoff)
        if op == "WRITE":
            journal.require(len(args) == 1 and isinstance(args[0], str)
                            and len(args[0]) <= MAX_IO * 2)
            raw = bytes.fromhex(args[0])
            journal.require(0 < len(raw) <= MAX_IO)
            if os.write(self.master, raw) != len(raw):
                self.stop()
                return "UNKNOWN"
            return "WRITTEN"
        if op == "READ":
            journal.require(not args)
            data = bytes(self.output[:MAX_IO])
            del self.output[:len(data)]
            return "DATA " + data.hex()
        if op == "RESIZE":
            journal.require(len(args) == 2 and all(type(x) is int and 1 <= x <= 500 for x in args))
            fcntl.ioctl(self.master, 0x5414, struct.pack("HHHH", *args, 0, 0))
            return "RESIZED"
        raise ValueError("unknown operation")

    def packet(self, channel):
        data, _, flags, _ = channel.recvmsg(MAX_PACKET)
        if not data:
            self.stop()
            return False
        journal.require(not flags & socket.MSG_TRUNC)
        try:
            msg = json.loads(data)
            reply = self.control(msg) if channel is self.authority else self.dispatch(msg)
        except (ValueError, TypeError, KeyError, IndexError, OSError,
                OverflowError, RecursionError, subprocess.SubprocessError, journal.sqlite3.Error):
            # Malformed/ambiguous input never grants authority. A repeated
            # control sequence is denied and does not refresh; fail closed.
            self.stop()
            reply = "UNKNOWN"
        channel.send(reply.encode("ascii"))
        return True

    def run(self):
        try:
            while True:
                self.check_time()
                channels = [self.authority, self.request]
                if self.master is not None:
                    channels.append(self.master)
                ready, _, _ = select.select(channels, [], [], 0.02)
                # Control before requests, then I/O. Recheck time before effects.
                for channel in channels:
                    if channel not in ready:
                        continue
                    self.check_time()
                    if channel in (self.authority, self.request):
                        if not self.packet(channel):
                            return
                    elif self.master == channel and self.state == "RUNNING":
                        try:
                            data = os.read(channel, MAX_IO)
                            self.total += len(data)
                            if not data or self.total > MAX_OUTPUT or len(self.output) + len(data) > MAX_BUFFER:
                                self.stop()
                            else:
                                self.output.extend(data)
                        except BlockingIOError:
                            pass
                        except OSError:
                            self.stop()
        finally:
            self.stop()
            self.close_child()


def main():
    journal.require(len(sys.argv) == 5 and sys.argv[1] == "explicit-fixture")
    # No public listener or configurable executable; inherited socketpairs only.
    lock = os.open(sys.argv[2], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with contextlib.closing(journal.open_db(sys.argv[2])) as db:
            with socket.socket(fileno=int(sys.argv[3])) as request, socket.socket(fileno=int(sys.argv[4])) as authority:
                for channel in (request, authority):
                    journal.require(channel.family == socket.AF_UNIX
                                    and channel.type == socket.SOCK_SEQPACKET)
                    channel.setblocking(False)
                Fixture(db, request, authority).run()
    finally:
        os.close(lock)


if __name__ == "__main__":
    main()
