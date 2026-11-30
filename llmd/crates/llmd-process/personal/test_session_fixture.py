"""Real unprivileged process/PTY fixture, invoked by existing Rust test."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import session_broker as b


@unittest.skipIf(os.geteuid() == 0, "ordinary unprivileged fixture only")
class RealFixtureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(pathlib.Path(self.tmp.name) / "fixture.sqlite")
        db = b.open_db(self.path, initialize=True)
        db.close()
        self.spawn()

    def spawn(self):
        self.req, req = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.auth, auth = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.req.settimeout(3)
        self.auth.settimeout(3)
        self.proc = subprocess.Popen(
            [sys.executable, "-B", "session_fixture.py", "explicit-fixture",
             self.path, str(req.fileno()), str(auth.fileno())],
            pass_fds=(req.fileno(), auth.fileno()),
            stdin=subprocess.DEVNULL,
        )
        req.close()
        auth.close()
        self.addCleanup(self.finish, self.proc, self.req, self.auth)

    @staticmethod
    def finish(proc, req, auth):
        req.close()
        auth.close()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)

    def call(self, op, *args, channel=None):
        channel = self.req if channel is None else channel
        channel.send(json.dumps([op, *args]).encode())
        return channel.recv(16384).decode()

    def prepare(self, ttl=3000, lease=8000):
        now = b.wall()
        job = {"request": {"protocol_version": {"major": 0, "minor": 2},
                           "request_id": "req", "agent_id": "agent", "job_id": "job",
                           "deadline": now + 10000,
                           "operation": {"kind": "terminal_open", "payload": {
                               "profile_id": "personal-shell", "rows": 24, "cols": 80,
                               "ttl_ms": ttl}}},
               "lease": {"lease_id": "lease", "fencing_token": 1,
                         "expires_at": now + lease}}
        wire = json.dumps(job, separators=(",", ":")).encode().hex()
        _, session, scope = self.call("ALLOC", ["actor", wire]).split()
        now, tick = b.wall(), b.mono()
        self.fields = ["actor", session, scope, "boot", "broker", "policy", str(now),
                       str(tick), str(now + ttl), str(tick + ttl), wire]
        self.assertEqual(self.call("BIND", self.fields), "PREPARED")
        self.assertEqual(self.call("AUTH", 1, self.fields, True, channel=self.auth), "AUTH")
        self.assertEqual(self.call("ARM", self.fields), "ARMED")

    def start(self, **kwargs):
        self.prepare(**kwargs)
        self.assertEqual(self.call("START", self.fields), "RUNNING")
        self.assertEqual(self.call("HANDOFF", 2, self.fields, True, channel=self.auth), "HANDOFF")

    def test_real_pty_and_stop(self):
        self.start()
        self.assertEqual(self.call("WRITE", self.fields, "006162ff"), "WRITTEN")
        output = ""
        until = time.monotonic() + 1
        while len(output) < 8 and time.monotonic() < until:
            reply = self.call("READ", self.fields)
            self.assertTrue(reply.startswith("DATA "))
            output += reply[5:]
            time.sleep(0.01)
        self.assertEqual(output, "006162ff")
        self.assertEqual(self.call("RESIZE", self.fields, 30, 100), "RESIZED")
        self.assertEqual(self.call("STOP", self.fields), "FIXTURE_STOPPED")
        self.assertEqual(self.call("WRITE", self.fields, "61"), "UNKNOWN")
        self.assertEqual(self.call("OBSERVE", self.fields), "FIXTURE_STOPPED")

    def test_expiry_without_requests_and_opening_lease_independence(self):
        self.start(ttl=1300, lease=700)
        time.sleep(0.8)
        self.assertEqual(self.call("OBSERVE", self.fields), "RUNNING")
        time.sleep(0.7)
        self.assertEqual(self.call("OBSERVE", self.fields), "FIXTURE_STOPPED")

    def test_duplicate_start_latches_stop(self):
        self.start()
        self.assertEqual(self.call("START", self.fields), "UNKNOWN")
        self.assertEqual(self.call("OBSERVE", self.fields), "FIXTURE_STOPPED")

    def test_revoke_and_wrong_binding(self):
        self.start()
        self.assertEqual(self.call("REVOKE", 3, self.fields, False, channel=self.auth), "REVOKED")
        self.assertEqual(self.call("OBSERVE", self.fields), "FIXTURE_STOPPED")
        other = self.fields.copy()
        other[2] = "foreign"
        self.assertEqual(self.call("STOP", other), "UNKNOWN")

    def test_replay_does_not_refresh(self):
        self.start()
        self.assertEqual(self.call("AUTH", 1, self.fields, True, channel=self.auth), "UNKNOWN")
        self.assertEqual(self.call("OBSERVE", self.fields), "FIXTURE_STOPPED")

    def test_disconnect_and_recovery(self):
        self.start()
        self.req.close()
        self.proc.wait(timeout=3)
        db = b.open_db(self.path)
        try:
            self.assertEqual(db.execute("SELECT state FROM records").fetchone()[0], "FIXTURE_STOPPED")
        finally:
            db.close()
        self.auth.close()
        self.spawn()
        self.assertEqual(self.call("RECOVER", self.fields), "UNKNOWN")

    def test_supervisor_crash_never_attests_stop(self):
        self.start()
        self.proc.kill()
        self.proc.wait(timeout=3)
        self.req.close()
        self.auth.close()
        self.spawn()
        self.assertEqual(self.call("RECOVER", self.fields), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
