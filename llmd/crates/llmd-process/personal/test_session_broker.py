import contextlib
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


class BrokerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(pathlib.Path(self.tmp.name) / "journal.sqlite")
        self.db = b.open_db(self.path, initialize=True)
        self.addCleanup(self.db.close)
        now = b.wall()
        j = {"request": {"protocol_version": {"major": 0, "minor": 2},
                         "request_id": "req", "agent_id": "agent", "job_id": "job",
                         "deadline": now + 10000,
                         "operation": {"kind": "terminal_open", "payload": {
                             "profile_id": "personal-shell", "rows": 24, "cols": 80,
                             "ttl_ms": 5000}}},
             "lease": {"lease_id": "lease", "fencing_token": 1,
                       "expires_at": now + 9000}}
        self.wire = json.dumps(j, separators=(",", ":")).encode().hex()

    def binding(self):
        _, session, scope = b.dispatch(self.db, ["ALLOC", "actor", self.wire]).split()
        now, tick = b.wall(), b.mono()
        return ["actor", session, scope, "boot", "broker", "policy", str(now), str(tick),
                str(now + 5000), str(tick + 5000), self.wire]

    def state(self):
        return self.db.execute("SELECT state FROM records").fetchone()[0]

    def test_exact_binding_and_no_launch(self):
        fields = self.binding()
        self.assertEqual(b.dispatch(self.db, ["BIND", *fields]), "UNKNOWN")
        wrong = fields.copy()
        wrong[2] = "foreign"
        with self.assertRaises(ValueError):
            b.dispatch(self.db, ["STOP", *wrong])
        self.assertEqual(b.dispatch(self.db, ["ARM", *fields]), "UNKNOWN")
        self.assertEqual(b.dispatch(self.db, ["START", *fields]), "UNKNOWN")
        self.assertEqual(self.state(), "UNKNOWN")
        with self.assertRaises(ValueError):
            b.dispatch(self.db, ["ALLOC", "actor", self.wire])

    def test_independent_guardian_without_request_lane(self):
        fields = self.binding()
        b.dispatch(self.db, ["BIND", *fields])
        self.assertEqual(self.state(), "BOUND")
        proc = subprocess.Popen([sys.executable, "-B", "session_broker.py",
                                 "guardian", self.path], stdin=subprocess.DEVNULL)
        try:
            until = time.monotonic() + 3
            while self.state() != "UNKNOWN" and time.monotonic() < until:
                time.sleep(0.02)
            self.assertEqual(self.state(), "UNKNOWN")
        finally:
            proc.terminate()
            proc.wait(timeout=3)
        with contextlib.closing(b.open_db(self.path)) as db:
            b.recover(db)
            self.assertEqual(db.execute("SELECT state FROM records").fetchone()[0], "UNKNOWN")

    def test_peer_and_bounded_parser(self):
        left, right = socket.socketpair()
        with left, right:
            with self.assertRaises(ValueError):
                b.serve_connection(self.db, left, os.getuid() + 1)
            right.sendall(b"ALLOC actor " + self.wire.encode() + b"\n")
            right.shutdown(socket.SHUT_WR)
            b.serve_connection(self.db, left, os.getuid())
            self.assertTrue(right.recv(128).startswith(b"ALLOC "))
        left, right = socket.socketpair()
        with left, right:
            right.sendall(b"ALLOC\nEXTRA\n")
            right.shutdown(socket.SHUT_WR)
            with self.assertRaises(ValueError):
                b.serve_connection(self.db, left, os.getuid())


from test_session_fixture import RealFixtureTest  # noqa: E402


if __name__ == "__main__":
    unittest.main()
