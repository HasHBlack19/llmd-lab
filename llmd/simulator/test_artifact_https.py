"""Real TLS/SQLite fixture regressions; no network outside 127.0.0.1."""
import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager

from artifact_https_fixture import (CHUNK, Client, FixtureServer, Ledger, Unknown,
                                    digest, wall_time)

DATA = b"\x89PNG\r\n\x1a\n\x00synthetic" + bytes(range(256)) * 65


def grant(data=DATA, suffix="1", expires=None):
    return {"grant_id": "grant-" + suffix, "actor_id": "actor", "agent_id": "agent",
            "job_id": "job", "lease": {"lease_id": "lease", "fencing_token": 1,
                                     "expires_at": expires or wall_time() + 60000},
            "artifact": {"artifact_id": "artifact-" + suffix, "size": len(data),
                         "sha256": digest(data), "media_type": "image/png"}}


def certificate(directory, name, san="IP:127.0.0.1"):
    cert, key = directory / (name + ".pem"), directory / (name + ".key")
    ca, ca_key = directory / (name + "-ca.pem"), directory / (name + "-ca.key")
    csr, ext = directory / (name + ".csr"), directory / (name + ".ext")
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\nsubjectAltName=" + san + "\n")
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(ca_key),
            "-out", str(ca))
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=fixture",
            "-keyout", str(key), "-out", str(csr))
    openssl("x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
            "-CAcreateserial", "-days", "1", "-extfile", str(ext), "-out", str(cert))
    return cert, key

@contextmanager
def running(db, grants, active, cert, key, drop=False, clock=wall_time, bad_receipt=False):
    # SQLite connection is created and used on the server thread only.
    ready = threading.Event()
    state = {}
    def run():
        try:
            ledger = Ledger(db, grants, active, clock)
            with FixtureServer(ledger, cert, key, drop, bad_receipt) as server:
                state["server"] = server
                ready.set()
                server.serve_forever(poll_interval=0.02)
            ledger.close()
        except BaseException as exc:
            state["error"] = exc
            ready.set()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    if not ready.wait(5) or "server" not in state:
        raise RuntimeError("fixture startup failed") from state.get("error")
    try:
        yield state["server"].server_port
    finally:
        state["server"].shutdown()
        thread.join(5)
        if thread.is_alive() or "error" in state:
            raise RuntimeError("fixture shutdown failed") from state.get("error")


class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.directory = pathlib.Path(cls.tmp.name)
        cls.cert, cls.key = certificate(cls.directory, "good")
        certificate(cls.directory, "other")
        cls.other = cls.directory / "other-ca.pem"
        cls.ca = cls.directory / "good-ca.pem"
        cls.wrong_san, cls.wrong_key = certificate(cls.directory, "wrong", "DNS:localhost")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.tmp_case = tempfile.TemporaryDirectory(dir=self.directory)
        self.addCleanup(self.tmp_case.cleanup)
        self.path = pathlib.Path(self.tmp_case.name)
        self.g = grant()
        self.active = {"transfer"}

    def server(self, grants=None, active=None, drop=False, wrong=False, clock=wall_time,
               bad_receipt=False):
        return running(self.path / "server.db", grants or {"transfer": self.g},
                       self.active if active is None else active,
                       self.wrong_san if wrong else self.cert,
                       self.wrong_key if wrong else self.key, drop, clock, bad_receipt)

    def client(self, port, name="client", ca=None):
        c = Client(port, ca or self.ca, self.path / (name + ".db"))
        self.addCleanup(c.close)
        return c

    def test_publish_and_lost_commit_reopen_historical_lookup(self):
        self.g["lease"]["expires_at"] = wall_time() + 4000
        with self.server(drop=True) as port:
            c = self.client(port)
            with self.assertRaises(Unknown):
                c.publish("transfer", self.g, DATA)
            with self.assertRaises(Unknown):
                c.publish("transfer", self.g, DATA)
            self.assertEqual(c.db.execute("SELECT state FROM attempts").fetchone()[0], "attempted")
            c.close()
        # New server process-equivalent connection, new client connection, no live write grant.
        with self.server(active=set(), clock=lambda: self.g["lease"]["expires_at"]) as port:
            reopened = self.client(port)
            expected = {"grant_id": self.g["grant_id"], "artifact": self.g["artifact"]}
            self.assertEqual(reopened.recover("transfer", self.g), expected)
            self.assertEqual(reopened.recover("transfer", self.g), expected)
            with self.assertRaises(Unknown):
                reopened.exchange("begin", "transfer", self.g, wall_time() + 5000)

    def test_partial_wrong_bytes_wrong_grant_and_duplicate(self):
        with self.server() as port:
            c = self.client(port)
            deadline = wall_time() + 10000
            for field, value in (("actor_id", "wrong"), ("agent_id", "wrong"),
                                 ("job_id", "wrong"), ("grant_id", "wrong")):
                bad = copy.deepcopy(self.g)
                bad[field] = value
                with self.assertRaises(Unknown):
                    c.exchange("begin", "transfer", bad, deadline)
            bad = copy.deepcopy(self.g)
            bad["lease"]["fencing_token"] = 2
            with self.assertRaises(Unknown):
                c.exchange("begin", "transfer", bad, deadline)
            c.exchange("begin", "transfer", self.g, deadline)
            with self.assertRaises(Unknown):
                c.exchange("commit", "transfer", self.g, deadline)
            with self.assertRaises(Unknown):
                c.exchange("chunk", "transfer", self.g, deadline, b"x", 1)
            first = DATA[:CHUNK]
            self.assertEqual(c.exchange("chunk", "transfer", self.g, deadline, first),
                             c.exchange("chunk", "transfer", self.g, deadline, first))
            with self.assertRaises(Unknown):
                c.exchange("chunk", "transfer", self.g, deadline, b"x" * CHUNK)
            c.exchange("chunk", "transfer", self.g, deadline, b"x" * (len(DATA) - CHUNK), CHUNK)
            with self.assertRaises(Unknown):
                c.exchange("commit", "transfer", self.g, deadline)
            self.assertEqual(c.exchange("lookup", "transfer", self.g, deadline), {"state": "unknown"})

    def test_wrong_ca_and_san_leave_attempted_missing_not_absent(self):
        with self.server() as port:
            c = self.client(port, "wrong-ca", self.other)
            with self.assertRaises(Unknown):
                c.publish("transfer", self.g, DATA)
            good = self.client(port, "wrong-ca")
            with self.assertRaises(Unknown):
                good.recover("transfer", self.g)
            with self.assertRaises(Unknown):
                good.publish("transfer", self.g, DATA)
        with self.server(wrong=True) as port:
            c = self.client(port, "wrong-san", self.directory / "wrong-ca.pem")
            with self.assertRaises(Unknown):
                c.publish("transfer", self.g, DATA)

    def test_mismatched_positive_receipt_stays_unknown_and_reconciles(self):
        with self.server(bad_receipt=True) as port:
            c = self.client(port)
            with self.assertRaises(Unknown):
                c.publish("transfer", self.g, DATA)
            self.assertEqual(c.db.execute("SELECT state FROM attempts").fetchone()[0], "attempted")
            c.close()
        with self.server(active=set()) as port:
            c = self.client(port)
            self.assertEqual(c.recover("transfer", self.g)["grant_id"], self.g["grant_id"])
            with self.assertRaises(Unknown):
                c.exchange("begin", "transfer", self.g, wall_time() + 5000)

    def test_count_quota_retained_across_restart(self):
        import sqlite3
        data = b""
        grants = {"t" + str(i): grant(data, "empty-" + str(i)) for i in range(32)}
        for g in grants.values():
            g["lease"] = copy.deepcopy(self.g["lease"])
        with self.server(grants, set(grants)) as port:
            c = self.client(port)
            for tid, g in grants.items():
                self.assertEqual(c.exchange("begin", tid, g, wall_time() + 5000),
                                 {"state": "staged", "offset": 0})
        # No silent eviction of even zero-length unresolved transfers.
        with self.server({"transfer": self.g}, {"transfer"}) as port:
            c = self.client(port, "fresh")
            with self.assertRaises(Unknown):
                c.exchange("begin", "transfer", self.g, wall_time() + 5000)
        with sqlite3.connect(self.path / "server.db") as db:
            self.assertEqual(db.execute("SELECT count(*) FROM transfers").fetchone()[0], 32)

    def test_concurrent_attempts_only_one_publisher(self):
        import sqlite3
        # Initialize before creating the competing worker connections.
        with self.server() as port:
            initial = self.client(port)
            initial.close()
            barrier = threading.Barrier(2)
            outcomes = []
            def worker():
                c = Client(port, self.ca, self.path / "client.db")
                try:
                    barrier.wait(5)
                    try:
                        outcomes.append(c.publish("transfer", self.g, DATA)["grant_id"])
                    except Unknown:
                        outcomes.append("unknown")
                finally:
                    c.close()
            threads = [threading.Thread(target=worker, daemon=True) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())
            self.assertCountEqual(outcomes, ["unknown", self.g["grant_id"]])
        with sqlite3.connect(self.path / "server.db") as db:
            self.assertEqual(db.execute("SELECT count(*) FROM transfers WHERE published=1").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM chunks").fetchone()[0], 2)

    def test_quota_stale_revoked_and_corruption(self):
        import sqlite3
        large = bytes(1048576)
        grants = {"t" + str(i): grant(large, "large-" + str(i)) for i in range(5)}
        grants["transfer"] = self.g
        grants["stale"] = grant(b"x", "stale", wall_time() - 1)
        # Multiple active artifacts share the exact current lease.
        for tid in grants:
            if tid != "stale":
                grants[tid]["lease"] = copy.deepcopy(self.g["lease"])
        grants["stale"]["job_id"] = "stale-job"
        with self.server(grants, set(grants), drop=False) as port:
            c = self.client(port)
            deadline = wall_time() + 10000
            with self.assertRaises(Unknown):
                c.exchange("begin", "stale", grants["stale"], deadline)
            c.publish("transfer", self.g, DATA)
            for i in range(3):
                c.exchange("begin", "t" + str(i), grants["t" + str(i)], deadline)
            with self.assertRaises(Unknown):
                c.exchange("begin", "t3", grants["t3"], deadline)
        with sqlite3.connect(self.path / "server.db") as db:
            db.execute("UPDATE transfers SET data=? WHERE tid='transfer'", (b"corrupt",))
        with self.server(grants, set()) as port:
            c = self.client(port, "second")
            with self.assertRaises(Unknown):
                c.exchange("lookup", "transfer", self.g, wall_time() + 5000)


def rust_fixture(directory, rooted=False, mode="lost"):
    """Fixed benign subprocess harness, terminated by the Rust test's RAII guard."""
    saved = directory / "rust-grant.json"
    reopening = saved.exists()
    if reopening:
        cert, key = directory / "rust.pem", directory / "rust.key"
        g = json.loads(saved.read_text())
    else:
        san = "DNS:localhost" if mode == "wrong-san" else "IP:127.0.0.1"
        cert, key = certificate(directory, "rust", san)
        if mode == "wrong-ca":
            certificate(directory, "other")
        g = grant(DATA if rooted else b"\x89PNG\x00fixture")
        saved.write_text(json.dumps(g))
    tid = g["grant_id"] if rooted else "rust-transfer"
    ledger = Ledger(directory / "rust.db", {tid: g},
                    set() if reopening else {tid})
    try:
        with FixtureServer(ledger, cert, key,
                           drop_commit=not reopening and mode == "lost",
                           bad_receipt=not reopening and mode == "bad-receipt") as server:
            rows, published = ledger.db.execute(
                "SELECT count(*),coalesce(sum(published),0) FROM transfers").fetchone()
            print(json.dumps({"port": server.server_port, "grant": g,
                              "rows": rows, "published": published}), flush=True)
            server.timeout = 0.2
            import time
            end = time.monotonic() + 30
            while time.monotonic() < end:
                server.handle_request()
    finally:
        ledger.close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--rust-fixture":
        rust_fixture(pathlib.Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] in (
            "--rooted-fixture", "--rooted-lost", "--rooted-bad-receipt",
            "--rooted-wrong-ca", "--rooted-wrong-san", "--rooted-cancel", "--rooted-modified"):
        mode = sys.argv[1][len("--rooted-"):]
        rust_fixture(pathlib.Path(sys.argv[2]), True, "lost" if mode == "fixture" else mode)
    else:
        unittest.main()
