"""Targeted verifier checks; no VM, services, or terminal trial."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import verify


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.client = self.root / "client.sqlite"
        self.broker = self.root / "broker.sqlite"
        self.out = self.root / "out"
        self.out.mkdir()

    def journals(self, malformed=False):
        with sqlite3.connect(self.client) as db:
            db.executescript("""
                CREATE TABLE sessions(id TEXT, scope BLOB, state INTEGER, stop_proof INTEGER, quarantined INTEGER);
                CREATE TABLE jobs(id TEXT, terminal INTEGER);
                CREATE TABLE claims(id TEXT, status INTEGER, leased BLOB);
                CREATE TABLE outbox(id TEXT, ord INTEGER, receipt BLOB, quarantined INTEGER);
            """)
            db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", ("sid", b'\x00\xff', 0, 0, 0))
            db.execute("INSERT INTO jobs VALUES('open',0)")
            db.execute("INSERT INTO claims VALUES(?,?,?)", ("x", 1, b"{" if malformed else b'{"request":{"job_id":"open"}}'))
            db.execute("INSERT INTO outbox VALUES('x',1,NULL,0)")
        with sqlite3.connect(self.broker) as db:
            for table, cols in verify.BROKER_COLUMNS.items():
                db.execute(f"CREATE TABLE {table} ({cols})")
            db.execute("INSERT INTO records(session,scope,wire,binding,state) VALUES(?,?,?,?,?)",
                       ("sid", "a"*32, "00", b"", "UNKNOWN"))

    def failed_observations(self):
        (self.out / "client-exit").write_text("4\n")
        (self.out / "client.log").write_text("UnknownOutcome\n")
        (self.out / "observations.jsonl").write_text(
            '{"baseline":null,"processes":[]}\n{"final":null,"processes":[],"surviving_processes":[]}\n')
        (self.out / "marker.json").write_text("{}")
        (self.out / "fixture.log").write_text("")

    def test_nested_binary_and_unicode(self):
        value = {"x": [b"\x00\xff\x80", {"empty": b"", "unicode": "Привет µ", "none": None,
                                         "integer": 42, "string": "00ff80"}]}
        raw = verify.diagnostic_json(value)
        self.assertEqual(raw, verify.diagnostic_json(value))
        parsed = json.loads(raw)
        self.assertEqual(bytes.fromhex(parsed["x"][0]["$sqlite_blob_hex"]), value["x"][0])
        self.assertEqual(bytes.fromhex(parsed["x"][1]["empty"]["$sqlite_blob_hex"]), b"")
        self.assertEqual(parsed["x"][1]["unicode"], "Привет µ")
        self.assertEqual(parsed["x"][1]["integer"], 42)
        self.assertEqual(parsed["x"][1]["string"], "00ff80")
        self.assertIsNone(parsed["x"][1]["none"])
        self.assertEqual(value["x"][0], b"\x00\xff\x80")
        with self.assertRaises(TypeError):
            verify.diagnostic_json(object())
        with self.assertRaises(ValueError):
            verify.diagnostic_json(float("nan"))

    def test_failure_with_real_sqlite_blobs(self):
        self.journals()
        self.failed_observations()
        before = self.client.read_bytes(), self.broker.read_bytes()
        self.assertEqual(verify.main(self.out, self.broker, self.client), 1)
        self.assertEqual(before, (self.client.read_bytes(), self.broker.read_bytes()))
        evidence = json.loads((self.out / "sqlite-evidence.json").read_text())
        self.assertEqual(bytes.fromhex(evidence["client_sessions"][0]["scope"]["$sqlite_blob_hex"]), b"\x00\xff")
        self.assertEqual(bytes.fromhex(evidence["broker"]["records"][0]["binding"]["$sqlite_blob_hex"]), b"")
        self.assertEqual(evidence["claims"][0]["leased_decoded"]["request"]["job_id"], "open")
        verdict = (self.out / "scope-verdict.txt").read_text()
        self.assertTrue(verdict.startswith("NO-GO\n"))
        self.assertIn("nonzero client exit", verdict)
        self.assertIn("fixture completion sequence", verdict)
        self.assertIn("client sessions unresolved", verdict)
        self.assertNotIn("not JSON serializable", verdict)
        self.assertEqual(json.loads((self.out / "timeline.json").read_text()), [])

    def test_partial_and_malformed_evidence_still_diagnostic(self):
        self.journals(malformed=True)
        (self.out / "scope-verdict.txt").write_text("PASS: stale")
        (self.out / "timeline.json").write_text("[123]")
        self.assertEqual(verify.main(self.out, self.broker, self.client), 1)
        evidence = json.loads((self.out / "sqlite-evidence.json").read_text())
        self.assertTrue(evidence["incomplete"])
        self.assertEqual(evidence["claims"][0]["leased"]["$sqlite_blob_hex"], "7b")
        self.assertIn("records", evidence["broker"])
        self.assertEqual(json.loads((self.out / "timeline.json").read_text()), [])
        self.assertTrue((self.out / "scope-verdict.txt").read_text().startswith("NO-GO\n"))
        self.assertEqual(verify.main(self.out, self.root / "missing.sqlite", self.client), 1)
        self.assertFalse((self.root / "missing.sqlite").exists())
        self.assertTrue(json.loads((self.out / "sqlite-evidence.json").read_text())["incomplete"])

    def test_scope_identity_is_not_raw_text(self):
        scope = "a"*32
        opening = {"request":{"agent_id":"agent","job_id":"open"},
                   "lease":{"lease_id":"lease","fencing_token":1}}
        identity = {"agent_id":"agent","job_id":"open","lease_id":"lease",
                    "fencing_token":1,"generation":scope}
        session = {"id":"sid","scope":json.dumps(identity).encode()}
        self.assertTrue(verify.scope_matches(session,"sid",scope,opening))
        for key in identity:
            wrong = dict(identity, **{key:"wrong"})
            self.assertFalse(verify.scope_matches(dict(session,scope=json.dumps(wrong).encode()),"sid",scope,opening))
        self.assertFalse(verify.scope_matches(dict(session,scope=scope),"sid",scope,opening))
        self.assertFalse(verify.scope_matches(dict(session,scope=json.dumps(dict(identity,fencing_token=True)).encode()),"sid",scope,opening))
        with self.assertRaises(ValueError):
            verify.scope_matches(dict(session,scope=b"{"),"sid",scope,opening)

    def test_duplicate_and_nonfinite_json_rejected(self):
        for value in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.assertRaises(ValueError):
                verify.load_json(value)

    def test_output_limit_is_fail_closed(self):
        verify.errors.clear()
        path = self.out / "bounded.json"
        old = verify.MAX_EVIDENCE_BYTES
        try:
            verify.MAX_EVIDENCE_BYTES = 256
            verify.diagnostic(path, {"large": b"x"*512})
        finally:
            verify.MAX_EVIDENCE_BYTES = old
        self.assertTrue(verify.errors)
        self.assertTrue(json.loads(path.read_text())["incomplete"])


if __name__ == "__main__":
    unittest.main()
