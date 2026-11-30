import hashlib
import tempfile
import unittest
from pathlib import Path
from artifact_transfer import Transfer


def grant(data):
    return {"grant_id": "grant", "actor_id": "actor", "agent_id": "agent", "job_id": "job",
            "lease": {"lease_id": "lease", "fencing_token": 1, "expires_at": 100},
            "artifact": {"artifact_id": "artifact", "size": len(data),
                         "sha256": hashlib.sha256(data).hexdigest(),
                         "media_type": "application/octet-stream"}}


class TransferTests(unittest.TestCase):
    def test_restart_and_exact_replay(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.db"
            g = grant(b"abc")
            t = Transfer(path)
            receipt = t.publish(g, "actor", "agent", "job", g["lease"], [b"a", b"bc"], 1)
            t.close()
            t = Transfer(path)
            self.assertEqual(t.lookup(g, "actor", "agent", "job", g["lease"], 2), receipt)
            self.assertEqual(t.lookup(g, "actor", "agent", "job", g["lease"], 1000), receipt)
            self.assertEqual(t.publish(g, "actor", "agent", "job", g["lease"], [b"abc"], 2), receipt)
            self.assertEqual(t.db.execute("SELECT count(*) FROM published").fetchone()[0], 1)
            t.close()

    def test_partial_corrupt_and_wrong_scope(self):
        with tempfile.TemporaryDirectory() as d:
            t = Transfer(Path(d) / "fixture.db")
            g = grant(b"abc")
            for chunks in ([b"a"], [b"xyz"]):
                with self.assertRaises(Exception):
                    t.publish(g, "actor", "agent", "job", g["lease"], chunks, 1)
            with self.assertRaises(Exception):
                t.publish(g, "wrong", "agent", "job", g["lease"], [b"abc"], 1)
            self.assertEqual(t.db.execute("SELECT count(*) FROM published").fetchone()[0], 0)
            t.publish(g, "actor", "agent", "job", g["lease"], [b"abc"], 1)
            t.db.execute("UPDATE published SET bytes=?", (b"xyz",))
            with self.assertRaises(Exception):
                t.lookup(g, "actor", "agent", "job", g["lease"], 2)
            t.close()

    def test_count_quota_and_partial_chunk_limit(self):
        with tempfile.TemporaryDirectory() as d:
            t = Transfer(Path(d) / "fixture.db")
            for i in range(32):
                g = grant(b"x")
                g["grant_id"] = f"grant-{i}"
                g["artifact"]["artifact_id"] = f"artifact-{i}"
                t.publish(g, "actor", "agent", "job", g["lease"], [b"x"], 1)
            g = grant(b"x")
            with self.assertRaises(Exception):
                t.publish(g, "actor", "agent", "job", g["lease"], [b"x"], 1)
            self.assertEqual(t.db.execute("SELECT count(*) FROM published").fetchone()[0], 32)
            t.close()
