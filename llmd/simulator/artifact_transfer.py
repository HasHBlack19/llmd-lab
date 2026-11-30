"""Durable fixture-only artifact transfer; no HTTP route or production identity."""
import hashlib
import json
import sqlite3
from artifact_v2 import Artifacts, ITEM, TOTAL, COUNT, validate_grant
from simulator import require, number


class Transfer:
    """A bounded, single-connection fixture. All bytes and receipt commit together."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=0.25, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA max_page_count=4096")
        self.db.execute("""CREATE TABLE IF NOT EXISTS published(
            grant_id TEXT PRIMARY KEY, scope TEXT UNIQUE NOT NULL,
            grant_json TEXT NOT NULL, bytes BLOB NOT NULL, receipt_json TEXT NOT NULL)""")

    def close(self):
        self.db.close()

    @staticmethod
    def canonical(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)

    def publish(self, grant, actor, agent, job, current_lease, chunks, now):
        # Read bounded synthetic chunks; no partial receipt/state on failure.
        data = bytearray()
        for index, chunk in enumerate(chunks):
            require(index < 1024 and type(chunk) is bytes and 0 < len(chunk) <= 16384,
                    "quota_exceeded")
            require(len(data) + len(chunk) <= ITEM, "quota_exceeded")
            data.extend(chunk)
        payload = bytes(data)
        receipt = Artifacts().put(grant, actor, agent, job, current_lease, payload, now)
        grant_json = self.canonical(grant)
        scope = self.canonical([actor, agent, job, current_lease["lease_id"],
                                current_lease["fencing_token"], grant["artifact"]["artifact_id"]])
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(
                "SELECT grant_id,scope,grant_json,bytes,receipt_json FROM published WHERE grant_id=? OR scope=?",
                (grant["grant_id"], scope)).fetchone()
            if row is not None:
                require(row[:4] == (grant["grant_id"], scope, grant_json, payload), "conflict")
                require(hashlib.sha256(row[3]).hexdigest() == grant["artifact"]["sha256"], "conflict")
                require(json.loads(row[4]) == receipt, "conflict")
            else:
                count, size = self.db.execute(
                    "SELECT count(*),coalesce(sum(length(bytes)),0) FROM published").fetchone()
                require(count < COUNT and size + len(payload) <= TOTAL, "quota_exceeded")
                self.db.execute("INSERT INTO published VALUES(?,?,?,?,?)",
                                (grant["grant_id"], scope, grant_json, payload, self.canonical(receipt)))
            self.db.execute("COMMIT")
            return receipt
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def lookup(self, grant, actor, agent, job, current_lease, now):
        """Fixture receipt read; historical scope must be independently authenticated."""
        number(now)
        validate_grant(grant, actor, agent, job, current_lease)
        row = self.db.execute("SELECT grant_json,bytes,receipt_json FROM published WHERE grant_id=?",
                              (grant["grant_id"],)).fetchone()
        if row is None:
            return None
        require(row[0] == self.canonical(grant), "conflict")
        validate_grant(grant, actor, agent, job, current_lease, row[1])
        receipt = {"grant_id": grant["grant_id"], "artifact": grant["artifact"]}
        require(json.loads(row[2]) == receipt, "conflict")
        return receipt
