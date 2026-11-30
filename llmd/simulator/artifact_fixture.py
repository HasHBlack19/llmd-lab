"""Provisional in-memory artifact receipt oracle, NOT an HTTP wire contract."""
import hashlib
import re
import threading

from simulator import identifier, number, require

CAP = 1024 * 1024
TOTAL_CAP = 4 * CAP
COUNT_CAP = 32


class ArtifactFixture:
    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.total = 0

    def put(self, *, grant, agent, job, artifact, data, size, digest, now):
        # Grant is provided by trusted fixture harness, never by device JSON.
        for value in (agent, job, artifact):
            identifier(value)
        number(now)
        number(size)
        require(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest))
        require(grant["action"] == "write" and
                (agent, job, artifact) == grant["identity"], "forbidden")
        number(grant["expires_at"])
        number(grant["max_bytes"], CAP)
        require(now < grant["expires_at"], "expired")
        require(size <= grant["max_bytes"], "quota_exceeded")
        require(type(data) is bytes)
        require(len(data) <= grant["max_bytes"], "quota_exceeded")
        require(len(data) == size and hashlib.sha256(data).hexdigest() == digest,
                "conflict")
        identity = (agent, job, artifact)
        with self.lock:
            if identity in self.objects:
                require(self.objects[identity] == data, "conflict")
            else:
                require(len(self.objects) < COUNT_CAP and self.total + size <= TOTAL_CAP,
                        "quota_exceeded")
                self.objects[identity] = data
                self.total += size
            return {"size": size, "sha256": digest}
