"""Fixture-only binary publication oracle for exact v2 ArtifactGrant/Receipt."""
import copy
import hashlib
import re
import threading
from simulator import require, shape, identifier, number
from simulator_v2 import lease

ITEM = 1048576
TOTAL = 4194304
COUNT = 32


def validate_grant(grant, actor, agent, job, historical_lease, data=None):
    shape(grant, "grant_id", "actor_id", "agent_id", "job_id", "lease", "artifact")
    for k in ("grant_id", "actor_id", "agent_id", "job_id"):
        identifier(grant[k])
    lease(grant["lease"])
    require((actor, agent, job, historical_lease) ==
            (grant["actor_id"], grant["agent_id"], grant["job_id"], grant["lease"]), "forbidden")
    a = grant["artifact"]
    shape(a, "artifact_id", "size", "sha256", "media_type")
    identifier(a["artifact_id"])
    number(a["size"])
    require(a["size"] <= ITEM, "quota_exceeded")
    require(type(a["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", a["sha256"]))
    require(a["media_type"] in ("application/octet-stream", "image/png", "text/plain"))
    if data is not None:
        require(type(data) is bytes and len(data) <= ITEM, "quota_exceeded")
        require(len(data) == a["size"] and hashlib.sha256(data).hexdigest() == a["sha256"], "conflict")


class Artifacts:
    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.grants = {}
        self.total = 0

    def put(self, grant, actor, agent, job, current_lease, data, now):
        validate_grant(grant, actor, agent, job, current_lease, data)
        require(type(data) is bytes, "quota_exceeded")
        number(now)
        require(now < current_lease["expires_at"], "expired")
        a = grant["artifact"]
        key = (actor, agent, job, current_lease["lease_id"], current_lease["fencing_token"], a["artifact_id"])
        with self.lock:
            require(grant["grant_id"] not in self.grants or self.grants[grant["grant_id"]] == key,
                    "conflict")
            old = self.objects.get(key)
            if old is not None:
                require(old == (grant, data), "conflict")
            else:
                require(len(self.objects) < COUNT and self.total + len(data) <= TOTAL, "quota_exceeded")
                self.objects[key] = (copy.deepcopy(grant), data)
                self.grants[grant["grant_id"]] = key
                self.total += len(data)
            return {"grant_id": grant["grant_id"], "artifact": copy.deepcopy(a)}
