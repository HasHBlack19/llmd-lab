"""Single fixed FilesStat wire oracle; no file operation or session execution."""
import argparse
import copy
from pathlib import Path

from https_v2 import HttpsV2Server
from simulator import Rejected, require, shape, identifier, number
from simulator_v2 import (AUTH, VERSION, ACTIVE, MAX_RECEIPTS, SimulatorV2,
                          strict_json, envelope, lease, correlated_error,
                          receipt_for, response, budget)
from tls_fixture import make_pki

ROOT = "fixture-root"
PATH = "fixture.txt"
SIZE = 17


def fixed_operation():
    return {"kind": "files_stat", "payload": {"root": ROOT, "path": PATH}}


def fixed_result():
    return {"kind": "files_stat", "payload": {"path": PATH, "directory": False, "size": SIZE}}


def check_operation(op):
    require(op == fixed_operation(), "conflict")


class FiniteStatFixture(SimulatorV2):
    def __init__(self):
        self.tick = 1000
        super().__init__(clock=lambda: self.tick, lease_ms=100)
        req = dict(protocol_version=VERSION, request_id="stat-job-request",
                   agent_id="device-a", job_id="stat-job", deadline=100000,
                   operation=fixed_operation())
        self.jobs["stat-job"] = dict(request=req, actor="actor-a", state="queued",
                                    lease=None, history=[], events={}, last=0,
                                    streams={}, completion=None, cancel=False,
                                    reconciliations={})
        self.faults["claim", "lost-claim"] = "drop_after"

    def enqueue(self, actor, req):
        raise Rejected("forbidden")  # no arbitrary enqueue, even in-process

    def apply(self, route, actor, agent, p, now):
        if route == "claim":
            check_operation(self.jobs["stat-job"]["request"]["operation"])
        return super().apply(route, actor, agent, p, now)

    def handle(self, route, auth, raw):
        if route == "complete":
            return self.complete(auth, raw)
        result = super().handle(route, auth, raw)
        if route == "heartbeat" and auth == "Bearer llmd-test-a" and result and result[0] == 200:
            req = strict_json(raw)
            if req["request_id"] == "expire":
                with self.lock:
                    self.tick = max(self.tick, 1100)
                    self.expire(self.tick)
        return result

    def complete(self, auth, raw):
        # Separate narrow completion decoder; all shared DTO spellings unchanged.
        req = None
        try:
            req = strict_json(raw)
            identity = AUTH.get(auth)
            require(identity is not None, "unauthorized")
            actor, agent = identity
            envelope(req)
            require(agent == req["agent_id"], "unauthorized")
            p = req["payload"]
            shape(p, "job_id", "lease", "timestamp", "body")
            identifier(p["job_id"])
            lease(p["lease"])
            number(p["timestamp"])
            b = p["body"]
            shape(b, "status", "value")
            require(b["status"] == "succeeded")
            value = b["value"]
            # Serde's adjacently tagged unit variant has no payload.
            # A well-formed Pong is a conflicting result, not malformed JSON.
            if type(value) is dict and value.get("kind") == "pong":
                shape(value, "kind")
                raise Rejected("conflict")
            shape(value, "kind", "payload")
            require(value["kind"] == "files_stat", "conflict")
            entry = value["payload"]
            shape(entry, "path", "directory", "size")
            require(type(entry["path"]) is str and type(entry["directory"]) is bool)
            number(entry["size"])
            with self.lock:
                now = self.now()
                self.expire(now)
                key = (agent, req["request_id"])
                old = self.receipts.get(key)
                if old is not None:
                    owner, orig_route, orig, data, _ = old
                    require(owner == actor, "forbidden")
                    require(orig_route == "complete" and orig == req, "conflict")
                    return 200, data
                require(now < req["deadline"], "expired")
                require(len(self.receipts) < MAX_RECEIPTS, "quota_exceeded")
                j = self.jobs.get(p["job_id"])
                require(j is not None and j["actor"] == actor and
                        j["request"]["agent_id"] == agent, "forbidden")
                check_operation(j["request"]["operation"])
                require(j["lease"] == p["lease"], "conflict")
                require(now < p["lease"]["expires_at"], "expired")
                require(value == fixed_result(), "conflict")
                if j["completion"] is not None:
                    require(j["completion"] == p, "conflict")
                else:
                    require(j["state"] in ACTIVE and j["state"] == "running", "conflict")
                reply = response(req, {"accepted": True})
                rec = receipt_for("complete", req, reply)
                data = budget(req, reply, rec)
                j.update(state="succeeded", completion=copy.deepcopy(p))
                self.receipts[key] = (actor, "complete", copy.deepcopy(req), data, rec)
                if req["request_id"] == "lost-complete":
                    return None
                return 200, data
        except Rejected as exc:
            return correlated_error(req, exc.code)
        except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
            return correlated_error(req, "invalid_request")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory
    _, cert, key = make_pki(root, "IP:127.0.0.1")
    with HttpsV2Server(FiniteStatFixture(), cert, key) as server:
        tmp = root / "ready.tmp"
        tmp.write_text(str(server.server_port), encoding="ascii")
        tmp.replace(root / "ready")
        server.serve_forever()


if __name__ == "__main__":
    main()
