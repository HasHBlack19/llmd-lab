"""Private subprocess harness for Rust v0.1 TLS integration tests."""
import argparse
import json
from pathlib import Path
import time

from https_simulator import HttpsLoopbackServer
from simulator import Simulator, encode, synthetic_job
from tls_fixture import make_pki

ECHO = "fixture: Привет 🌍\n\x00\"\\"
NOW = 1000
LEASE = 100


class Fixture(Simulator):
    def __init__(self, root):
        self.tick = NOW
        self.root = root
        super().__init__(clock=lambda: self.tick, lease_ms=LEASE, faults={
            ("claim", "device-a", "lost-claim"): "drop_after",
            ("complete", "device-a", "lost-complete"): "drop_after",
        })
        for kind in ("ping", "echo", "third"):
            job = synthetic_job(kind, "device-a", 10000)
            if kind == "echo":
                job["operation"] = {"kind": "echo", "payload": {"text": ECHO}}
            self.enqueue(job)

    def handle(self, route, auth, data):
        # These test-only request IDs trigger faults on the trusted harness.
        # No new HTTP routes or external effects; normal simulator auth still applies.
        result = super().handle(route, auth, data)
        if result is None or result[0] != 200:
            return result
        response = json.loads(result[1])
        rid = response["request_id"]
        if rid == "advance" and route == "heartbeat":
            with self.lock:
                self.tick = NOW + LEASE
                self.expire(self.tick)
        if route == "complete":
            request = json.loads(data)
            job_id = request["payload"]["job_id"]
            snapshot = self.snapshot(job_id)
            # Test observation only, not a durable receipt.
            target = self.root / (job_id + ".result")
            target.write_bytes(encode(snapshot["completion"]))
        if rid == "bad-correlation" and route == "claim":
            response["request_id"] = "wrong-id"
            return 200, encode(response)
        if rid == "slow-claim" and route == "claim":
            time.sleep(1.0)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--wrong-san", action="store_true")
    args = parser.parse_args()
    root = args.directory
    ca, cert, key = make_pki(root, "DNS:wrong.invalid" if args.wrong_san else "IP:127.0.0.1")
    with HttpsLoopbackServer(Fixture(root), cert, key) as server:
        tmp = root / "ready.tmp"
        tmp.write_text(str(server.server_port), encoding="ascii")
        tmp.replace(root / "ready")
        server.serve_forever()


if __name__ == "__main__":
    main()
