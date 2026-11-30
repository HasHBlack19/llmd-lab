"""Private synthetic subprocess used by real Rust v2 integration tests."""
import argparse
import json
from pathlib import Path
from https_v2 import HttpsV2Server
from simulator_v2 import SimulatorV2, VERSION, encode

from tls_fixture import make_pki

ECHO = "fixture: Привет 🌍\n\x00\"\\"


class Fixture(SimulatorV2):
    def __init__(self):
        self.tick = 1000
        super().__init__(clock=lambda: self.tick, lease_ms=100)
        for kind in ("ping", "echo", "third"):
            op = {"kind": "echo", "payload": {"text": ECHO}} if kind == "echo" else {"kind": "ping"}
            self.enqueue("actor-a", dict(protocol_version=VERSION, request_id="job-" + kind,
                agent_id="device-a", job_id=kind, deadline=100000, operation=op))
        self.faults["renew", "lost-renew"] = "drop_after"

    def handle(self, route, auth, raw):
        # Deterministic fixture clock via authenticated, valid heartbeat IDs only.
        result = super().handle(route, auth, raw)
        if result is None or result[0] != 200:
            return result
        reply = json.loads(result[1])
        rid = reply["request_id"]
        if route == "heartbeat" and rid in ("advance", "expire"):
            with self.lock:
                self.tick = 1050 if rid == "advance" else 1150
                self.expire(self.tick)
        if rid == "malformed":
            return 200, b"{"
        if rid == "oversized":
            return 200, b" " * 65537
        if rid == "bad-correlation":
            reply["request_id"] = "wrong"
            return 200, encode(reply)
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--wrong-san", action="store_true")
    parser.add_argument("--expired", action="store_true")
    args = parser.parse_args()
    root = args.directory
    _, cert, key = make_pki(root, "DNS:wrong.invalid" if args.wrong_san else "IP:127.0.0.1",
                            expired=args.expired)
    with HttpsV2Server(Fixture(), cert, key) as server:
        tmp = root / "ready.tmp"
        tmp.write_text(str(server.server_port), encoding="ascii")
        tmp.replace(root / "ready")
        server.serve_forever()


if __name__ == "__main__":
    main()
