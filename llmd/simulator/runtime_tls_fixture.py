"""Fixed, bounded, memory-only synthetic runtime oracle. Never execute jobs."""
import argparse
import json
import time
from pathlib import Path
from threading import Lock

from https_v2 import HttpsV2Server
from simulator_v2 import SimulatorV2, VERSION, strict_json
from simulator import wall_time
from tls_fixture import make_pki

ECHO = "fixture: Привет 🌍\n\x00\"\\"
MODES = ("normal", "lost-claim", "lost-complete", "missing-claim",
         "malformed", "expired-lease", "echo-first", "wrong-san")


class RuntimeFixture(SimulatorV2):
    def __init__(self, root, mode):
        super().__init__(lease_ms=100 if mode == "expired-lease" else 30000)
        self.root, self.mode = root, mode
        self.trace = []
        self.trace_lock = Lock()
        self.fault_used = False
        ops = [{"kind": "ping"}, {"kind": "echo", "payload": {"text": ECHO}},
               {"kind": "system.status"}]
        if mode == "echo-first":
            ops = ops[1:2]
        for i, op in enumerate(ops):
            self.enqueue("actor-a", dict(protocol_version=VERSION, request_id=f"job-req-{i}",
                         agent_id="device-a", job_id=f"job-{i}", deadline=wall_time()+120000,
                         operation=op))
        self.write_snapshot()

    def write_snapshot(self):
        # Test data only, never log credentials; exact synthetic request/receipt
        # comparison is the oracle. Atomic replacement, bounded by fixture caps.
        with self.lock:
            self.expire(self.now())
            doc = dict(trace=self.trace, jobs=list(self.jobs.values()),
                       receipts=[x[4] for x in self.receipts.values()])
        tmp = self.root / "oracle.tmp"
        tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.root / "oracle.json")

    def handle(self, route, auth, raw):
        with self.trace_lock:
            if len(self.trace) >= 64:
                return 503, b'{"code":"unavailable"}'
            req = strict_json(raw)
            self.trace.append(dict(route=route, request=req))
            fault = not self.fault_used and (
                (route == "claim" and self.mode in ("lost-claim", "missing-claim", "expired-lease"))
                or (route == "complete" and self.mode == "lost-complete")
                or (route == "heartbeat" and self.mode == "malformed"))
            if fault:
                self.fault_used = True
                if self.mode == "missing-claim":
                    self.write_snapshot()
                    return None  # before commit, client cannot infer this
                if self.mode in ("lost-claim", "lost-complete"):
                    self.faults[route, req["request_id"]] = "drop_after"
            result = super().handle(route, auth, raw)
            if fault and self.mode == "expired-lease":
                time.sleep(0.25)
            self.write_snapshot()
            if fault and self.mode == "malformed":
                return 200, b"{"
            return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("mode", choices=MODES)
    args = parser.parse_args()
    _, cert, key = make_pki(args.root, "DNS:wrong.invalid" if args.mode == "wrong-san"
                            else "IP:127.0.0.1")
    with HttpsV2Server(RuntimeFixture(args.root, args.mode), cert, key) as server:
        tmp = args.root / "ready.tmp"
        tmp.write_text(str(server.server_port), encoding="ascii")
        tmp.replace(args.root / "ready")
        server.serve_forever()


if __name__ == "__main__":
    main()
