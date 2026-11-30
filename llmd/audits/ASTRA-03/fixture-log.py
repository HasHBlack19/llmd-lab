"""Record committed completion receipts from the unchanged loopback fixture."""
import json
from pathlib import Path
import sys
import time

source = Path(sys.argv.pop(1))
sys.path.insert(0, str(source))
import session_tls_fixture as fixture


class ObservedFixture(fixture.SessionFixture):
    def handle(self, route, auth, raw):
        reply = super().handle(route, auth, raw)
        if route == "complete" and reply is not None and reply[0] == 200:
            request = json.loads(raw)
            key = request["agent_id"], request["request_id"]
            with self.lock:
                entry = self.receipts.get(key)
                if entry is not None and entry[1] == route and entry[2] == request:
                    print("COMMITTED " + json.dumps({
                        "wall_ns": time.time_ns(), "mono_ns": time.monotonic_ns(),
                        "request": request, "receipt": entry[4],
                    }), flush=True)
        return reply


fixture.SessionFixture = ObservedFixture
fixture.main()
