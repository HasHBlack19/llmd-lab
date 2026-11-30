"""Fixture-only TLS adapter for D02; no OS execution or production ingress."""
import argparse
import ssl

from simulator import LoopbackServer, Simulator, synthetic_job, wall_time


class HttpsLoopbackServer(LoopbackServer):
    """Bind IPv4 loopback only; perform bounded handshake in the worker slot."""

    def __init__(self, simulator, certfile, keyfile, port=0):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(certfile, keyfile)
        super().__init__(simulator, port)

    def process_request_thread(self, request, client_address):
        # Parent has already acquired a slot. Transfer ownership only after
        # TLS negotiation, and release exactly once even if negotiation fails.
        try:
            wrapped = self.tls.wrap_socket(request, server_side=True)
        except (OSError, ValueError):
            self.shutdown_request(request)
            self.slots.release()
            return
        super().process_request_thread(wrapped, client_address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--seed", action="store_true")
    args = parser.parse_args()
    sim = Simulator()
    if args.seed:
        for kind in ("ping", "echo"):
            job = synthetic_job(kind, "device-a", wall_time() + 300000)
            if kind == "echo":
                job["operation"] = {"kind": "echo", "payload": {"text": "fixture"}}
            sim.enqueue(job)
    with HttpsLoopbackServer(sim, args.cert, args.key, args.port) as server:
        print(f"Fixture HTTPS at https://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
