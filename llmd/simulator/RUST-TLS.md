# G1 v0.1 Rust/Python HTTPS test

From llmd: cargo test --locked --offline -p llmd-transport --features fixture-tls --test local_https.
The integration test uses the actual promoted HttpsTransport and Python D02
HTTPS server. Each case spawns a private Python process, an ephemeral loopback
port and a temporary OpenSSL CA/leaf. Certificate validation is on, trust is
limited to the fixture CA, no external origin, no platform credentials. The
wrong-SAN fixture uses a DNS SAN instead of the required IP SAN. The child is
killed/reaped by RAII, and fixture directory removed. Readiness has a 45-second
deadline; individual OpenSSL calls have 20-second limits; no process executor.
The test-only harness supplies controlled clock and reply faults; result files
are observations of process-local state, not durable receipts. No production
wire, manifest or dependency changes. No v0.2 code until exact ABI promotion.
