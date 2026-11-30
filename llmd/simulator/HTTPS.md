# I02 fixture HTTPS (provisional)

Original D02 simulator.py, test_simulator.py, golden.json and README.md imported unchanged
from 07e8bfbb464290f49d7c19f3075df4aca4e1c2c3. HTTPS wrapper is an additive fixture adapter;
no changes to canonical wire or production auth. Requires Python 3.11+ and OpenSSL CLI
for tests only. Run `python3 -m unittest discover -v -p 'test_*.py'` from simulator.
Tests generate a temporary CA and an IP-SAN leaf, never commit keys or disable validation.
Server listens only on IPv4 loopback; certificate and hostname checks are client-side.
The Python reference client explicitly trusts that fixture CA. Rust D01 custom CA trust
configuration and real cross-language tests await I01/D00 promotion. To run manually:
`python3 https_simulator.py --cert /path/to/fixture-leaf.pem --key /path/to/fixture-leaf.key --seed`.
Do not expose HTTP or HTTPS simulator publicly. Per-socket timeout is not a total deadline.
All queue state, receipt history, fixture artifacts and quarantine are process-local.
Restart is not durable recovery; no process executor exists. Original D02 fault harness
is unchanged. ArtifactFixture is a synthetic grant-bound oracle, not an HTTP route.
