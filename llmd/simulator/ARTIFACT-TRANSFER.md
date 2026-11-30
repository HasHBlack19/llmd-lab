# D16 fixture transfer prototype

No production HTTP endpoint is authorized. Transfer is a local Python fixture with bounded
chunks and atomic SQLite publication. The Rust fixture sink is trusted local
dependency injection, not a transport or production credential provider.
A proposed future wire needs authenticated grant-scoped begin/chunk/commit
and read-only receipt lookup, stable transfer ID, exact grant, offset, length,
SHA-256 and authenticated actor/agent/job/lease/fence. Commit must atomically
bind immutable bytes and receipt; lookup must validate historical scope
independently of current lease expiration. A missing receipt cannot prove no
effect. No blind republish after an ambiguous commit.

Rooted Rust staging requires a dedicated private directory, one cooperating
owner, unprivileged UID, no symlinks/hardlinks/mount crossing, and trusted bounded
local I/O. It conservatively counts metadata against the 4 MiB data cap.
Staged, attempted and receipt records survive reopening. Partial files fail
closed and are retained; no automatic eviction, no overwrite. Retention cleanup
needs reviewed proof that no unresolved transfer or receipt can be lost; currently
quota exhaustion requires operator intervention, not unsafe reuse. Not a
power-loss proof or cross-language binary transport test.

## Separate HTTPS fixture v1 (D00 parallel-readiness approval)

The new artifact_https_fixture.py is independent of the v0.2 simulator.
Only 127.0.0.1, ephemeral port, explicit test CA with IP SAN, TLS >=1.2.
One fixed synthetic bearer authenticates only fixture actor 'actor' and agent 'agent'; the server's
trusted local transfer-ID -> exact ArtifactGrant allowlist independently binds
actor, agent, job, lease, fence, artifact metadata. Active IDs are provided
by the fixture operator; on revocation remove the ID from the active set.
Do not expose this synthetic bearer, allowlist or server as production auth.

POST /fixture-artifact/1/{begin,chunk,commit,lookup}; Content-Type
application/octet-stream, exactly one Content-Length, no transfer or content
encoding. Body: 4-byte unsigned big-endian metadata size (1..4096), strict
UTF-8 JSON metadata, then raw bytes only on chunk. Exact metadata:
request_id, deadline (epoch ms, fresh <=30s), transfer_id, grant (canonical
ArtifactGrant); chunk adds offset, length and lowercase sha256. Chunk grid
16 KiB except last; no holes; exact duplicate chunk only while staged.
Begin reserves entire item length and one slot in SQLite, no eviction.
Commit verifies entire bytes and atomically marks published plus receipt.
Receipt lookup is read-only regarding artifact state, checks exact original
trusted grant even when expired/revoked; missing or partial -> unknown.
Server persists clock high-water mark; writes fail on observed regression.
HTTP 200 only positive result: exact request_id, transfer_id, payload;
payload is {state:"staged",offset:N}, {state:"published",receipt:ArtifactReceipt}
or lookup {state:"unknown"}. All other outcomes are uncertain; no retry.

The Python Client is an isolated synchronous worker harness, not a scheduler
adapter: run on a dedicated worker thread/process, never an async scheduler
thread. It atomically inserts a durable attempted record before begin; no
second publisher can resend same transfer ID or reuse a grant/scope. Total
attempt cadence is bounded by both wall and monotonic clocks (per-socket read
timeouts assume the trusted loopback fixture, not adversarial slowloris). Reopen uses fresh lookup only,
and requires exact correlated receipt. No automatic resumption of partial
transfer or reset/eviction of attempts. Local input bytes are fixed and
bounded; existing Rust rooted staging remains unchanged. Separate Rust
integration test uses reqwest and exact canonical ArtifactGrant/Receipt
decoder to exercise binary TLS with Python, deliberately lose commit response,
kill/restart the server process and retrieve the exact persisted receipt. No new dependencies or frozen ABI
changes. Proposed D00 integration: bounded single worker receives only
locally staged immutable bytes and trusted grant, persists attempted before
network, returns receipt or explicit Unknown; async caller consumes result
without blocking. Actual Rust worker/journal integration still required.

Fixture SQLite path and local operator are trusted; logical durability is
not physical power-loss proof. No production credentials, dynamic grants,
R2, Site, VM, privileged runner or installation. No production route approval.
