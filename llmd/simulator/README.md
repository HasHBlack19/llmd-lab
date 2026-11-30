# D02 — LLMD synthetic HTTP simulator

Hosted component CI passed; integration review pending. Standalone Python 3.11+ standard library only; no third-party dependencies, lockfile, production auth, execution, DB or network calls to external hosts. Run from this directory:

```sh
python3 --version
python3 -m py_compile simulator.py test_simulator.py
python3 -m unittest -v
python3 simulator.py --port 8765 --seed
```

The server binds IPv4 127.0.0.1 only. --port 0 chooses an ephemeral port; --seed adds one synthetic ping per fixture agent with fresh IDs. Default lease is 30 seconds (--lease-ms). No job executes here: the harness or client supplies synthetic events and results. The server is plain HTTP, not TLS, and **must not be used outside isolated local tests**. D01 should use an explicitly test-only loopback transport or separately approved local TLS harness, never relax production HTTPS/TLS checks.

## Wire contract

POST /v1/agent/{heartbeat,claim,events,complete}, application/json, Content-Length required; transfer-encoded requests rejected. Max encoded body/response 65536 bytes; UTF-8 decoded output chunk 16384 bytes; echo 4096 bytes. Strict keys, duplicate JSON object keys rejected, exact v0.1, integer range capped at 2^53-1 for JS interoperability. Success: DeviceResponse with exact echoed request_id, agent_id, version and route-specific payload. Error: non-2xx JSON ProtocolError ({ "code": "..." }); error body deliberately not a DeviceResponse. No Ack(false): rejection is an error, accepted:true means accepted in this process only.

Test credentials:
- agent device-a: Authorization: Bearer llmd-test-a
- agent device-b: Authorization: Bearer llmd-test-b

Both values are intentionally public synthetic fixtures, not secrets. A valid credential for the wrong envelope agent is unauthorized. Job ownership mismatch is forbidden. No operator or enqueue HTTP endpoint. The in-process trusted harness may call Simulator.enqueue(Request dict), cancel(job_id) and snapshot(job_id). No real credentials, reverse proxy, external bind, remote execution, or production Site.

| HTTP | Error |
| --- | --- |
| 400 | invalid_request, unsupported_version |
| 401 | unauthorized |
| 403 | forbidden |
| 409 | conflict |
| 410 | expired |
| 413 | quota_exceeded |
| 503 | unavailable |
| 500 | internal (reserved) |

Unknown paths 404; unsupported methods use HTTP handler rejection. See golden.json for a complete deterministic heartbeat/claim/running/output/echo completion exchange (use injected clock and epoch in tests, not a wall-clock CLI replay).

## Queue rules / D01 and D08 handoff

- State, fault decisions, dedup and claims serialized under one mutex; only one active lease per device. Claim requires a prior accepting heartbeat and advertised capability; each claim is limited to one. Queue order is insertion order among eligible jobs. A heartbeat with accepting=false stops new claims, not active work. No heartbeat TTL in v0.1 candidate.
- Dedup key = (agent_id, request_id), shared across routes; compare canonical JSON of full envelope including deadline and route. Successful and semantic-error responses cached (except envelope/auth/deadline failures, pre-commit transient failure, and quota rejection before admission). Identical active claim replay returns identical lease; never allocate a second lease on replay. Empty claim replay remains empty; poll with a fresh ID. Expired or terminal cached nonempty claim returns expired/conflict rather than returning a lease that should not be used. Requests whose own deadline has expired are rejected even when cached. D01 must preserve the full request for retries.
- Fencing token increases globally within process; exact lease ID, token, expiry and agent must match. Server clock clamped nondecreasing; lease expiry exclusive and bounded by job deadline. On active expiry transition to unknown_outcome, never requeue. Unknown outcome quarantines that device's future claims in this instance. Queued deadline expiry becomes timed_out. No renewal, operator reconciliation or reassignment.
- Event seq strictly increases per job; output seq strictly increases per stream; gaps permitted, initial cursor may be zero. Exact already-accepted event/complete replay with a different request ID returns positive Ack, including after terminal state or lease expiry, as long as current request deadline and ownership/fence are valid. Changed replay conflicts. New events after terminal state are rejected. Running is the only state event; terminal transitions use completion; success requires running and matching result kind. Cancel-observed requires a cancellation request; it is not evidence of stop.
- Cancellation: queued jobs transition to cancelled; active jobs receive heartbeat advisory and only completion records terminal outcome. Terminal states immutable. Unknown outcome does not authorize fresh work.
- Ack confirms receipt/commit in memory, **not durable receipt or observed execution**. No dedup or queue durability across process restart; restart is a new empty synthetic scenario, with fresh random epoch in lease IDs. CLI seed uses fresh job IDs. Do not replay ambiguous work after restart; D03 local intent and D08 durable server storage are separate future components.

## Faults and bounds

`python3 simulator.py --seed --fault claim device-a claim-1 drop_after`

One-shot fault matching route, agent, request_id: drop_after discards HTTP response after recording result; unavailable_before returns 503 before admission without caching. Both operate under queue lock; repeat exact request to exercise dedup. Simulated disconnect/restart tests cannot establish real crash durability. In-process injected clock makes expiry deterministic. No request or credential logs.

Limits per process: 32 jobs, 512 request-cache entries, 128 stored events/job, 8 simultaneous handler threads, socket inactivity timeout 5 seconds. No cache eviction: exhaustion fails closed, restart requires a new synthetic scenario. Per-read timeout is not an absolute request deadline; stdlib HTTP parser, memory consumption, and slow local clients have not been hardened or benchmarked. This is a test harness only.

## Verification

Tests cover in-process concurrency and wire/fault semantics plus actual loopback HTTP test cases and golden echo replay. All 14 tests and Python compilation passed on Python 3.14.4 / GitHub-hosted Ubuntu 26.04.1 at commit 6d532ec304db1831b739f6bf339a2136b979d9dc ([job 141270507711](https://github.com/HasHBlack19/tools/actions/runs/46238737335/job/141270507711)). See ../development/D02/REPORT.md for evidence and remaining gates.
