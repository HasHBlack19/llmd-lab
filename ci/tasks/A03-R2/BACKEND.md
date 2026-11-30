# A03-R2-BACKEND — real TerminalOpen failure

Branch: fix/a03-r2-backend. Read ci/tasks/A03-R2/COMMON.md first.

Trace actual failure using observations.jsonl, journal.jsonl, client.log, final-units.txt, marker.json and other available evidence. Trace client -> real IPC -> session_broker.py -> session_systemd.py -> gate/systemd. Identify first broken invariant with evidence, not just the downstream UnknownOutcome. If exact cause cannot be established, implement precise safe diagnostic/test instrumentation and state what is still missing; do not make speculative functional changes.

Allowed edits: llmd/crates/llmd-process/**, llmd/crates/llmd-cli/**, ci/tasks/A03-R2/BACKEND-REPORT.md, one new .github/workflows/a03-r2-backend-check.yml restricted to your branch. No edits to verifier or audit files, common task, main, other agent branch. If issue lies outside these paths, report it rather than expanding scope.

Implement minimal evidence-backed fix, add regression for failed TerminalOpen path and verify unchanged fail-closed behavior for ambiguous outcomes, duplicate effects, expired leases, containment and watchdog. Prefer mock/unit tests on existing interfaces; no physical/real trial. Never convert UnknownOutcome to success or reset journal to hide failures. Deliver commit plus report; do not merge.
