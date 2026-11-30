# A03-R2-VERIFIER — SQLite evidence serialization

Branch: fix/a03-r2-verifier. Read ci/tasks/A03-R2/COMMON.md first.

Fix independent verification failure in llmd/audits/ASTRA-03/verify.py around sqlite-evidence.json (currently json.dumps(dict(summary, broker=data), indent=2)). Inspect actual SQLite field types and observed failure; handle binary fields with explicit deterministic lossless representation (e.g. tagged hex), preserve SQL values/types for all semantic comparisons. No default=str, silent omission, blanket exception suppression, or weakened checks. Audit other serialization sites and ensure failed/partial evidence stays NO-GO, but diagnostics remain available even when some checks fail. Keep output bounded and exclude secrets/keys. Preserve read-only journal access.

Allowed edits: llmd/audits/ASTRA-03/verify.py, new targeted tests under llmd/audits/ASTRA-03/, ci/tasks/A03-R2/VERIFIER-REPORT.md, one new .github/workflows/a03-r2-verifier-check.yml restricted to your branch. No edits to runtime, source.sha256, guest.sh, main, other agent branch or existing workflows.

Add tests for bytes/BLOB, nested structures, empty bytes, Unicode, malformed/partial records and regression of failure verdict (no false PASS); prove JSON is valid and binary data recoverable. If possible test actual saved evidence without claiming original trial succeeded. No VM or real trial. Deliver commit and report; do not merge.
