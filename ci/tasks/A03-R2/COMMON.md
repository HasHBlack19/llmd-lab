# Acceptance failure A03-R2 — common contract

Baseline: 0af6fbaba32f8f0b2a442f1cd1df83d61de3d800. Public lab only. GitHub connector, no Work/Codex. Separate branches, no merge or edits to main/private repo. No real VM launch, no terminal trial, no Site, no self-hosted runner. Do not weaken authorization, containment, watchdog, TTL, fencing, journaling, replay or evidence requirements.

Evidence:
- https://github.com/HasHBlack19/llmd-lab/actions/runs/46377862645 (failed real trial)
- https://github.com/HasHBlack19/llmd-lab/actions/runs/46377862645/artifacts/15357108065 (second-real-evidence.zip, contains guest-evidence.tar.gz)
- https://github.com/HasHBlack19/llmd-lab/actions/runs/46376821652 (CPU controller regression PASS)
- https://github.com/HasHBlack19/llmd-lab/actions/runs/46374784251 (Stage A PASS)
- https://github.com/HasHBlack19/llmd-lab/actions/runs/46373855080 (original release PASS)

Observed: Stage A, service startup, CPU controller and real TLS checks passed. Client reached TerminalOpen then exited 4 UnknownOutcome; zero fixture completion records, unresolved session/job/claim state. The verifier reported bytes not JSON serializable. Actual shell execution or exact broker failure not proven yet. Do not infer absence of side effects from missing receipts. QEMU exited normally, marker removed. Preserve evidence and distinguish proven facts, hypotheses and missing observations.

Read actual artifact if accessible. Connector artifact download yields a file reference, not automatically readable bytes. If necessary create a branch-scoped finite read-only GitHub-hosted workflow fetching that exact public artifact and extracting only allowlisted regular files with size/path checks, no execution of artifact contents; never print private keys, credentials or full raw logs. No rerun of acceptance workflow. Use existing tests or targeted branch-only hosted CI; at most one focused test CI per agent (combine evidence analysis in same workflow when possible). No broad rebuild. Report SHA, tests, CI links and remaining blockers. Do not update historical ASTRA source manifest, source pin or acceptance workflow; coordinator owns new integration and authorization.
