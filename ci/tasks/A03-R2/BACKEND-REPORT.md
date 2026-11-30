# A03-R2 backend report

**Status: ROOT CAUSE NOT PROVEN — diagnostic regression only; NO-GO for a real trial.**

Scope: public llmd-lab, fix/a03-r2-backend, baseline 0af6fbaba32f8f0b2a442f1cd1df83d61de3d800; task branch parent c93d96fb36b64373af013e070fa93f2dd2512c6b. No private repository, main, source pin, historical manifest, verifier, real VM or self-hosted runner changed.

## Evidence

Directly read exact Actions artifact 15357108065 from run 46377862645 (ZIP containing guest-evidence.tar.gz); parsed selected regular files in memory without extracting/executing artifact contents. The marker identifies source c077ec6b459694ba7553d52d987543a6445b6ab4, not the public lab commit. See https://github.com/HasHBlack19/llmd-lab/actions/runs/46377862645/artifacts/15357108065.

* client.log: repeated Job(TerminalOpen), no rejection; last decision timestamp 1796025764559, then UnknownOutcome. client-exit=4. fixture.log is empty.
* journal.jsonl: guardian/broker started. Exact session slice created at 1796025764375528 us; watchdog timer started at 1796025764491662 us. No session service start or gate receipt in the saved journal.
* observations.jsonl: 324 records, including 153 scoped samples. First scoped sample at 1796025764387937076 ns shows empty bounded slice (memory.max=134217728, memory.swap.max=0, pids.max=16, cpu.max=50000 100000); timer subsequently active. Stop latch timestamp 1796025764601000000 ns. Sample at 1796025764619102370 ns has a loaded transient session service with MainPID=0, ExecMainPID=0, InvocationID empty, inactive/dead, RuntimeMaxUSec=29.711s, expected user and resource properties. Next sample at 1796025764630826237 ns shows service not-found. All scoped samples have no observed session process; sampled slice pids.peak maximum 0. These are observations, not a proof that nothing ran between samples.
* final-units.txt: exact slice and waiting watchdog timer remain. final-jobs.txt: only cloud-init jobs listed. Scope verdict reports unresolved sessions/jobs/claims and bytes not JSON serializable; the verifier defect is separate and not evidence of the broker root cause.
* The outer boot log has slice/timer creation and removal at shutdown, no saved error from the actual transient service start.

## Trace and first observable failure

CLI system route accepts the opening, sends exact BIND then AUTH and ARM through SessionIpc; broker parses and validates acceptance authority. Backend.bind creates and limits the unique slice; Backend.arm creates the independent timer. Backend.start commits attempted=1 and STARTING before opening the PTY and invoking systemd-run; it requires active service, positive MainPID, exact identity, process credentials/cgroup, limits and fresh authority before persisting release and writing G to the gate. The observed transient unit establishes that creation was submitted. The first unconfirmed invariant is positive active MainPID / exact invocation and subsequent gate release. A sampled inactive unit with zero PID is not a stop certificate. Neither durable attempted/released values nor exact broker exception are available in the saved artifact; no exact invocation or gate receipt is recorded. The failure could be systemd launch/setup, guardian cancellation, authority/clock check, or another exception followed by emergency stop. The existing IPC exception handler suppresses the original exception and sends UNKNOWN; start polling also suppresses observation errors, and cleanup can fail without recording its cause. The stop latch cannot attribute the initiator on its own.

No evidence-backed functional change is justified. Do not relax freshness, clocks, launch deadline, guard, containment, replay, unknown outcomes or reap requirements. Do not rerun the acceptance workflow merely to collect diagnostics without coordinator authorization.

## Change

* session_systemd.py: record fixed exception class + trusted module/line traceback locations, allowlisted IPC verb, and last sampled bounded unit state/PID category/poll error on start failure. Diagnostic output follows the existing emergency/cleanup action or attempt; raw exception text, request, wire, environment, PTY contents, stderr and credentials are never emitted. Diagnostic failures are swallowed without changing the result. Guardian records the stop predicate from the same snapshot, only when a latch was not already present. No gate write, retry, journal reset or success is introduced.
* test_session_systemd.py: deterministic mocked A03-R2 transient inactive service with MainPID=0, no invocation; verify attempted remains durable, no release or gate write, exact stop is attempted, latch/quarantine persist, no verified stop, retry rejected, and bounded diagnostic redacts canaries. Additional diagnostic write-failure test.
* Existing Python personal suite covers replay, expiration, containment checks, unknown invocation, guardian/clock and watchdog logic. Run this suite using one branch-only GitHub-hosted workflow; no VM, systemd service launch, broad Rust rebuild or private credentials. No Rust code was changed.
* CI link: https://github.com/HasHBlack19/llmd-lab/actions/workflows/a03-r2-backend-check.yml (branch fix/a03-r2-backend). Result must be taken from the actual run attached to the diagnostic commit, not assumed PASS.

## Remaining blocker and handoff

The exact failure condition remains unknown. The next separately authorized trial must preserve the new bounded diagnostic journal records for broker/guardian (including first start and cleanup errors), the durable scope-meta/state evidence and transient unit observations before cleanup; never collect raw PTY output or credentials. A failed launch remains UnknownOutcome and must not be retried. Coordinator owns integration/source pin and any future real test approval. No claim of functional fix or real acceptance is made.

## Verified hosted CI result

PASS: [run 46379786969](https://github.com/HasHBlack19/llmd-lab/actions/runs/46379786969), job 141715863223, exact tested commit `1d46db48e4922b85a65cbf6c588cc94e7c71e582`. Hosted job log confirms both new regressions passed and `Ran 87 tests in 13.380s` / `OK`. This report-only follow-up does not trigger the branch workflow; no implementation changes since the tested commit. The test result is mock/unit evidence only, not proof of a functional real-system fix or physical acceptance.
