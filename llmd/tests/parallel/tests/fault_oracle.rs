//! Test-only reference oracle. NOT a JobStore implementation and NOT durability evidence.
use llmd_protocol::*;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decision {
    New,
    Replay,
    Conflict,
    Unknown,
    Closed,
}

#[derive(Clone, Debug)]
struct Oracle {
    job: LeasedJob,
    state: JobState,
    events: BTreeMap<u64, JobEvent>,
    cursors: [u64; 2],
    starts: u32,
    completion: Option<Completion>,
}

impl Oracle {
    fn new(job: LeasedJob) -> Self {
        Self {
            job,
            state: JobState::Leased,
            events: BTreeMap::new(),
            cursors: [0, 0],
            starts: 0,
            completion: None,
        }
    }

    // Model an atomic intent + single simulated effect, not a real transaction.
    fn intent(&mut self, job: &LeasedJob, now: Timestamp) -> Decision {
        if job != &self.job {
            return Decision::Conflict;
        }
        if self.state == JobState::UnknownOutcome {
            return Decision::Unknown;
        }
        if self.starts != 0 {
            return Decision::Replay;
        }
        if self.state != JobState::Leased
            || job.lease.validate(now).is_err()
            || job.request.validate(now).is_err()
        {
            return Decision::Closed;
        }
        self.starts += 1;
        self.state = JobState::Running;
        Decision::New
    }

    fn event(&mut self, event: JobEvent) -> Decision {
        if event.job_id != self.job.request.job_id
            || event.lease != self.job.lease
            || event.validate_shape().is_err()
        {
            return Decision::Conflict;
        }
        if let Some(old) = self.events.get(&event.seq) {
            return if old == &event {
                Decision::Replay
            } else {
                Decision::Conflict
            };
        }
        if self.state != JobState::Running {
            return Decision::Closed;
        }
        // Oracle chooses a contiguous sequence starting at 1; v0.1 only
        // specifies monotonicity. D00 must agree before adapter assertions.
        if event.seq != self.events.len() as u64 + 1 {
            return Decision::Conflict;
        }
        match &event.body {
            EventBody::Output(chunk) => {
                let index = if chunk.stream == Stream::Stdout { 0 } else { 1 };
                if chunk.seq != self.cursors[index] + 1 {
                    return Decision::Conflict;
                }
                self.cursors[index] = chunk.seq;
            }
            EventBody::CancelObserved => {}
            EventBody::State(_) => return Decision::Conflict,
        }
        self.events.insert(event.seq, event);
        Decision::New
    }

    fn complete(&mut self, value: Completion) -> Decision {
        if value.job_id != self.job.request.job_id
            || value.lease != self.job.lease
            || value.validate_shape().is_err()
        {
            return Decision::Conflict;
        }
        if let Some(old) = &self.completion {
            return if old == &value {
                Decision::Replay
            } else {
                Decision::Conflict
            };
        }
        if self.state != JobState::Running {
            return Decision::Closed;
        }
        self.state = match &value.body {
            CompletionBody::Succeeded(_) => JobState::Succeeded,
            CompletionBody::Failed(_) => JobState::Failed,
            CompletionBody::Cancelled => JobState::Cancelled,
            CompletionBody::TimedOut => JobState::TimedOut,
            CompletionBody::UnknownOutcome => JobState::UnknownOutcome,
        };
        self.completion = Some(value);
        Decision::New
    }

    // Simulated restart from a snapshot. Deliberately no disk, no processes.
    fn recover(mut snapshot: Self) -> Self {
        if snapshot.starts != 0 && !snapshot.state.is_terminal() {
            snapshot.state = JobState::UnknownOutcome;
        }
        snapshot
    }
}

fn job() -> LeasedJob {
    LeasedJob {
        request: decode(include_bytes!("../../fixtures/echo-request.json")).unwrap(),
        lease: Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 7,
            expires_at: 150,
        },
    }
}

fn event(job: &LeasedJob, seq: u64, body: EventBody) -> JobEvent {
    JobEvent {
        job_id: job.request.job_id.clone(),
        lease: job.lease.clone(),
        seq,
        timestamp: 110,
        body,
    }
}

fn output(seq: u64, stream: Stream) -> EventBody {
    EventBody::Output(OutputChunk {
        seq,
        stream,
        text: "synthetic".into(),
        truncated: false,
    })
}

fn completion(job: &LeasedJob) -> Completion {
    Completion {
        job_id: job.request.job_id.clone(),
        lease: job.lease.clone(),
        timestamp: 120,
        body: CompletionBody::Succeeded(OperationResult::Echo {
            text: "fixture".into(),
        }),
    }
}

#[test]
fn duplicate_and_changed_intent_never_grant_second_start() {
    let job = job();
    let mut model = Oracle::new(job.clone());
    assert_eq!(model.intent(&job, 100), Decision::New);
    assert_eq!(model.intent(&job, 100), Decision::Replay);
    let mut altered = job.clone();
    altered.request.operation = Operation::Ping;
    assert_eq!(model.intent(&altered, 100), Decision::Conflict);
    altered = job.clone();
    altered.lease.fencing_token += 1;
    assert_eq!(model.intent(&altered, 100), Decision::Conflict);
    assert_eq!(model.starts, 1);
    let mut expired = Oracle::new(job.clone());
    assert_eq!(expired.intent(&job, 150), Decision::Closed);
    assert_eq!(expired.starts, 0);
}

#[test]
fn dropped_ack_reorder_and_conflicting_cursor() {
    let job = job();
    let mut model = Oracle::new(job.clone());
    assert_eq!(model.intent(&job, 100), Decision::New);
    let first = event(&job, 1, output(1, Stream::Stdout));
    let second = event(&job, 2, output(1, Stream::Stderr));
    assert_eq!(model.event(second.clone()), Decision::Conflict);
    assert_eq!(model.event(first.clone()), Decision::New);
    assert_eq!(model.event(first.clone()), Decision::Replay); // response lost
    let mut altered = first;
    altered.body = output(1, Stream::Stderr);
    assert_eq!(model.event(altered), Decision::Conflict);
    assert_eq!(
        model.event(event(&job, 2, output(1, Stream::Stdout))),
        Decision::Conflict
    );
    assert_eq!(model.event(second), Decision::New);
    let mut stale = event(&job, 3, output(2, Stream::Stdout));
    stale.lease.fencing_token -= 1;
    assert_eq!(model.event(stale), Decision::Conflict);
    assert_eq!(
        model.event(event(&job, 3, output(2, Stream::Stdout))),
        Decision::New
    );
    assert_eq!(model.cursors, [2, 1]);
}

#[test]
fn restart_and_unknown_outcome_do_not_reexecute() {
    let job = job();
    let mut model = Oracle::new(job.clone());
    assert_eq!(model.intent(&job, 100), Decision::New);
    let mut recovered = Oracle::recover(model.clone());
    assert_eq!(recovered.state, JobState::UnknownOutcome);
    assert_eq!(recovered.intent(&job, 151), Decision::Unknown);
    assert_eq!(recovered.starts, 1);
    // A late result requires reconciliation; this conservative model rejects it.
    assert_eq!(recovered.complete(completion(&job)), Decision::Closed);

    let result = completion(&job);
    assert_eq!(model.complete(result.clone()), Decision::New);
    let mut recovered = Oracle::recover(model);
    assert_eq!(recovered.complete(result.clone()), Decision::Replay);
    let mut changed = result;
    changed.body = CompletionBody::UnknownOutcome;
    assert_eq!(recovered.complete(changed), Decision::Conflict);
    assert_eq!(recovered.state, JobState::Succeeded);
    assert_eq!(recovered.intent(&job, 100), Decision::Replay);
    assert_eq!(recovered.starts, 1);
}

#[test]
fn cancel_observation_is_not_terminal_and_late_lease_is_not_proof_of_stop() {
    let job = job();
    let mut model = Oracle::new(job.clone());
    assert_eq!(model.intent(&job, 100), Decision::New);
    assert_eq!(
        model.event(event(&job, 1, EventBody::CancelObserved)),
        Decision::New
    );
    assert_eq!(model.state, JobState::Running);
    assert!(job.lease.validate(150).is_err());
    assert_eq!(model.state, JobState::Running);
    let mut recovered = Oracle::recover(model);
    assert_eq!(recovered.intent(&job, 150), Decision::Unknown);
}

// An explicit test-policy example, not a v0.1 artifact contract. D00/D05/D08
// must agree on limits and atomic commit, then run these cases on actual adapters.
fn accept_artifact(total: usize, chunk: usize, cap: usize) -> Option<usize> {
    total.checked_add(chunk).filter(|&next| next <= cap)
}

#[test]
fn artifact_budget_reference_boundaries() {
    const SYNTHETIC_CAP: usize = 1024;
    assert_eq!(accept_artifact(1023, 1, SYNTHETIC_CAP), Some(1024));
    assert_eq!(accept_artifact(1024, 1, SYNTHETIC_CAP), None);
    assert_eq!(accept_artifact(0, 1025, SYNTHETIC_CAP), None);
    assert_eq!(accept_artifact(usize::MAX, 1, SYNTHETIC_CAP), None);
}
