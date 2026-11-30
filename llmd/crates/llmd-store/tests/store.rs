use llmd_agent::{BoxFuture, Clock, DeliveryPayload, IntentDecision, JobStore, MAX_DELIVERY_BATCH};
use llmd_protocol::*;
use llmd_store::SqliteJobStore;
use rusqlite::{params, Connection};
use std::{
    future::Future,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier,
    },
    task::{Context, Poll, Wake, Waker},
};
use tempfile::TempDir;

struct Noop;
impl Wake for Noop {
    fn wake(self: Arc<Self>) {}
}

fn ready<T>(mut f: BoxFuture<'_, T>) -> Result<T> {
    let waker = Waker::from(Arc::new(Noop));
    match Future::poll(f.as_mut(), &mut Context::from_waker(&waker)) {
        Poll::Ready(r) => r,
        Poll::Pending => panic!("unexpected pending"),
    }
}

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Fixture {
    _dir: TempDir,
    path: PathBuf,
    clock: Arc<TestClock>,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.sqlite");
        Self {
            _dir: dir,
            path,
            clock: Arc::new(TestClock(AtomicU64::new(100))),
        }
    }
    fn open(&self) -> SqliteJobStore {
        SqliteJobStore::open(&self.path, AgentId::new("a").unwrap(), self.clock.clone()).unwrap()
    }
    fn advance(&self, now: u64) {
        self.clock.0.store(now, Ordering::SeqCst);
    }
    fn raw(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }
}

fn job(id: &str) -> LeasedJob {
    LeasedJob {
        request: Request {
            protocol_version: VERSION,
            request_id: RequestId::new(format!("r-{id}")).unwrap(),
            agent_id: AgentId::new("a").unwrap(),
            job_id: JobId::new(id).unwrap(),
            deadline: 300,
            operation: Operation::Ping,
        },
        lease: Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 7,
            expires_at: 200,
        },
    }
}
fn event(j: &LeasedJob, seq: u64, body: EventBody) -> JobEvent {
    JobEvent {
        job_id: j.request.job_id.clone(),
        lease: j.lease.clone(),
        seq,
        timestamp: 100,
        body,
    }
}
fn running(j: &LeasedJob) -> JobEvent {
    event(j, 0, EventBody::State(JobState::Running))
}
fn completion(j: &LeasedJob, body: CompletionBody) -> Completion {
    Completion {
        job_id: j.request.job_id.clone(),
        lease: j.lease.clone(),
        timestamp: 100,
        body,
    }
}
fn output(seq: u64, text: &str) -> EventBody {
    EventBody::Output(OutputChunk {
        seq,
        stream: Stream::Stdout,
        text: text.into(),
        truncated: false,
    })
}
fn error<T: std::fmt::Debug>(res: Result<T>, expected: ErrorCode) {
    assert_eq!(res.unwrap_err().code, expected);
}
fn start(s: &dyn JobStore, j: &LeasedJob) {
    assert_eq!(
        ready(s.record_intent(j.clone())).unwrap(),
        IntentDecision::IntentRecorded
    );
    ready(s.append_event(running(j))).unwrap();
}

#[test]
fn reopen_intent_never_grants_again() {
    let f = Fixture::new();
    let j = job("j");
    {
        let s = f.open();
        assert_eq!(
            ready(s.record_intent(j.clone())).unwrap(),
            IntentDecision::IntentRecorded
        );
    }
    let s = f.open();
    let recovered = ready(s.recover_incomplete()).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].job, j);
    assert_eq!(recovered[0].state, JobState::Leased);
    assert_eq!(
        ready(s.record_intent(j.clone())).unwrap(),
        IntentDecision::AlreadyRecorded
    );
    f.advance(200);
    assert_eq!(
        ready(s.record_intent(j.clone())).unwrap(),
        IntentDecision::UnknownOutcome
    );
    error(ready(s.record_intent(job("new"))), ErrorCode::Expired);
    ready(s.record_completion(completion(&j, CompletionBody::UnknownOutcome))).unwrap();
    assert!(ready(s.recover_incomplete()).unwrap().is_empty());
    assert_eq!(
        ready(s.record_intent(j)).unwrap(),
        IntentDecision::AlreadyCompleted(CompletionBody::UnknownOutcome)
    );
}

#[test]
fn duplicate_mismatched_intent_and_agent() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    assert_eq!(
        ready(s.record_intent(j.clone())).unwrap(),
        IntentDecision::IntentRecorded
    );
    let mut changed = j.clone();
    changed.request.operation = Operation::Echo {
        text: "other".into(),
    };
    error(ready(s.record_intent(changed)), ErrorCode::Conflict);
    let mut changed = j.clone();
    changed.lease.fencing_token += 1;
    error(ready(s.record_intent(changed)), ErrorCode::Conflict);
    error(ready(s.record_intent(job("other"))), ErrorCode::Conflict);
    let mut other = j;
    other.request.agent_id = AgentId::new("b").unwrap();
    error(ready(s.record_intent(other)), ErrorCode::Forbidden);
    let wrong_db = SqliteJobStore::open(&f.path, AgentId::new("b").unwrap(), f.clock.clone());
    assert_eq!(wrong_db.err().unwrap().code, ErrorCode::Forbidden);
}

#[test]
fn concurrent_intent_one_grant_across_connections() {
    let f = Fixture::new();
    let a = f.open();
    let b = f.open();
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = [a, b]
        .into_iter()
        .map(|s| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                ready(s.record_intent(job("j")))
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Ok(IntentDecision::IntentRecorded)))
            .count(),
        1
    );
    // Busy is safe, though under normal local contention both transactions finish.
    assert!(results.iter().all(|r| matches!(
        r,
        Ok(IntentDecision::IntentRecorded | IntentDecision::AlreadyRecorded)
    ) || r
        .as_ref()
        .err()
        .is_some_and(|e| e.code == ErrorCode::Unavailable)));
    assert_eq!(
        ready(f.open().record_intent(job("j"))).unwrap(),
        IntentDecision::AlreadyRecorded
    );
}

#[test]
fn fencing_and_expiry_use_trusted_clock() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    start(&s, &j);
    let mut stale = event(&j, 1, EventBody::CancelObserved);
    stale.lease.fencing_token -= 1;
    error(ready(s.append_event(stale)), ErrorCode::Conflict);
    let mut stale = completion(&j, CompletionBody::Failed(ErrorCode::Internal.into()));
    stale.lease.expires_at += 1;
    error(ready(s.record_completion(stale)), ErrorCode::Conflict);
    f.advance(200);
    error(
        ready(s.append_event(event(&j, 1, EventBody::CancelObserved))),
        ErrorCode::Expired,
    );
    error(
        ready(s.record_completion(completion(
            &j,
            CompletionBody::Succeeded(OperationResult::Pong),
        ))),
        ErrorCode::Expired,
    );
    // Exact committed replay is accepted even after expiry.
    ready(s.append_event(running(&j))).unwrap();
    ready(s.record_completion(completion(&j, CompletionBody::UnknownOutcome))).unwrap();
}

#[test]
fn duplicate_event_conflict_and_stream_order() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    start(&s, &j);
    let e = event(&j, 5, output(1, "one"));
    ready(s.append_event(e.clone())).unwrap();
    ready(s.append_event(e)).unwrap();
    error(
        ready(s.append_event(event(&j, 5, output(1, "different")))),
        ErrorCode::Conflict,
    );
    error(
        ready(s.append_event(event(&j, 4, EventBody::CancelObserved))),
        ErrorCode::Conflict,
    );
    error(
        ready(s.append_event(event(&j, 6, output(1, "again")))),
        ErrorCode::Conflict,
    );
    ready(s.append_event(event(&j, u64::MAX, output(u64::MAX, "last")))).unwrap();
    assert_eq!(ready(s.pending_delivery(32)).unwrap().len(), 3);
}

#[test]
fn transitions_and_terminal_immutability() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    ready(s.record_intent(j.clone())).unwrap();
    error(
        ready(s.append_event(event(&j, 0, output(0, "early")))),
        ErrorCode::Conflict,
    );
    let c = completion(&j, CompletionBody::Succeeded(OperationResult::Pong));
    error(ready(s.record_completion(c.clone())), ErrorCode::Conflict);
    ready(s.append_event(running(&j))).unwrap();
    error(
        ready(s.append_event(event(&j, 1, EventBody::State(JobState::Leased)))),
        ErrorCode::Conflict,
    );
    error(
        ready(s.append_event(event(&j, 1, EventBody::State(JobState::Succeeded)))),
        ErrorCode::Conflict,
    );
    error(
        ready(s.record_completion(completion(
            &j,
            CompletionBody::Succeeded(OperationResult::Echo { text: "x".into() }),
        ))),
        ErrorCode::Conflict,
    );
    ready(s.record_completion(c.clone())).unwrap();
    ready(s.record_completion(c)).unwrap();
    error(
        ready(s.record_completion(completion(&j, CompletionBody::Cancelled))),
        ErrorCode::Conflict,
    );
    error(
        ready(s.append_event(event(&j, 1, EventBody::CancelObserved))),
        ErrorCode::Conflict,
    );
    ready(s.append_event(running(&j))).unwrap();
    assert_eq!(
        ready(s.state(j.request.job_id.clone())).unwrap(),
        Some(JobState::Succeeded)
    );
    assert!(ready(s.recover_incomplete()).unwrap().is_empty());
    assert_eq!(ready(s.pending_delivery(32)).unwrap().len(), 2);
    assert_eq!(
        ready(s.record_intent(job("other"))).unwrap(),
        IntentDecision::IntentRecorded
    );
}

#[test]
fn reopen_outbox_lost_ack_order_and_limits() {
    let f = Fixture::new();
    let j = job("j");
    let original;
    {
        let s = f.open();
        start(&s, &j);
        ready(s.append_event(event(&j, 1, output(0, "result")))).unwrap();
        ready(s.record_completion(completion(
            &j,
            CompletionBody::Succeeded(OperationResult::Pong),
        )))
        .unwrap();
        original = ready(s.pending_delivery(32)).unwrap();
        assert_eq!(original.len(), 3);
        assert!(matches!(&original[0].payload, DeliveryPayload::Event(e) if e.seq == 0));
        assert!(matches!(&original[1].payload, DeliveryPayload::Event(e) if e.seq == 1));
        assert!(matches!(
            &original[2].payload,
            DeliveryPayload::Completion(_)
        ));
        // Remote response lost; no local ack.
    }
    {
        let s = f.open();
        assert_eq!(
            ready(s.pending_delivery(1)).unwrap(),
            original[..1].to_vec()
        );
        assert_eq!(ready(s.pending_delivery(32)).unwrap(), original);
        error(ready(s.pending_delivery(0)), ErrorCode::InvalidRequest);
        error(
            ready(s.pending_delivery(MAX_DELIVERY_BATCH + 1)),
            ErrorCode::InvalidRequest,
        );
        error(
            ready(s.acknowledge_delivery(RequestId::new("unknown").unwrap())),
            ErrorCode::Conflict,
        );
        ready(s.acknowledge_delivery(original[0].request_id.clone())).unwrap();
    }
    let s = f.open();
    ready(s.acknowledge_delivery(original[0].request_id.clone())).unwrap();
    assert_eq!(
        ready(s.pending_delivery(32)).unwrap(),
        original[1..].to_vec()
    );
    ready(s.acknowledge_delivery(original[1].request_id.clone())).unwrap();
    ready(s.acknowledge_delivery(original[2].request_id.clone())).unwrap();
    assert!(ready(s.pending_delivery(32)).unwrap().is_empty());
    ready(s.append_event(running(&j))).unwrap();
    assert!(ready(s.pending_delivery(32)).unwrap().is_empty());
}

#[test]
fn encoded_envelope_limit_rolls_back() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    start(&s, &j);
    error(
        ready(s.append_event(event(&j, 1, output(0, &"\0".repeat(MAX_OUTPUT_BYTES))))),
        ErrorCode::QuotaExceeded,
    );
    assert_eq!(ready(s.pending_delivery(32)).unwrap().len(), 1);
    ready(s.append_event(event(&j, 1, output(0, "ok")))).unwrap();
}

#[test]
fn outbox_insert_failure_rolls_back_state_and_completion() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    ready(s.record_intent(j.clone())).unwrap();
    let raw = f.raw();
    raw.execute_batch(
        "CREATE TRIGGER injected BEFORE INSERT ON deliveries
                       BEGIN SELECT RAISE(ABORT,'test failure'); END;",
    )
    .unwrap();
    error(ready(s.append_event(running(&j))), ErrorCode::Unavailable);
    assert_eq!(
        ready(s.state(j.request.job_id.clone())).unwrap(),
        Some(JobState::Leased)
    );
    assert!(ready(s.pending_delivery(32)).unwrap().is_empty());
    raw.execute_batch("DROP TRIGGER injected").unwrap();
    ready(s.append_event(running(&j))).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER injected BEFORE INSERT ON deliveries
                       BEGIN SELECT RAISE(ABORT,'test failure'); END;",
    )
    .unwrap();
    let c = completion(&j, CompletionBody::Succeeded(OperationResult::Pong));
    error(
        ready(s.record_completion(c.clone())),
        ErrorCode::Unavailable,
    );
    assert_eq!(
        ready(s.state(j.request.job_id.clone())).unwrap(),
        Some(JobState::Running)
    );
    assert_eq!(ready(s.pending_delivery(32)).unwrap().len(), 1);
    raw.execute_batch("DROP TRIGGER injected").unwrap();
    drop(s);
    let s = f.open();
    assert_eq!(ready(s.recover_incomplete()).unwrap().len(), 1);
    ready(s.record_completion(c)).unwrap();
    assert_eq!(ready(s.pending_delivery(32)).unwrap().len(), 2);
}

#[test]
fn recovery_multiple_active_fails_closed() {
    let f = Fixture::new();
    let s = f.open();
    ready(s.record_intent(job("j"))).unwrap();
    let raw = f.raw();
    raw.execute_batch("DROP INDEX one_active").unwrap();
    raw.execute(
        "INSERT INTO jobs(id,intent,state) VALUES('other',?1,1)",
        params![encode(&job("other")).unwrap()],
    )
    .unwrap();
    drop(s);
    let s = f.open();
    error(ready(s.recover_incomplete()), ErrorCode::Unavailable);
    error(ready(s.record_intent(job("j"))), ErrorCode::Unavailable);
    error(ready(s.record_intent(job("third"))), ErrorCode::Unavailable);
}

#[test]
fn corrupt_file_and_unknown_schema_refused() {
    let f = Fixture::new();
    std::fs::write(&f.path, b"not a sqlite database").unwrap();
    assert!(SqliteJobStore::open(&f.path, AgentId::new("a").unwrap(), f.clock.clone()).is_err());
    let f = Fixture::new();
    f.raw().execute_batch("PRAGMA user_version=99").unwrap();
    assert!(SqliteJobStore::open(&f.path, AgentId::new("a").unwrap(), f.clock.clone()).is_err());
}

#[test]
fn lock_contention_returns_error_not_grant() {
    let f = Fixture::new();
    let s = f.open();
    let raw = f.raw();
    raw.execute_batch("BEGIN IMMEDIATE").unwrap();
    error(ready(s.record_intent(job("j"))), ErrorCode::Unavailable);
    raw.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        ready(s.record_intent(job("j"))).unwrap(),
        IntentDecision::IntentRecorded
    );
}

#[test]
fn batch_cap_and_ack_order_across_jobs() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    start(&s, &j);
    for seq in 1..40 {
        ready(s.append_event(event(&j, seq, EventBody::CancelObserved))).unwrap();
    }
    ready(s.record_completion(completion(
        &j,
        CompletionBody::Succeeded(OperationResult::Pong),
    )))
    .unwrap();
    let k = job("k");
    start(&s, &k);
    let first = ready(s.pending_delivery(MAX_DELIVERY_BATCH)).unwrap();
    assert_eq!(first.len(), 32);
    for p in first {
        ready(s.acknowledge_delivery(p.request_id)).unwrap();
    }
    let rest = ready(s.pending_delivery(MAX_DELIVERY_BATCH)).unwrap();
    assert_eq!(rest.len(), 10);
    assert!(matches!(&rest[0].payload, DeliveryPayload::Event(e) if e.seq == 32));
    assert!(
        matches!(&rest[8].payload, DeliveryPayload::Completion(c) if c.job_id == j.request.job_id)
    );
    assert!(matches!(&rest[9].payload, DeliveryPayload::Event(e) if e.job_id == k.request.job_id));
}

#[test]
fn envelope_overhead_alone_can_reject_valid_event_bytes() {
    let f = Fixture::new();
    let s = f.open();
    let j = job("j");
    start(&s, &j);
    let empty = encode(&event(&j, 1, output(0, ""))).unwrap().len();
    let e = event(&j, 1, output(0, &"\0".repeat((MAX_JSON_BYTES - empty) / 6)));
    assert!(encode(&e).is_ok());
    error(ready(s.append_event(e)), ErrorCode::QuotaExceeded);
    assert_eq!(ready(s.pending_delivery(32)).unwrap().len(), 1);
}
