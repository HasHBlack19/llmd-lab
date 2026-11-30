use super::*;

#[derive(Default)]
struct Inert {
    output: VecDeque<u8>,
    writes: Vec<Vec<u8>>,
    partial: bool,
    unknown: bool,
    defer_confirmation: bool,
    eof: bool,
    size: Option<(u16, u16)>,
}

impl SessionIo for Inert {
    fn read(&mut self, destination: &mut [u8]) -> Result<ReadStatus> {
        if self.output.is_empty() {
            return Ok(if self.eof {
                ReadStatus::Eof
            } else {
                ReadStatus::Pending
            });
        }
        let n = destination.len().min(self.output.len());
        for byte in &mut destination[..n] {
            *byte = self.output.pop_front().unwrap();
        }
        Ok(ReadStatus::Bytes(n))
    }

    fn write_once(&mut self, bytes: &[u8]) -> Result<usize> {
        self.writes.push(bytes.to_vec());
        if self.unknown {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        Ok(if self.partial {
            bytes.len() - 1
        } else {
            bytes.len()
        })
    }

    fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        self.size = Some((rows, cols));
        Ok(())
    }

    // Explicit inert inner-effect double. Never delegates to raw methods.
    fn confirmed_effect<'a>(
        &'a mut self,
        permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        Box::pin(async move {
            if self.defer_confirmation {
                let mut first = true;
                std::future::poll_fn(|cx| {
                    if first {
                        first = false;
                        cx.waker().wake_by_ref();
                        std::task::Poll::Pending
                    } else {
                        std::task::Poll::Ready(())
                    }
                })
                .await;
            }
            if self.unknown {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            match &permit.job().request.operation {
                w::Operation::TerminalWrite {
                    session_id,
                    write_id,
                    data,
                } => {
                    let len = data.byte_len()? as u16;
                    Ok(w::OperationResult::TerminalWritten {
                        session_id: session_id.clone(),
                        write_id: write_id.clone(),
                        bytes: if self.partial { len - 1 } else { len },
                    })
                }
                w::Operation::TerminalRead { cursor, .. } => {
                    Ok(w::OperationResult::TerminalRead(w::TerminalRead {
                        cursor: *cursor,
                        next_cursor: *cursor + 2,
                        data: w::Data::Hex("f09f".into()),
                        eof: false,
                    }))
                }
                w::Operation::TerminalResize {
                    session_id,
                    rows,
                    cols,
                } => Ok(w::OperationResult::TerminalResized {
                    session_id: session_id.clone(),
                    rows: *rows,
                    cols: *cols,
                }),
                _ => Err(ErrorCode::Unavailable.into()),
            }
        })
    }
}

fn id(text: &str) -> RequestId {
    RequestId::new(text).unwrap()
}

fn write(data: w::Data) -> w::Operation {
    w::Operation::TerminalWrite {
        session_id: id("session"),
        write_id: id("write"),
        data,
    }
}

#[test]
fn raw_split_utf8_and_cursor_replay() {
    let mut io = Inert::default();
    let mut buffer = RawBuffer::default();
    io.output.extend([0xf0, 0x9f]);
    let first = buffer.read(&mut io, 0, 4).unwrap();
    assert_eq!(first.data, w::Data::Hex("f09f".into()));
    assert_eq!(first.next_cursor, 2);
    io.output.extend([0xa6, 0x80]);
    assert_eq!(buffer.read(&mut io, 0, 4).unwrap(), first);
    assert!(buffer.read(&mut io, 1, 4).is_err());
    let second = buffer.read(&mut io, 2, 4).unwrap();
    assert_eq!(second.data, w::Data::Hex("a680".into()));
    assert_eq!(second.next_cursor, 4);
    io.eof = true;
    assert!(buffer.read(&mut io, 4, 4).unwrap().eof);
}

#[test]
fn bounded_output_and_cursor_overflow() {
    let mut io = Inert::default();
    let mut buffer = RawBuffer::default();
    buffer.bytes.resize(MAX_OUTPUT, b'x');
    io.output.push_back(b'z');
    assert!(buffer.read(&mut io, 0, 3).is_err());
    let first = buffer.read(&mut io, 0, 4).unwrap();
    assert_eq!(buffer.bytes.len(), MAX_OUTPUT);
    assert_eq!(io.output.len(), 1);
    assert_eq!(buffer.read(&mut io, 0, 4).unwrap(), first);
    buffer.read(&mut io, 4, 4).unwrap();
    assert_eq!(buffer.bytes.len(), MAX_OUTPUT - 3);
    let mut overflow = RawBuffer {
        base: w::MAX_SAFE,
        ..RawBuffer::default()
    };
    io.output.push_back(1);
    assert_eq!(
        overflow.read(&mut io, w::MAX_SAFE, 4).unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
}

#[test]
fn fresh_write_never_repeats_even_across_encodings() {
    let mut state = IoState::default();
    let mut io = Inert::default();
    let op = write(w::Data::Utf8("ab".into()));
    assert!(matches!(
        state.effect(&mut io, &op).unwrap(),
        w::OperationResult::TerminalWritten { bytes: 2, .. }
    ));
    assert_eq!(
        state
            .effect(&mut io, &write(w::Data::Hex("6162".into())))
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    assert_eq!(
        state
            .effect(&mut io, &write(w::Data::Utf8("changed".into())))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(io.writes.len(), 1);
}

#[test]
fn partial_and_unknown_write_are_never_retried() {
    for unknown in [false, true] {
        let mut state = IoState::default();
        let mut io = Inert {
            partial: !unknown,
            unknown,
            ..Inert::default()
        };
        let op = write(w::Data::Utf8("ab".into()));
        for _ in 0..2 {
            assert_eq!(
                state.effect(&mut io, &op).unwrap_err().code,
                ErrorCode::UnknownOutcome
            );
        }
        assert_eq!(io.writes.len(), 1);
    }
}

#[test]
fn write_capacity_and_resize_bounds() {
    let mut state = IoState::default();
    let mut io = Inert::default();
    for i in 0..WRITE_LIMIT {
        state.attempted.insert(id(&format!("w{i}")), vec![1]);
    }
    assert_eq!(
        state
            .effect(&mut io, &write(w::Data::Utf8("a".into())))
            .unwrap_err()
            .code,
        ErrorCode::QuotaExceeded
    );
    assert!(io.writes.is_empty());
    for rows in [0, 501, 24] {
        let op = w::Operation::TerminalResize {
            session_id: id("session"),
            rows,
            cols: 80,
        };
        assert_eq!(state.effect(&mut io, &op).is_ok(), rows == 24);
    }
    assert_eq!(io.size, Some((24, 80)));
}

#[test]
fn confirmed_validation_rejects_partial_wrong_ids_and_duplicate_write() {
    let op = write(w::Data::Hex("6162".into()));
    let mut state = ConfirmedState::default();
    state.before(&op).unwrap();
    for (session, write_id, bytes) in [
        ("session", "write", 1),
        ("other", "write", 2),
        ("session", "other", 2),
    ] {
        let result = w::OperationResult::TerminalWritten {
            session_id: id(session),
            write_id: id(write_id),
            bytes,
        };
        assert!(state.confirm(&op, &result).is_err());
    }
    let result = w::OperationResult::TerminalWritten {
        session_id: id("session"),
        write_id: id("write"),
        bytes: 2,
    };
    state.confirm(&op, &result).unwrap();
    assert!(state.before(&op).is_err());
}

#[test]
fn confirmed_read_and_resize_require_exact_bounded_results() {
    let mut state = ConfirmedState::default();
    let op = w::Operation::TerminalRead {
        session_id: id("session"),
        cursor: 0,
        max_bytes: 4,
    };
    state.before(&op).unwrap();
    let read = w::TerminalRead {
        cursor: 0,
        next_cursor: 2,
        data: w::Data::Hex("f09f".into()),
        eof: false,
    };
    state
        .confirm(&op, &w::OperationResult::TerminalRead(read.clone()))
        .unwrap();
    let mut wrong = read.clone();
    wrong.next_cursor = 3;
    assert!(state
        .confirm(&op, &w::OperationResult::TerminalRead(wrong))
        .is_err());
    let mut wrong = read;
    wrong.data = w::Data::Hex("a680".into());
    assert!(state
        .confirm(&op, &w::OperationResult::TerminalRead(wrong))
        .is_err());
    let resize = w::Operation::TerminalResize {
        session_id: id("session"),
        rows: 24,
        cols: 80,
    };
    state.before(&resize).unwrap();
    assert!(state
        .confirm(
            &resize,
            &w::OperationResult::TerminalResized {
                session_id: id("session"),
                rows: 25,
                cols: 80,
            },
        )
        .is_err());
}

mod lifecycle {
    use super::*;
    use llmd_agent::{
        session::*,
        v2::{
            Admission, AuthorizedIntent, DurableStoreV2, IntentDecisionV2, LocalPolicyV2,
            PolicyGrant, RecoveryRecordV2,
        },
        BoxFuture, Clock,
    };
    use llmd_protocol::{AgentId, JobId, LeaseId};
    use llmd_security::{Cancellation, Control};
    use std::{
        future::Future,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
        task::{Context, Poll, Waker},
    };

    fn id(s: &str) -> RequestId {
        RequestId::new(s).unwrap()
    }

    fn job(name: &str, operation: w::Operation) -> w::LeasedJob {
        w::LeasedJob {
            request: w::Request {
                protocol_version: w::VERSION,
                request_id: id(name),
                agent_id: AgentId::new("agent").unwrap(),
                job_id: JobId::new(name).unwrap(),
                deadline: 200,
                operation,
            },
            lease: w::Lease {
                lease_id: LeaseId::new(name).unwrap(),
                fencing_token: 1,
                expires_at: 180,
            },
        }
    }

    fn binding() -> SessionBinding {
        let opening = job(
            "open",
            w::Operation::TerminalOpen {
                profile_id: id("ordinary"),
                rows: 24,
                cols: 80,
                ttl_ms: 300,
            },
        );
        SessionBinding {
            actor: id("actor"),
            session_id: id("session"),
            scope: w::ScopeIdentity {
                agent_id: opening.request.agent_id.clone(),
                job_id: opening.request.job_id.clone(),
                lease_id: opening.lease.lease_id.clone(),
                fencing_token: opening.lease.fencing_token,
                generation: id("scope"),
            },
            opening,
            boot: id("boot"),
            broker: id("broker"),
            policy_generation: id("policy"),
            issued_wall_ms: 100,
            issued_monotonic_ms: 20,
            lifetime: llmd_agent::session::SessionLifetime::Bounded(
                llmd_agent::session::SessionEnd {
                    wall_ms: 400,
                    monotonic_ms: 320,
                },
            ),
        }
    }

    fn observation() -> SessionObservation {
        SessionObservation {
            boot: id("boot"),
            broker: id("broker"),
            wall_ms: 100,
            monotonic_ms: 20,
            heartbeat_age_ms: Some(0),
            accepting: true,
            clock_certain: true,
        }
    }

    fn completion(b: &SessionBinding) -> w::DeviceRequest<w::Mutation> {
        w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: id("completion"),
            agent_id: b.opening.request.agent_id.clone(),
            deadline: 175,
            payload: w::Mutation::Complete(w::Completion {
                job_id: b.opening.request.job_id.clone(),
                lease: b.opening.lease.clone(),
                timestamp: 120,
                body: w::CompletionBody::Succeeded(b.opened_result()),
            }),
        }
    }

    fn ready<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("inert test must be synchronous"),
        }
    }

    struct TestClock;
    impl Clock for TestClock {
        fn now(&self) -> u64 {
            100
        }
    }

    struct Policy(AtomicBool);
    impl LocalPolicyV2 for Policy {
        fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
            Ok(PolicyGrant {
                actor: actor.clone(),
                job: job.clone(),
                expires_at: 180,
            })
        }
    }
    impl SessionPolicy for Policy {
        fn approve_open(&self, _: &AuthorizedIntent<'_>) -> Result<SessionPolicyApproval> {
            Ok(SessionPolicyApproval {
                generation: id("policy"),
                lifetime: llmd_agent::session::LifetimeApproval::Bounded { max_ttl_ms: 300 },
            })
        }

        fn current(&self, b: &SessionBinding) -> Result<()> {
            if self.0.load(Ordering::SeqCst) || b.policy_generation != id("policy") {
                return Err(ErrorCode::Forbidden.into());
            }
            Ok(())
        }
    }

    struct Environment;
    impl SessionEnvironment for Environment {
        fn observe(&self) -> Result<SessionObservation> {
            Ok(observation())
        }
    }

    struct JobStore;
    impl DurableStoreV2 for JobStore {
        fn recovery_ready(&self, _: &AgentId) -> BoxFuture<'_, bool> {
            Box::pin(async { Ok(true) })
        }
        fn recovery_ready_for(&self, _: RequestId, _: w::LeasedJob) -> BoxFuture<'_, bool> {
            Box::pin(async { Ok(true) })
        }
        fn record_intent(&self, _: RequestId, _: w::LeasedJob) -> BoxFuture<'_, IntentDecisionV2> {
            Box::pin(async { Ok(IntentDecisionV2::Recorded) })
        }
        fn persist_mutation(&self, _: w::DeviceRequest<w::Mutation>) -> BoxFuture<'_, ()> {
            Box::pin(async { Err(ErrorCode::Unavailable.into()) })
        }
        fn record_scope(&self, _: w::ScopeIdentity) -> BoxFuture<'_, ()> {
            Box::pin(async { Err(ErrorCode::Unavailable.into()) })
        }
        fn pending_mutations(&self, _: u16) -> BoxFuture<'_, Vec<w::DeviceRequest<w::Mutation>>> {
            Box::pin(async { Err(ErrorCode::Unavailable.into()) })
        }
        fn acknowledge_receipt(&self, _: w::Receipt) -> BoxFuture<'_, ()> {
            Box::pin(async { Err(ErrorCode::Unavailable.into()) })
        }
        fn commit_renewal(
            &self,
            _: w::DeviceRequest<w::Renew>,
            _: w::DeviceResponse<w::RenewGrant>,
        ) -> BoxFuture<'_, ()> {
            Box::pin(async { Err(ErrorCode::Unavailable.into()) })
        }
        fn recover_incomplete(&self, _: AgentId) -> BoxFuture<'_, Vec<RecoveryRecordV2>> {
            Box::pin(async { Err(ErrorCode::Unavailable.into()) })
        }
    }

    #[derive(Default)]
    struct Store {
        record: Mutex<Option<SessionRecord>>,
        completed: Mutex<Option<(w::Operation, w::OperationResult)>>,
        replay: AtomicBool,
    }

    impl Store {
        fn change(&self, b: &SessionBinding, state: SessionState) -> Result<()> {
            let mut lock = self.record.lock().unwrap();
            let record = lock.as_mut().ok_or(ErrorCode::Conflict)?;
            if &record.binding != b {
                return Err(ErrorCode::Conflict.into());
            }
            record.owner = record.next_owner(state)?;
            record.state = state;
            Ok(())
        }
    }

    impl SessionStore for Store {
        fn reserve<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            b: &'a SessionBinding,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let mut lock = self.record.lock().unwrap();
                if lock.is_some() {
                    return Err(ErrorCode::Conflict.into());
                }
                *lock = Some(SessionRecord {
                    binding: b.clone(),
                    state: SessionState::Reserved,
                    owner: ScopeOwner::OpeningJob,
                    completion: None,
                });
                Ok(())
            })
        }

        fn lookup<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, SessionRecord> {
            Box::pin(async move {
                let lock = self.record.lock().unwrap();
                lock.as_ref()
                    .filter(|r| &r.binding == b)
                    .cloned()
                    .ok_or_else(|| ErrorCode::Conflict.into())
            })
        }

        fn prepared<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.change(b, SessionState::Prepared) })
        }

        fn begin_start<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.change(b, SessionState::Starting) })
        }

        fn transfer<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            b: &'a SessionBinding,
            envelope: w::DeviceRequest<w::Mutation>,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                b.check_completion(&envelope)?;
                self.change(b, SessionState::LivePendingAck)?;
                self.record.lock().unwrap().as_mut().unwrap().completion = Some(envelope);
                Ok(())
            })
        }

        fn acknowledge<'a>(
            &'a self,
            b: &'a SessionBinding,
            receipt: w::Receipt,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.lookup(b).await?.check_ack(&receipt)?;
                self.change(b, SessionState::Live)
            })
        }

        fn begin_operation<'a>(
            &'a self,
            b: &'a SessionBinding,
            intent: &'a AuthorizedIntent<'_>,
        ) -> BoxFuture<'a, AttemptDecision> {
            Box::pin(async move {
                b.check_followup(intent.actor(), intent.job())?;
                if self.lookup(b).await?.state != SessionState::Live {
                    return Err(ErrorCode::Conflict.into());
                }
                if self.replay.load(Ordering::SeqCst) {
                    let (operation, saved) = self.completed.lock().unwrap().clone().unwrap();
                    let same = match (&operation, &intent.job().request.operation) {
                        (
                            w::Operation::TerminalWrite {
                                session_id: a,
                                write_id: aw,
                                data: ad,
                            },
                            w::Operation::TerminalWrite {
                                session_id: b,
                                write_id: bw,
                                data: bd,
                            },
                        ) => a == b && aw == bw && decode(ad)? == decode(bd)?,
                        (a, b) => a == b,
                    };
                    if !same {
                        return Err(ErrorCode::Conflict.into());
                    }
                    return Ok(AttemptDecision::Replay(saved));
                }
                Ok(AttemptDecision::Fresh)
            })
        }

        fn finish_operation<'a>(
            &'a self,
            b: &'a SessionBinding,
            job: &'a w::LeasedJob,
            result: w::OperationResult,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let record = self.lookup(b).await?;
                let expected = if matches!(result, w::OperationResult::TerminalClosed { .. }) {
                    SessionState::StoppedVerified
                } else {
                    SessionState::Live
                };
                if record.state != expected {
                    return Err(ErrorCode::Conflict.into());
                }
                result.validate_for(&job.request.operation)?;
                *self.completed.lock().unwrap() = Some((job.request.operation.clone(), result));
                Ok(())
            })
        }

        fn begin_stop<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.change(b, SessionState::Stopping) })
        }

        fn quarantine<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.change(b, SessionState::Unknown) })
        }

        fn record_stop(&self, evidence: SessionStopEvidence) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                evidence.validate_for(&evidence.binding)?;
                self.change(&evidence.binding, SessionState::StoppedVerified)
            })
        }
    }

    struct Watchdog {
        state: Mutex<WatchdogState>,
        starts: Mutex<u32>,
        stops: Mutex<Vec<SessionBinding>>,
        wrong_io: bool,
        wrong_stop: bool,
        partial: bool,
    }

    impl Watchdog {
        fn new() -> Self {
            Self {
                state: Mutex::new(WatchdogState::Unknown),
                starts: Mutex::new(0),
                stops: Mutex::new(Vec::new()),
                wrong_io: false,
                wrong_stop: false,
                partial: false,
            }
        }
    }

    impl SessionWatchdog for Watchdog {
        fn allocate(&self, _: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
            let b = binding();
            Ok(SessionIdentifiers {
                session_id: b.session_id,
                scope: b.scope,
            })
        }

        fn arm<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
            Box::pin(async move {
                *self.state.lock().unwrap() = WatchdogState::Armed;
                Ok(WatchdogObservation {
                    binding: b.clone(),
                    state: WatchdogState::Armed,
                })
            })
        }

        fn observe<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
            Box::pin(async move {
                Ok(WatchdogObservation {
                    binding: b.clone(),
                    state: *self.state.lock().unwrap(),
                })
            })
        }

        fn stop<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
            Box::pin(async move {
                self.stops.lock().unwrap().push(b.clone());
                let mut exact = b.clone();
                if self.wrong_stop {
                    exact.scope.generation = id("wrong");
                }
                Ok(SessionStopEvidence {
                    binding: exact,
                    sealed_empty: true,
                    root_reaped: true,
                    cleanup_observed: true,
                })
            })
        }
    }

    struct Provider<'a>(&'a Watchdog);

    impl TerminalSessionProvider for Provider<'_> {
        type Io = Inert;

        fn prepare<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            _: &'a SessionBinding,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async {
                *self.0.state.lock().unwrap() = WatchdogState::Prepared;
                Ok(())
            })
        }

        fn start<'a>(
            &'a self,
            intent: &'a AuthorizedIntent<'_>,
            b: &'a SessionBinding,
        ) -> BoxFuture<'a, BoundIo<Inert>> {
            Box::pin(async move {
                intent.checkpoint()?;
                let mut count = self.0.starts.lock().unwrap();
                let mut state = self.0.state.lock().unwrap();
                if *count != 0 || *state != WatchdogState::Armed {
                    return Err(ErrorCode::Conflict.into());
                }
                *count += 1;
                *state = WatchdogState::Running;
                let mut exact = b.clone();
                if self.0.wrong_io {
                    exact.scope.generation = id("wrong");
                }
                Ok(BoundIo {
                    binding: exact,
                    io: Inert {
                        partial: self.0.partial,
                        ..Inert::default()
                    },
                })
            })
        }
    }

    struct Receipts(bool);

    impl SessionReceiptSource for Receipts {
        fn receipt<'a>(
            &'a self,
            _: &'a SessionBinding,
            envelope: &'a w::DeviceRequest<w::Mutation>,
        ) -> BoxFuture<'a, Option<w::Receipt>> {
            Box::pin(async move {
                Ok(self.0.then(|| w::Receipt {
                    original: envelope.clone(),
                    reply: w::DeviceResponse {
                        protocol_version: w::VERSION,
                        request_id: envelope.request_id.clone(),
                        agent_id: envelope.agent_id.clone(),
                        payload: w::MutationReply::Complete(w::Ack { accepted: true }),
                    },
                }))
            })
        }
    }

    fn scenario(
        watchdog: Watchdog,
        ack: bool,
        action: impl for<'a> FnOnce(
            &mut SessionRuntime<'a, Provider<'a>>,
            &Admission<'a>,
            &SessionAdmission<'a>,
            &AuthorizedIntent<'a>,
            &Store,
            &Watchdog,
        ),
    ) {
        let b = binding();
        let policy = Policy(AtomicBool::new(false));
        let control = Control::enabled_for_offline();
        let cancellation = Cancellation::default();
        let admission = Admission {
            agent: &b.opening.request.agent_id,
            policy: &policy,
            store: &JobStore,
            clock: &TestClock,
            control: &control,
            cancellation: &cancellation,
        };
        let store = Store::default();
        let receipts = Receipts(ack);
        let session = SessionAdmission {
            policy: &policy,
            environment: &Environment,
            store: &store,
            watchdog: &watchdog,
            receipts: &receipts,
        };
        let open = ready(admission.authorize_claim(b.actor.clone(), b.opening.clone())).unwrap();
        let mut runtime = SessionRuntime::new(Provider(&watchdog));
        action(&mut runtime, &admission, &session, &open, &store, &watchdog);
    }

    #[test]
    fn no_input_before_receipt_wrong_identity_replay_and_verified_close() {
        scenario(
            Watchdog::new(),
            true,
            |runtime, admission, session, open, store, watchdog| {
                let opened = ready(runtime.open(session, open, |b| Ok(completion(b)))).unwrap();
                assert_eq!(
                    opened,
                    w::OperationResult::TerminalOpened {
                        session_id: id("session"),
                        expires_at: 400,
                    }
                );
                let op = write(w::Data::Utf8("hello".into()));
                let intent =
                    ready(admission.authorize_claim(id("actor"), job("write", op))).unwrap();
                assert!(ready(runtime.apply(&intent)).is_err());
                assert!(ready(runtime.open(session, open, |b| Ok(completion(b)))).is_err());
                assert_eq!(*watchdog.starts.lock().unwrap(), 1);
                ready(runtime.activate()).unwrap();
                let wrong = w::Operation::TerminalWrite {
                    session_id: id("other"),
                    write_id: id("write"),
                    data: w::Data::Utf8("hello".into()),
                };
                let wrong =
                    ready(admission.authorize_claim(id("actor"), job("wrong", wrong))).unwrap();
                assert!(ready(runtime.apply(&wrong)).is_err());
                let first = ready(runtime.apply(&intent)).unwrap();
                store.replay.store(true, Ordering::SeqCst);
                assert_eq!(ready(runtime.apply(&intent)).unwrap(), first);
                assert_eq!(
                    runtime
                        .active
                        .as_ref()
                        .unwrap()
                        .io
                        .as_ref()
                        .unwrap()
                        .writes
                        .len(),
                    1
                );
                store.replay.store(false, Ordering::SeqCst);
                let close = w::Operation::TerminalClose {
                    session_id: id("session"),
                };
                let close =
                    ready(admission.authorize_claim(id("actor"), job("close", close))).unwrap();
                assert!(matches!(
                    ready(runtime.apply(&close)).unwrap(),
                    w::OperationResult::TerminalClosed {
                        state: w::StopState::StoppedVerified,
                        ..
                    }
                ));
                assert!(runtime.binding().is_none());
                assert_eq!(watchdog.stops.lock().unwrap().as_slice(), &[binding()]);
            },
        );
    }

    #[test]
    fn lost_ack_and_wrong_provider_identity_are_not_admissible() {
        scenario(
            Watchdog::new(),
            false,
            |runtime, _, session, open, _, watchdog| {
                ready(runtime.open(session, open, |b| Ok(completion(b)))).unwrap();
                assert!(ready(runtime.activate()).is_err());
                assert!(runtime.binding().is_some());
                assert_eq!(watchdog.stops.lock().unwrap().as_slice(), &[binding()]);
                assert!(ready(runtime.open(session, open, |b| Ok(completion(b)))).is_err());
                assert_eq!(*watchdog.starts.lock().unwrap(), 1);
            },
        );
        let mut watchdog = Watchdog::new();
        watchdog.wrong_io = true;
        scenario(watchdog, true, |runtime, _, session, open, _, watchdog| {
            assert!(ready(runtime.open(session, open, |b| Ok(completion(b)))).is_err());
            assert_eq!(watchdog.stops.lock().unwrap().as_slice(), &[binding()]);
        });
    }

    #[test]
    fn partial_write_and_wrong_stop_proof_block_slot() {
        let mut watchdog = Watchdog::new();
        watchdog.partial = true;
        watchdog.wrong_stop = true;
        scenario(
            watchdog,
            true,
            |runtime, admission, session, open, store, watchdog| {
                ready(runtime.open(session, open, |b| Ok(completion(b)))).unwrap();
                ready(runtime.activate()).unwrap();
                let op = write(w::Data::Utf8("hello".into()));
                let intent =
                    ready(admission.authorize_claim(id("actor"), job("write", op))).unwrap();
                assert_eq!(
                    ready(runtime.apply(&intent)).unwrap_err().code,
                    ErrorCode::UnknownOutcome
                );
                assert!(runtime.binding().is_some());
                assert!(store.completed.lock().unwrap().is_none());
                assert!(ready(runtime.apply(&intent)).is_err());
                assert_eq!(watchdog.stops.lock().unwrap().as_slice(), &[binding()]);
            },
        );
    }

    #[test]
    fn replay_equal_decoded_bytes_and_reject_changed_bytes() {
        scenario(
            Watchdog::new(),
            true,
            |runtime, admission, session, open, store, watchdog| {
                ready(runtime.open(session, open, |b| Ok(completion(b)))).unwrap();
                ready(runtime.activate()).unwrap();
                let first = write(w::Data::Utf8("ab".into()));
                let first =
                    ready(admission.authorize_claim(id("actor"), job("first", first))).unwrap();
                let result = ready(runtime.apply(&first)).unwrap();
                store.replay.store(true, Ordering::SeqCst);
                let equal = write(w::Data::Hex("6162".into()));
                let equal =
                    ready(admission.authorize_claim(id("actor"), job("equal", equal))).unwrap();
                assert_eq!(ready(runtime.apply(&equal)).unwrap(), result);
                assert_eq!(
                    runtime
                        .active
                        .as_ref()
                        .unwrap()
                        .io
                        .as_ref()
                        .unwrap()
                        .writes
                        .len(),
                    1
                );
                let changed = write(w::Data::Utf8("cd".into()));
                let changed =
                    ready(admission.authorize_claim(id("actor"), job("changed", changed))).unwrap();
                assert_eq!(
                    ready(runtime.apply(&changed)).unwrap_err().code,
                    ErrorCode::Conflict
                );
                assert!(runtime.binding().is_none());
                assert_eq!(watchdog.stops.lock().unwrap().as_slice(), &[binding()]);
            },
        );
    }

    #[test]
    fn borrowed_route_uses_scheduler_grant_and_rejects_repeated_permit() {
        scenario(
            Watchdog::new(),
            true,
            |_, admission, session, open, store, watchdog| {
                let route = BorrowedSessionRoute::new(Provider(watchdog));
                let mut grant = ready(session.reserve(open)).unwrap();
                let bound = grant.binding().clone();
                ready(route.prepare(open, &bound)).unwrap();
                assert!(ready(route.prepare(open, &bound)).is_err());
                ready(grant.prepared(open)).unwrap();
                ready(grant.begin_start(open)).unwrap();
                ready(grant.check_start(open)).unwrap();
                ready(route.launch(open, &bound)).unwrap();
                assert!(ready(route.launch(open, &bound)).is_err());
                ready(grant.handoff(open, completion(&bound))).unwrap();
                ready(grant.activate()).unwrap();
                assert!(ready(route.release_stopped(&bound, store)).is_err());
                let mut foreign = bound.clone();
                foreign.scope.generation = id("foreign");
                assert!(route.discard_io(&foreign).is_err());
                let op = write(w::Data::Utf8("hello".into()));
                let intent =
                    ready(admission.authorize_claim(id("actor"), job("write", op))).unwrap();
                let Followup::Fresh(mut permit) = ready(grant.begin_operation(&intent)).unwrap()
                else {
                    panic!("expected fresh permit");
                };
                let other = BorrowedSessionRoute::new(Provider(watchdog));
                assert_eq!(
                    ready(other.action(&mut permit)).unwrap_err().code,
                    ErrorCode::Forbidden
                );
                let result = ready(route.action(&mut permit)).unwrap();
                assert!(matches!(
                    result,
                    w::OperationResult::TerminalWritten { bytes: 5, .. }
                ));
                assert!(store.completed.lock().unwrap().is_none());
                assert!(route
                    .slot
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .channel
                    .as_ref()
                    .unwrap()
                    .0
                    .writes
                    .is_empty());
                assert!(ready(route.action(&mut permit)).is_err());
                assert!(ready(permit.ambiguous()).is_err());
                route.discard_io(&bound).unwrap();
                ready(route.release_stopped(&bound, store)).unwrap();
                assert_eq!(*watchdog.starts.lock().unwrap(), 1);
                assert_eq!(watchdog.stops.lock().unwrap().as_slice(), &[bound]);
            },
        );
    }

    #[test]
    fn borrowed_route_partial_confirmation_discards_channel() {
        let mut watchdog = Watchdog::new();
        watchdog.partial = true;
        scenario(
            watchdog,
            true,
            |_, admission, session, open, store, watchdog| {
                let route = BorrowedSessionRoute::new(Provider(watchdog));
                let mut grant = ready(session.reserve(open)).unwrap();
                let bound = grant.binding().clone();
                ready(route.prepare(open, &bound)).unwrap();
                ready(grant.prepared(open)).unwrap();
                ready(grant.begin_start(open)).unwrap();
                ready(grant.check_start(open)).unwrap();
                ready(route.launch(open, &bound)).unwrap();
                ready(grant.handoff(open, completion(&bound))).unwrap();
                ready(grant.activate()).unwrap();
                let op = write(w::Data::Utf8("hello".into()));
                let intent =
                    ready(admission.authorize_claim(id("actor"), job("write", op))).unwrap();
                let Followup::Fresh(mut permit) = ready(grant.begin_operation(&intent)).unwrap()
                else {
                    panic!("expected fresh permit");
                };
                assert_eq!(
                    ready(route.action(&mut permit)).unwrap_err().code,
                    ErrorCode::UnknownOutcome
                );
                let guard = route.slot.lock().unwrap();
                let slot = guard.as_ref().unwrap();
                assert!(slot.discarded && slot.channel.is_none());
                drop(guard);
                assert!(ready(route.action(&mut permit)).is_err());
                assert!(store.completed.lock().unwrap().is_none());
                assert!(ready(route.release_stopped(&bound, store)).is_err());
                let _ = ready(permit.ambiguous());
            },
        );
    }

    #[test]
    fn borrowed_route_late_confirmation_is_not_success() {
        scenario(
            Watchdog::new(),
            true,
            |_, admission, session, open, store, watchdog| {
                let route = BorrowedSessionRoute::new(Provider(watchdog));
                let mut grant = ready(session.reserve(open)).unwrap();
                let bound = grant.binding().clone();
                ready(route.prepare(open, &bound)).unwrap();
                ready(grant.prepared(open)).unwrap();
                ready(grant.begin_start(open)).unwrap();
                ready(grant.check_start(open)).unwrap();
                ready(route.launch(open, &bound)).unwrap();
                ready(grant.handoff(open, completion(&bound))).unwrap();
                ready(grant.activate()).unwrap();
                route
                    .slot
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .channel
                    .as_mut()
                    .unwrap()
                    .0
                    .defer_confirmation = true;
                let op = write(w::Data::Utf8("hello".into()));
                let intent =
                    ready(admission.authorize_claim(id("actor"), job("write", op))).unwrap();
                let Followup::Fresh(mut permit) = ready(grant.begin_operation(&intent)).unwrap()
                else {
                    panic!("expected fresh permit");
                };
                let mut future = route.action(&mut permit);
                let mut cx = Context::from_waker(Waker::noop());
                assert!(future.as_mut().poll(&mut cx).is_pending());
                *watchdog.state.lock().unwrap() = WatchdogState::Unknown;
                match future.as_mut().poll(&mut cx) {
                    Poll::Ready(Err(error)) => assert_eq!(error.code, ErrorCode::UnknownOutcome),
                    _ => panic!("late result must fail closed"),
                }
                drop(future);
                let guard = route.slot.lock().unwrap();
                let slot = guard.as_ref().unwrap();
                assert!(slot.discarded && slot.channel.is_none());
                drop(guard);
                assert!(store.completed.lock().unwrap().is_none());
                let _ = ready(permit.ambiguous());
            },
        );
    }

    #[test]
    fn borrowed_route_stale_permit_never_writes() {
        scenario(
            Watchdog::new(),
            true,
            |_, admission, session, open, store, watchdog| {
                let route = BorrowedSessionRoute::new(Provider(watchdog));
                let mut grant = ready(session.reserve(open)).unwrap();
                let bound = grant.binding().clone();
                ready(route.prepare(open, &bound)).unwrap();
                ready(grant.prepared(open)).unwrap();
                ready(grant.begin_start(open)).unwrap();
                ready(grant.check_start(open)).unwrap();
                ready(route.launch(open, &bound)).unwrap();
                ready(grant.handoff(open, completion(&bound))).unwrap();
                ready(grant.activate()).unwrap();
                let op = write(w::Data::Utf8("hello".into()));
                let intent =
                    ready(admission.authorize_claim(id("actor"), job("write", op))).unwrap();
                let Followup::Fresh(mut permit) = ready(grant.begin_operation(&intent)).unwrap()
                else {
                    panic!("expected fresh permit");
                };
                *watchdog.state.lock().unwrap() = WatchdogState::Unknown;
                assert!(ready(route.action(&mut permit)).is_err());
                assert!(store.completed.lock().unwrap().is_none());
                assert!(route
                    .slot
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .channel
                    .is_none());
                assert!(ready(permit.ambiguous()).is_err());
            },
        );
    }
}
