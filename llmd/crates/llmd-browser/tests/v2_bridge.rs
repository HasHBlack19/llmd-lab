//! Synthetic v0.2 integration: no OS process or real browser launch.
use llmd_agent::{
    v2::{
        Admission, ArtifactStoreV2, AuthorizedIntent, ContainmentV2, DurableStoreV2,
        IntentDecisionV2, LocalPolicyV2, ModuleV2, OutputSinkV2, PolicyGrant, PreparedScope,
        RecoveryRecordV2,
    },
    BoxFuture, Clock,
};
use llmd_browser::{
    v2::{BrowserProfile, BrowserV2, ScreenshotGrants, WorkerPipes},
    FixturePolicy, MAX_REPLY,
};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, JobId, LeaseId, RequestId, Result};
use llmd_security::{Cancellation, Control};
use std::{
    future::Future,
    io::Read,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
    time::Instant,
};

struct Noop;
impl Wake for Noop {
    fn wake(self: Arc<Self>) {}
}

fn ready<T>(mut future: BoxFuture<'_, T>) -> Result<T> {
    let waker = Waker::from(Arc::new(Noop));
    match Future::poll(future.as_mut(), &mut Context::from_waker(&waker)) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly pending"),
    }
}

#[derive(Clone, Default)]
struct Trace(Arc<Mutex<Vec<&'static str>>>);
impl Trace {
    fn push(&self, value: &'static str) {
        self.0.lock().unwrap().push(value);
    }

    fn snapshot(&self) -> Vec<&'static str> {
        self.0.lock().unwrap().clone()
    }
}

struct TestClock;
impl Clock for TestClock {
    fn now(&self) -> u64 {
        100
    }
}

struct Policy;
impl LocalPolicyV2 for Policy {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
        Ok(PolicyGrant {
            actor: actor.clone(),
            job: job.clone(),
            expires_at: 200,
        })
    }
}

struct Store {
    trace: Trace,
    fail_scope: bool,
}

impl DurableStoreV2 for Store {
    fn recovery_ready(&self, _: &AgentId) -> BoxFuture<'_, bool> {
        Box::pin(async { Ok(true) })
    }

    fn record_intent(&self, _: RequestId, _: w::LeasedJob) -> BoxFuture<'_, IntentDecisionV2> {
        Box::pin(async {
            self.trace.push("intent");
            Ok(IntentDecisionV2::Recorded)
        })
    }

    fn record_scope(&self, _: w::ScopeIdentity) -> BoxFuture<'_, ()> {
        Box::pin(async {
            self.trace.push("scope");
            if self.fail_scope {
                return Err(E::Unavailable.into());
            }
            Ok(())
        })
    }

    fn persist_mutation(&self, _: w::DeviceRequest<w::Mutation>) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn pending_mutations(&self, _: u16) -> BoxFuture<'_, Vec<w::DeviceRequest<w::Mutation>>> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn acknowledge_receipt(&self, _: w::Receipt) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn commit_renewal(
        &self,
        _: w::DeviceRequest<w::Renew>,
        _: w::DeviceResponse<w::RenewGrant>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn recover_incomplete(&self, _: AgentId) -> BoxFuture<'_, Vec<RecoveryRecordV2>> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }
}

struct Provider {
    trace: Trace,
    reply: Vec<u8>,
    stop: w::StopState,
}

impl ContainmentV2 for Provider {
    type Spec = ();
    type Handle = ();
    type OwnedIo = Session;

    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        _: (),
    ) -> BoxFuture<'a, PreparedScope<()>> {
        Box::pin(async move {
            self.trace.push("prepare");
            Ok(PreparedScope {
                identity: w::ScopeIdentity {
                    agent_id: intent.job().request.agent_id.clone(),
                    job_id: intent.job().request.job_id.clone(),
                    lease_id: intent.job().lease.lease_id.clone(),
                    fencing_token: intent.job().lease.fencing_token,
                    generation: RequestId::new("fixture-scope").unwrap(),
                },
                handle: (),
            })
        })
    }

    fn start<'a>(&'a self, _: &'a AuthorizedIntent<'a>, _: &'a ()) -> BoxFuture<'a, ()> {
        Box::pin(async {
            self.trace.push("start");
            Ok(())
        })
    }

    fn take_io<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, Session> {
        Box::pin(async {
            self.trace.push("take_io");
            Ok(Session {
                reply: std::io::Cursor::new(self.reply.clone()),
                input: Vec::new(),
                closed: false,
            })
        })
    }

    fn state<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, w::StopState> {
        Box::pin(async {
            self.trace.push("state");
            Ok(self.stop)
        })
    }

    fn stop<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, w::StopState> {
        Box::pin(async {
            self.trace.push("stop");
            Ok(self.stop)
        })
    }

    fn recover_stop(&self, _: w::ScopeIdentity) -> BoxFuture<'_, w::StopState> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }
}

struct Profile;
impl BrowserProfile<()> for Profile {
    fn spec(&self, _: &FixturePolicy, _: Instant) -> Result<()> {
        Ok(())
    }
}

struct Session {
    reply: std::io::Cursor<Vec<u8>>,
    input: Vec<u8>,
    closed: bool,
}

struct Pipes(Trace);
impl WorkerPipes<Session> for Pipes {
    type Session = Session;

    fn attach(&self, io: Session) -> Result<Session> {
        Ok(io)
    }

    fn write<'a>(
        &'a self,
        io: &'a mut Session,
        bytes: &'a [u8],
        _: &'a AuthorizedIntent<'a>,
        _: Instant,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let n = bytes.len().min(7);
            io.input.extend_from_slice(&bytes[..n]);
            Ok(n)
        })
    }

    fn close_input<'a>(
        &'a self,
        io: &'a mut Session,
        _: &'a AuthorizedIntent<'a>,
        _: Instant,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let batch: w::BrowserBatch = serde_json::from_slice(&io.input).unwrap();
            assert_eq!(batch.timeout_ms, 15000);
            io.closed = true;
            self.0.push("stdin_eof");
            Ok(())
        })
    }

    fn read<'a>(
        &'a self,
        io: &'a mut Session,
        bytes: &'a mut [u8],
        _: &'a AuthorizedIntent<'a>,
        _: Instant,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            assert!(io.closed);
            let n = bytes.len().min(8192);
            Ok(io.reply.read(&mut bytes[..n]).unwrap())
        })
    }
}

struct NoArtifacts;
impl ArtifactStoreV2 for NoArtifacts {
    type Staged = ();

    fn stage<'a>(
        &'a self,
        _: &'a AuthorizedIntent<'a>,
        _: w::ArtifactGrant,
        _: Box<dyn Read + Send>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn publish<'a>(
        &'a self,
        _: &'a AuthorizedIntent<'a>,
        _: (),
    ) -> BoxFuture<'a, w::ArtifactReceipt> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }
}
impl ScreenshotGrants for NoArtifacts {
    fn grant(&self, _: &AuthorizedIntent<'_>, _: u16, _: u64, _: &str) -> Result<w::ArtifactGrant> {
        Err(E::Unavailable.into())
    }
}
struct Sink;
impl OutputSinkV2 for Sink {
    fn emit(&self, _: w::OutputChunk) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }
}

fn run(
    reply: Vec<u8>,
    fail_scope: bool,
    stop: w::StopState,
    mismatch: bool,
) -> (Result<w::OperationResult>, Vec<&'static str>) {
    let trace = Trace::default();
    let store = Store {
        trace: trace.clone(),
        fail_scope,
    };
    let provider = Provider {
        trace: trace.clone(),
        reply,
        stop,
    };
    let actor = RequestId::new("actor").unwrap();
    let agent = AgentId::new("agent").unwrap();
    let mut batch = w::BrowserBatch {
        timeout_ms: 15000,
        actions: vec![w::BrowserAction::Navigate {
            url: "http://127.0.0.1:4321/fixture".into(),
        }],
    };
    let job = w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: RequestId::new("request").unwrap(),
            agent_id: agent.clone(),
            job_id: JobId::new("job").unwrap(),
            deadline: 200,
            operation: w::Operation::BrowserBatch(batch.clone()),
        },
        lease: w::Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 1,
            expires_at: 200,
        },
    };
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let admission = Admission {
        agent: &agent,
        policy: &Policy,
        store: &store,
        clock: &TestClock,
        control: &control,
        cancellation: &cancellation,
    };
    let intent = ready(Box::pin(admission.authorize(actor, job))).unwrap();
    let module = BrowserV2::new(
        provider,
        Store {
            trace: trace.clone(),
            fail_scope,
        },
        Pipes(trace.clone()),
        Profile,
        NoArtifacts,
        NoArtifacts,
        FixturePolicy::new(4321).unwrap(),
    );
    if mismatch {
        batch.timeout_ms -= 1;
    }
    let result = ready(module.execute(&intent, batch, &Sink));
    (result, trace.snapshot())
}

const GOOD: &[u8] =
    br#"{"status":"ok","observations":[{"kind":"navigated","url":"http://127.0.0.1:4321/fixture"}]}"#;

#[test]
fn durable_scope_before_start_and_verified_stop_before_result() {
    let (result, trace) = run(GOOD.to_vec(), false, w::StopState::StoppedVerified, false);
    assert!(result.is_ok());
    assert_eq!(
        trace,
        [
            "intent",
            "prepare",
            "scope",
            "start",
            "take_io",
            "stdin_eof",
            "stop",
            "state"
        ]
    );
}

#[test]
fn scope_record_error_prevents_start_and_still_stops() {
    let (result, trace) = run(GOOD.to_vec(), true, w::StopState::StoppedVerified, false);
    assert_eq!(result.unwrap_err().code, E::Unavailable);
    assert_eq!(trace, ["intent", "prepare", "scope", "stop", "state"]);
}

#[test]
fn stop_uncertainty_overrides_valid_reply() {
    let (result, trace) = run(GOOD.to_vec(), false, w::StopState::Unknown, false);
    assert_eq!(result.unwrap_err().code, E::UnknownOutcome);
    assert_eq!(trace.last(), Some(&"stop"));
}

#[test]
fn oversized_output_is_rejected_after_cleanup() {
    let (result, trace) = run(
        vec![b'x'; MAX_REPLY + 1],
        false,
        w::StopState::StoppedVerified,
        false,
    );
    assert_eq!(result.unwrap_err().code, E::QuotaExceeded);
    assert!(trace.ends_with(&["stop", "state"]));
}

#[test]
fn unauthorized_changed_batch_cannot_prepare() {
    let (result, trace) = run(GOOD.to_vec(), false, w::StopState::StoppedVerified, true);
    assert_eq!(result.unwrap_err().code, E::Forbidden);
    assert_eq!(trace, ["intent"]);
}
