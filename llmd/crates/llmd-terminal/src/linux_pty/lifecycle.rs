//! Controlled, child-free fake containment; no claim of real stop proof.
use super::*;
use llmd_agent::{
    v2::{
        Admission, IntentDecisionV2, LocalPolicyV2, PolicyGrant, PreparedScope, RecoveryRecordV2,
    },
    BoxFuture, Clock,
};
use llmd_protocol::{AgentId, JobId, LeaseId};
use llmd_security::{Cancellation, Control};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
};

fn ready<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture must be synchronous"),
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
            expires_at: 800,
        })
    }
}

struct Store {
    recorded: Arc<AtomicBool>,
    fail: bool,
}

impl DurableStoreV2 for Store {
    fn recovery_ready(&self, _: &AgentId) -> BoxFuture<'_, bool> {
        Box::pin(async { Ok(true) })
    }

    fn record_intent(&self, _: RequestId, _: w::LeasedJob) -> BoxFuture<'_, IntentDecisionV2> {
        Box::pin(async { Ok(IntentDecisionV2::Recorded) })
    }

    fn persist_mutation(&self, _: w::DeviceRequest<w::Mutation>) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }

    fn record_scope(&self, _: w::ScopeIdentity) -> BoxFuture<'_, ()> {
        Box::pin(async {
            if self.fail {
                return Err(ErrorCode::Unavailable.into());
            }
            self.recorded.store(true, Ordering::SeqCst);
            Ok(())
        })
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

struct Provider {
    master: Mutex<Option<OwnedFd>>,
    recorded: Arc<AtomicBool>,
    starts: AtomicUsize,
    stops: AtomicUsize,
}

impl ContainmentV2 for Provider {
    type Spec = ();
    type Handle = ();
    type OwnedIo = OwnedFd;

    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        _: (),
    ) -> BoxFuture<'a, llmd_agent::v2::PreparedScope<()>> {
        Box::pin(async move {
            intent.checkpoint()?;
            Ok(PreparedScope {
                identity: w::ScopeIdentity {
                    agent_id: intent.job().request.agent_id.clone(),
                    job_id: intent.job().request.job_id.clone(),
                    lease_id: intent.job().lease.lease_id.clone(),
                    fencing_token: intent.job().lease.fencing_token,
                    generation: RequestId::new("fixture-scope")?,
                },
                handle: (),
            })
        })
    }

    fn start<'a>(&'a self, intent: &'a AuthorizedIntent<'a>, _: &'a ()) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            intent.checkpoint()?;
            assert!(self.recorded.load(Ordering::SeqCst));
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn take_io<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, OwnedFd> {
        Box::pin(async {
            self.master
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| ErrorCode::Unavailable.into())
        })
    }

    fn state<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, w::StopState> {
        Box::pin(async { Ok(w::StopState::Unknown) })
    }

    fn stop<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, w::StopState> {
        Box::pin(async {
            let n = self.stops.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(w::StopState::Unknown)
            } else {
                // Synthetic provider claim only; not a kernel observation.
                Ok(w::StopState::StoppedVerified)
            }
        })
    }

    fn recover_stop(&self, _: w::ScopeIdentity) -> BoxFuture<'_, w::StopState> {
        Box::pin(async { Ok(w::StopState::Unknown) })
    }
}

struct Harness {
    agent: AgentId,
    policy: Policy,
    store: Store,
    clock: TestClock,
    control: Control,
    cancellation: Cancellation,
}

impl Harness {
    fn new(fail: bool) -> Self {
        Self {
            agent: AgentId::new("fixture-agent").unwrap(),
            policy: Policy,
            store: Store {
                recorded: Arc::new(AtomicBool::new(false)),
                fail,
            },
            clock: TestClock,
            control: Control::enabled_for_offline(),
            cancellation: Cancellation::default(),
        }
    }

    fn intent(&self, actor: &str, job: &str, op: w::Operation) -> AuthorizedIntent<'_> {
        let admission = Admission {
            agent: &self.agent,
            policy: &self.policy,
            store: &self.store,
            clock: &self.clock,
            control: &self.control,
            cancellation: &self.cancellation,
        };
        ready(admission.authorize(
            RequestId::new(actor).unwrap(),
            w::LeasedJob {
                request: w::Request {
                    protocol_version: w::VERSION,
                    request_id: RequestId::new(job).unwrap(),
                    agent_id: self.agent.clone(),
                    job_id: JobId::new(job).unwrap(),
                    deadline: 1000,
                    operation: op,
                },
                lease: w::Lease {
                    lease_id: LeaseId::new(job).unwrap(),
                    fencing_token: 1,
                    expires_at: 800,
                },
            },
        ))
        .unwrap()
    }

    fn runtime(&self) -> (TerminalRuntime<Provider>, OwnedFd) {
        use rustix::pty::{ioctl_tiocgptpeer, openpt, unlockpt, OpenptFlags};
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = openpt(flags).unwrap();
        unlockpt(&master).unwrap();
        let slave = ioctl_tiocgptpeer(&master, flags).unwrap();
        let provider = Provider {
            master: Mutex::new(Some(master)),
            recorded: self.store.recorded.clone(),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        };
        (
            TerminalRuntime::new(provider, RequestId::new("fixture-boot").unwrap()),
            slave,
        )
    }
}

fn open_op() -> w::Operation {
    w::Operation::TerminalOpen {
        profile_id: RequestId::new("fixture-profile").unwrap(),
        rows: 24,
        cols: 80,
        ttl_ms: 50,
    }
}

#[test]
fn owner_and_independent_expiry_keep_unknown_scope_occupied() {
    let h = Harness::new(false);
    let (mut runtime, _slave) = h.runtime();
    let open = h.intent("owner", "open", open_op());
    let result = ready(runtime.open(&open, &h.store, (), 100, Ok)).unwrap();
    let w::OperationResult::TerminalOpened {
        session_id,
        expires_at,
    } = result
    else {
        panic!("expected opened");
    };
    assert_eq!(expires_at, 150);
    let wrong = h.intent(
        "wrong-actor",
        "wrong-read",
        w::Operation::TerminalRead {
            session_id,
            cursor: 0,
            max_bytes: 4,
        },
    );
    assert_eq!(
        ready(runtime.apply(&wrong, 100)).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(runtime.provider.stops.load(Ordering::SeqCst), 0);
    assert_eq!(
        ready(runtime.sweep(150, true)).unwrap(),
        Some(w::StopState::Unknown)
    );
    let next = h.intent("owner", "next-open", open_op());
    assert_eq!(
        ready(runtime.open(&next, &h.store, (), 150, Ok))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        ready(runtime.sweep(150, true)).unwrap(),
        Some(w::StopState::StoppedVerified)
    );
    assert!(runtime.session.is_none());
}

#[test]
fn scope_persistence_failure_never_starts() {
    let h = Harness::new(true);
    let (mut runtime, _slave) = h.runtime();
    let open = h.intent("owner", "open", open_op());
    assert_eq!(
        ready(runtime.open(&open, &h.store, (), 100, Ok))
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    assert_eq!(runtime.provider.starts.load(Ordering::SeqCst), 0);
    assert!(runtime.session.is_some());
}

#[test]
fn cancellation_does_not_claim_stop_when_provider_unknown() {
    let h = Harness::new(false);
    let (mut runtime, _slave) = h.runtime();
    let open = h.intent("owner", "open", open_op());
    let w::OperationResult::TerminalOpened { session_id, .. } =
        ready(runtime.open(&open, &h.store, (), 100, Ok)).unwrap()
    else {
        panic!("expected opened");
    };
    let write = h.intent(
        "owner",
        "write",
        w::Operation::TerminalWrite {
            session_id,
            write_id: RequestId::new("write-id").unwrap(),
            data: w::Data::Utf8("fixture".into()),
        },
    );
    h.cancellation.request();
    assert_eq!(
        ready(runtime.apply(&write, 100)).unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    assert!(runtime.session.as_ref().unwrap().stopping);
}
