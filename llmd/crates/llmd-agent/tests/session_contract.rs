use llmd_agent::session::*;
use llmd_protocol::{v2 as w, AgentId, ErrorCode, JobId, LeaseId, RequestId};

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
        lifetime: llmd_agent::session::SessionLifetime::Bounded(llmd_agent::session::SessionEnd {
            wall_ms: 400,
            monotonic_ms: 320,
        }),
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

#[test]
fn independent_deadline_and_fail_closed_observations() {
    let b = binding();
    let first = observation();
    let mut later = first.clone();
    later.wall_ms = 220;
    later.monotonic_ms = 140;
    assert!(b.check_observation(&first, &later).is_ok());
    for changed in [
        SessionObservation {
            boot: id("restart"),
            ..later.clone()
        },
        SessionObservation {
            broker: id("replacement"),
            ..later.clone()
        },
        SessionObservation {
            heartbeat_age_ms: Some(30_000),
            ..later.clone()
        },
        SessionObservation {
            accepting: false,
            ..later.clone()
        },
        SessionObservation {
            clock_certain: false,
            ..later.clone()
        },
        SessionObservation {
            wall_ms: 400,
            ..later.clone()
        },
        SessionObservation {
            monotonic_ms: 320,
            ..later.clone()
        },
        SessionObservation {
            wall_ms: 219,
            ..later.clone()
        },
    ] {
        assert!(b.check_observation(&later, &changed).is_err());
    }
}

#[test]
fn exact_identity_and_followup_scope() {
    let b = binding();
    let read = job(
        "read",
        w::Operation::TerminalRead {
            session_id: b.session_id.clone(),
            cursor: 0,
            max_bytes: 4,
        },
    );
    assert!(b.check_followup(&b.actor, &read).is_ok());
    assert!(b.check_followup(&id("other"), &read).is_err());
    let mut wrong = read.clone();
    wrong.request.agent_id = AgentId::new("other").unwrap();
    assert!(b.check_followup(&b.actor, &wrong).is_err());
    let mut wrong = b.clone();
    wrong.scope.fencing_token = 2;
    assert!(wrong.validate().is_err());
    assert!(b.check_followup(&b.actor, &b.opening).is_err());
    assert!(b
        .check_followup(&b.actor, &job("ping", w::Operation::Ping))
        .is_err());
}

#[test]
fn atomic_transfer_owner_and_ack_barriers() {
    let b = binding();
    let mut record = SessionRecord {
        binding: b.clone(),
        state: SessionState::Starting,
        owner: ScopeOwner::OpeningJob,
        completion: None,
    };
    assert_eq!(
        record.next_owner(SessionState::LivePendingAck).unwrap(),
        ScopeOwner::Session
    );
    assert!(record.next_owner(SessionState::Live).is_err());
    record.owner = ScopeOwner::Session;
    assert!(record.validate().is_err());
    record.state = SessionState::LivePendingAck;
    record.completion = Some(completion(&b));
    assert!(record.validate().is_ok());
    record.owner = ScopeOwner::OpeningJob;
    assert!(record.validate().is_err());
    record.owner = ScopeOwner::Session;
    let original = completion(&b);
    let receipt = w::Receipt {
        reply: w::DeviceResponse {
            protocol_version: w::VERSION,
            request_id: original.request_id.clone(),
            agent_id: original.agent_id.clone(),
            payload: w::MutationReply::Complete(w::Ack { accepted: true }),
        },
        original,
    };
    assert!(record.check_ack(&receipt).is_ok());
    let mut wrong = receipt.clone();
    wrong.original.deadline += 1;
    assert!(record.check_ack(&wrong).is_err());
    let mut wrong = receipt.clone();
    wrong.reply.request_id = id("other");
    assert!(record.check_ack(&wrong).is_err());
    record.state = SessionState::Unknown;
    assert!(record.check_ack(&receipt).is_err());
    assert!(record.next_owner(SessionState::Live).is_err());
    assert_eq!(
        record.next_owner(SessionState::Stopping).unwrap(),
        ScopeOwner::Session
    );
}

#[test]
fn only_exact_terminal_open_can_transfer() {
    let b = binding();
    let mut envelope = completion(&b);
    assert!(b.check_completion(&envelope).is_ok());
    let w::Mutation::Complete(c) = &mut envelope.payload else {
        panic!("completion");
    };
    c.timestamp = 180;
    assert_eq!(
        b.check_completion(&envelope).unwrap_err().code,
        ErrorCode::Expired
    );
    let mut envelope = completion(&b);
    let w::Mutation::Complete(c) = &mut envelope.payload else {
        panic!("completion");
    };
    c.body = w::CompletionBody::Succeeded(w::OperationResult::TerminalOpened {
        session_id: id("wrong"),
        expires_at: 400,
    });
    assert!(b.check_completion(&envelope).is_err());
    let mut finite = b;
    finite.opening.request.operation = w::Operation::Ping;
    assert!(finite.check_completion(&envelope).is_err());
}

#[test]
fn stop_requires_exact_independent_evidence() {
    let b = binding();
    let mut evidence = SessionStopEvidence {
        binding: b.clone(),
        sealed_empty: true,
        root_reaped: true,
        cleanup_observed: false,
    };
    assert!(evidence.validate_for(&b).is_err());
    evidence.cleanup_observed = true;
    assert!(evidence.validate_for(&b).is_ok());
    evidence.binding.scope.generation = id("wrong");
    assert!(evidence.validate_for(&b).is_err());
}

mod admission {
    use super::*;
    use llmd_agent::{
        v2::{
            Admission, AuthorizedIntent, DurableStoreV2, IntentDecisionV2, LocalPolicyV2,
            PolicyGrant, RecoveryRecordV2,
        },
        BoxFuture, Clock,
    };
    use llmd_protocol::Result;
    use llmd_security::{Cancellation, Control};
    use std::{
        future::Future,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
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
    struct Store(Mutex<Option<SessionRecord>>);
    impl SessionStore for Store {
        fn reserve<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            binding: &'a SessionBinding,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let mut record = self.0.lock().unwrap();
                if record.is_some() {
                    return Err(ErrorCode::Conflict.into());
                }
                *record = Some(SessionRecord {
                    binding: binding.clone(),
                    state: SessionState::Reserved,
                    owner: ScopeOwner::OpeningJob,
                    completion: None,
                });
                Ok(())
            })
        }

        fn lookup<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, SessionRecord> {
            Box::pin(async {
                self.0
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or(ErrorCode::Unavailable.into())
            })
        }
    }

    struct Watchdog;
    impl SessionWatchdog for Watchdog {
        fn allocate(&self, _: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
            let b = binding();
            Ok(SessionIdentifiers {
                session_id: b.session_id,
                scope: b.scope,
            })
        }
    }

    struct NoReceipt;
    impl SessionReceiptSource for NoReceipt {}

    struct Disabled;
    impl SessionStore for Disabled {}

    #[test]
    fn only_remote_fresh_intent_and_policy_mint_and_revocation_is_sticky() {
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
        let session = SessionAdmission {
            policy: &policy,
            environment: &Environment,
            store: &store,
            watchdog: &Watchdog,
            receipts: &NoReceipt,
        };
        let offline = ready(admission.authorize(b.actor.clone(), b.opening.clone())).unwrap();
        assert!(matches!(
            ready(session.reserve(&offline)),
            Err(e) if e.code == ErrorCode::Forbidden
        ));
        assert!(store.0.lock().unwrap().is_none());
        let remote = ready(admission.authorize_claim(b.actor.clone(), b.opening.clone())).unwrap();
        let disabled = SessionAdmission {
            store: &Disabled,
            ..session
        };
        assert!(matches!(
            ready(disabled.reserve(&remote)),
            Err(e) if e.code == ErrorCode::Unavailable
        ));
        let mut grant = ready(session.reserve(&remote)).unwrap();
        assert!(matches!(
            ready(session.reserve(&remote)),
            Err(e) if e.code == ErrorCode::Conflict
        ));
        policy.0.store(true, Ordering::SeqCst);
        assert_eq!(
            ready(grant.prepared(&remote)).unwrap_err().code,
            ErrorCode::Forbidden
        );
        policy.0.store(false, Ordering::SeqCst);
        assert_eq!(
            ready(grant.prepared(&remote)).unwrap_err().code,
            ErrorCode::UnknownOutcome
        );
    }
}

#[test]
fn live_binding_has_no_elapsed_limit_but_checks_control_and_policy_end() {
    let mut b = binding();
    b.opening.request.operation = w::Operation::TerminalOpenLive {
        profile_id: id("personal-shell"),
        rows: 24,
        cols: 80,
    };
    b.lifetime = SessionLifetime::Live { policy_end: None };
    b.validate().unwrap();
    let current = SessionObservation {
        boot: b.boot.clone(),
        broker: b.broker.clone(),
        wall_ms: b.issued_wall_ms + 600_000,
        monotonic_ms: b.issued_monotonic_ms + 600_000,
        heartbeat_age_ms: Some(1),
        accepting: true,
        clock_certain: true,
    };
    b.check_observation(&current, &current).unwrap();
    assert!(matches!(
        b.opened_result(),
        w::OperationResult::TerminalOpenedLive {
            policy_end_at: None,
            ..
        }
    ));
    let stale = SessionObservation {
        heartbeat_age_ms: Some(30_000),
        ..current.clone()
    };
    assert!(b.check_observation(&current, &stale).is_err());
    b.lifetime = SessionLifetime::Live {
        policy_end: Some(SessionEnd {
            wall_ms: current.wall_ms,
            monotonic_ms: current.monotonic_ms,
        }),
    };
    assert!(b.check_observation(&current, &current).is_err());
    b.lifetime = SessionLifetime::Bounded(SessionEnd {
        wall_ms: 400,
        monotonic_ms: 320,
    });
    assert!(b.validate().is_err());
}
