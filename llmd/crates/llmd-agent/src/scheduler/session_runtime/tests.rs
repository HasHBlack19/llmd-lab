use super::*;
use llmd_protocol::{JobId, LeaseId};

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
        lifetime: crate::session::SessionLifetime::Bounded(crate::session::SessionEnd {
            wall_ms: 400,
            monotonic_ms: 320,
        }),
    }
}

#[test]
fn live_routes_only_exact_session_or_inert_status() {
    let b = binding();
    let read = job(
        "read",
        w::Operation::TerminalRead {
            session_id: b.session_id.clone(),
            cursor: 0,
            max_bytes: 4,
        },
    );
    assert!(route_allowed(Some(&b), &b.actor, &read).unwrap());
    assert!(route_allowed(None, &b.actor, &read).is_err());
    assert!(route_allowed(Some(&b), &id("other"), &read).is_err());
    assert!(route_allowed(Some(&b), &b.actor, &b.opening).is_err());
    assert!(route_allowed(None, &b.actor, &b.opening).unwrap());
    assert!(!route_allowed(Some(&b), &b.actor, &job("ping", w::Operation::Ping)).unwrap());
    assert!(route_allowed(
        Some(&b),
        &b.actor,
        &job("echo", w::Operation::Echo { text: "x".into() })
    )
    .is_err());
}

#[test]
fn original_lease_expiry_is_not_session_expiry() {
    let b = binding();
    let first = SessionObservation {
        boot: b.boot.clone(),
        broker: b.broker.clone(),
        wall_ms: 100,
        monotonic_ms: 20,
        heartbeat_age_ms: Some(0),
        accepting: true,
        clock_certain: true,
    };
    let mut later = SessionObservation {
        wall_ms: 220,
        monotonic_ms: 140,
        ..first.clone()
    };
    assert!(b.check_observation(&first, &later).is_ok());
    later.heartbeat_age_ms = Some(30_000);
    assert!(b.check_observation(&first, &later).is_err());
    later.heartbeat_age_ms = Some(0);
    later.monotonic_ms = 320;
    assert!(b.check_observation(&first, &later).is_err());
}

#[test]
fn dropped_tick_revokes_local_control_not_stop_proof() {
    let stop = StopControl {
        control: llmd_security::Control::enabled_for_offline(),
        cancellation: llmd_security::Cancellation::default(),
    };
    assert!(stop.control.accepting());
    {
        let _guard = TickGuard::new(Some(stop.clone()));
    }
    assert!(!stop.control.accepting());
    assert_eq!(stop.stop_state(), w::StopState::StopRequested);
}

struct Observer(Mutex<SessionObservation>);

impl crate::session::SessionEnvironment for Observer {
    fn observe(&self) -> Result<SessionObservation> {
        Ok(self.0.lock().unwrap().clone())
    }
}

struct Policy(std::sync::atomic::AtomicBool);

impl crate::session::SessionPolicy for Policy {
    fn current(&self, _: &SessionBinding) -> Result<()> {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            Err(E::Forbidden.into())
        } else {
            Ok(())
        }
    }
}

struct Watchdog;

impl crate::session::SessionWatchdog for Watchdog {}

#[test]
fn supervisor_revocation_stays_disabled_after_policy_recovers() {
    let b = binding();
    let environment = Observer(Mutex::new(SessionObservation {
        boot: b.boot.clone(),
        broker: b.broker.clone(),
        wall_ms: 100,
        monotonic_ms: 20,
        heartbeat_age_ms: Some(0),
        accepting: true,
        clock_certain: true,
    }));
    let policy = Policy(std::sync::atomic::AtomicBool::new(false));
    let supervisor = SessionSupervisor {
        watched: Arc::new(Mutex::new(None)),
        policy: &policy,
        environment: &environment,
        watchdog: &Watchdog,
        stop: StopControl {
            control: llmd_security::Control::enabled_for_offline(),
            cancellation: llmd_security::Cancellation::default(),
        },
    };
    supervisor.watch(&b).unwrap();
    {
        let mut observation = environment.0.lock().unwrap();
        observation.wall_ms = 220;
        observation.monotonic_ms = 140;
    }
    supervisor.check().unwrap();
    policy.0.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(supervisor.check().is_err());
    policy.0.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(supervisor.check().is_err());
    assert_eq!(supervisor.stop.stop_state(), w::StopState::StopRequested);
}

struct Feed(Mutex<Vec<RequestId>>);

impl HeartbeatFeed for Feed {
    fn accepted(
        &self,
        _: &RequestId,
        receipt: &w::Receipt,
        _: &SessionObservation,
        _: &SessionObservation,
    ) -> Result<()> {
        let mut seen = self.0.lock().unwrap();
        if seen.contains(&receipt.original.request_id) {
            return Err(E::Conflict.into());
        }
        seen.push(receipt.original.request_id.clone());
        Ok(())
    }
}

struct Inert;
impl crate::session::SessionStore for Inert {}
impl crate::session::SessionReceiptSource for Inert {}
impl SessionRoute for Inert {
    fn prepare<'a>(
        &'a self,
        _: &'a AuthorizedIntent<'_>,
        _: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn launch<'a>(
        &'a self,
        _: &'a AuthorizedIntent<'_>,
        _: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn action<'a>(
        &'a self,
        _: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }
}

#[test]
fn heartbeat_feed_rejects_replay_and_clock_rollback() {
    let b = binding();
    let environment = Observer(Mutex::new(SessionObservation {
        boot: b.boot,
        broker: b.broker,
        wall_ms: 100,
        monotonic_ms: 20,
        heartbeat_age_ms: None,
        accepting: true,
        clock_certain: true,
    }));
    let policy = Policy(std::sync::atomic::AtomicBool::new(false));
    let feed = Feed(Mutex::new(Vec::new()));
    let mut runtime = SessionRuntime::new(
        SessionAdmission {
            policy: &policy,
            environment: &environment,
            store: &Inert,
            watchdog: &Watchdog,
            receipts: &Inert,
        },
        &Inert,
        StopControl {
            control: llmd_security::Control::enabled_for_offline(),
            cancellation: llmd_security::Cancellation::default(),
        },
    );
    runtime.set_heartbeat_feed(&feed);
    let sample = runtime.heartbeat_sample().unwrap();
    let mut request = w::DeviceRequest {
        protocol_version: w::VERSION,
        request_id: id("heartbeat"),
        agent_id: b.opening.request.agent_id,
        deadline: 150,
        payload: w::Mutation::Heartbeat(w::Heartbeat {
            capabilities: vec![w::OperationKind::Ping],
            accepting: true,
        }),
    };
    let ack = w::HeartbeatAck {
        server_time: 100,
        cancel_jobs: Vec::new(),
    };
    runtime
        .accept_heartbeat(&b.actor, &request, &ack, sample.clone())
        .unwrap();
    assert!(runtime
        .accept_heartbeat(&b.actor, &request, &ack, sample.clone())
        .is_err());
    request.request_id = id("next");
    environment.0.lock().unwrap().monotonic_ms = 19;
    assert!(runtime
        .accept_heartbeat(&b.actor, &request, &ack, sample.clone())
        .is_err());
    {
        let mut now = environment.0.lock().unwrap();
        now.monotonic_ms = 21;
        now.wall_ms = 30_100;
    }
    assert!(runtime
        .accept_heartbeat(&b.actor, &request, &ack, sample)
        .is_err());
    assert_eq!(feed.0.lock().unwrap().as_slice(), &[id("heartbeat")]);
}
