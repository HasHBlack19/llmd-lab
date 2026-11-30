use llmd_agent::{
    session::*,
    v2::{
        Admission, DurableStoreV2, IntentDecisionV2, LocalPolicyV2, PolicyGrant, RecoveryRecordV2,
    },
    BoxFuture, Clock,
};
use llmd_cli::admin::session_policy::*;
use llmd_protocol::{v2 as w, AgentId, ErrorCode, JobId, LeaseId, RequestId, Result};
use llmd_security::{Cancellation, Control};
use std::{os::unix::net::UnixStream, sync::Mutex};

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
            profile_id: id("personal-shell"),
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

struct Environment(Mutex<SessionObservation>);

impl SessionEnvironment for Environment {
    fn observe(&self) -> Result<SessionObservation> {
        Ok(self.0.lock().unwrap().clone())
    }
}

struct TestClock(u64);
impl Clock for TestClock {
    fn now(&self) -> u64 {
        self.0
    }
}

fn config() -> OrdinaryConfig {
    OrdinaryConfig {
        actor: id("actor"),
        agent: AgentId::new("agent").unwrap(),
        generation: id("policy"),
        boot: id("boot"),
        broker: id("broker"),
        ordinary_uid: 1001,
        operator_uid: 1002,
        agent_uid: 1003,
        lifetime: OrdinaryLifetime::Bounded {
            expires_at: 500,
            max_ttl_ms: 300,
        },
    }
}

#[test]
fn current_checks_exact_identity_and_generation() {
    let env = Environment(Mutex::new(observation()));
    let policy = OrdinaryPolicy::new(config(), &env).unwrap();
    let b = binding();
    assert!(policy.current(&b).is_ok());
    let mut later = observation();
    later.wall_ms = 220;
    later.monotonic_ms = 140;
    *env.0.lock().unwrap() = later;
    assert!(policy.current(&b).is_ok());
    for invalid in [
        SessionBinding {
            actor: id("other"),
            ..b.clone()
        },
        SessionBinding {
            policy_generation: id("old"),
            ..b.clone()
        },
        SessionBinding {
            broker: id("other"),
            ..b.clone()
        },
    ] {
        assert!(policy.current(&invalid).is_err());
    }
    let mut wrong = b.clone();
    if let w::Operation::TerminalOpen { profile_id, .. } = &mut wrong.opening.request.operation {
        *profile_id = id("root");
    }
    assert!(policy.current(&wrong).is_err());
    let mut wrong = b.clone();
    wrong.opening.request.agent_id = AgentId::new("other").unwrap();
    wrong.scope.agent_id = wrong.opening.request.agent_id.clone();
    assert!(policy.current(&wrong).is_err());
}

#[test]
fn expiry_rollback_and_stale_link() {
    for change in [0, 1, 2, 3] {
        let env = Environment(Mutex::new(observation()));
        let policy = OrdinaryPolicy::new(config(), &env).unwrap();
        let b = binding();
        assert!(policy.current(&b).is_ok());
        {
            let mut now = env.0.lock().unwrap();
            match change {
                0 => now.wall_ms = 400,
                1 => now.wall_ms = 99,
                2 => now.heartbeat_age_ms = Some(30_000),
                _ => now.monotonic_ms = 320,
            }
        }
        assert!(policy.current(&b).is_err());
    }
    let env = Environment(Mutex::new(observation()));
    let policy = OrdinaryPolicy::new(config(), &env).unwrap();
    assert!(policy.current(&binding()).is_ok());
    env.0.lock().unwrap().clock_certain = false;
    assert!(policy.current(&binding()).is_err());
    *env.0.lock().unwrap() = observation();
    assert!(policy.current(&binding()).is_err());
}

#[test]
fn bad_configuration_denied() {
    let env = Environment(Mutex::new(observation()));
    for c in [
        OrdinaryConfig {
            ordinary_uid: 0,
            ..config()
        },
        OrdinaryConfig {
            operator_uid: config().agent_uid,
            ..config()
        },
        OrdinaryConfig {
            ordinary_uid: config().agent_uid,
            ..config()
        },
        OrdinaryConfig {
            ordinary_uid: config().operator_uid,
            ..config()
        },
        OrdinaryConfig {
            operator_uid: 0,
            ..config()
        },
        OrdinaryConfig {
            agent_uid: 0,
            ..config()
        },
        OrdinaryConfig {
            lifetime: OrdinaryLifetime::Bounded {
                expires_at: 500,
                max_ttl_ms: MAX_SESSION_TTL_MS + 1,
            },
            ..config()
        },
    ] {
        assert!(OrdinaryPolicy::new(c, &env).is_err());
    }
}

struct FixturePolicy;
impl LocalPolicyV2 for FixturePolicy {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
        Ok(PolicyGrant {
            actor: actor.clone(),
            job: job.clone(),
            expires_at: 180,
        })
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

#[test]
fn approve_checks_intent_profile_actor_and_ttl() {
    let env = Environment(Mutex::new(observation()));
    let policy = OrdinaryPolicy::new(config(), &env).unwrap();
    let b = binding();
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let admission = Admission {
        agent: &b.opening.request.agent_id,
        policy: &FixturePolicy,
        store: &JobStore,
        clock: &TestClock(100),
        control: &control,
        cancellation: &cancellation,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let intent = runtime
        .block_on(admission.authorize_claim(b.actor.clone(), b.opening.clone()))
        .unwrap();
    assert_eq!(
        policy.approve_open(&intent).unwrap().generation,
        id("policy")
    );
    let wrong = runtime
        .block_on(admission.authorize_claim(id("other"), b.opening.clone()))
        .unwrap();
    assert!(policy.approve_open(&wrong).is_err());
    for (profile, ttl) in [
        ("root", 300),
        ("ordinary", 300),
        ("ordinary-fixture", 300),
        ("personal-shell", 301),
    ] {
        let mut job = b.opening.clone();
        job.request.operation = w::Operation::TerminalOpen {
            profile_id: id(profile),
            rows: 24,
            cols: 80,
            ttl_ms: ttl,
        };
        let wrong = runtime
            .block_on(admission.authorize_claim(b.actor.clone(), job))
            .unwrap();
        assert!(policy.approve_open(&wrong).is_err());
    }
    let short = OrdinaryPolicy::new(
        OrdinaryConfig {
            lifetime: OrdinaryLifetime::Bounded {
                expires_at: 399,
                max_ttl_ms: 300,
            },
            ..config()
        },
        &env,
    )
    .unwrap();
    assert!(short.approve_open(&intent).is_err());
}

struct Stop {
    expected: SessionBinding,
    requests: Mutex<u32>,
}
impl ScopedSessionStop for Stop {
    fn request_stop(&self, expected: &SessionBinding) -> Result<()> {
        if expected != &self.expected {
            return Err(ErrorCode::Conflict.into());
        }
        *self.requests.lock().unwrap() += 1;
        Ok(())
    }
}

#[test]
fn operator_peer_scope_revoke_and_stop_after_expiry() {
    let (socket, _other) = UnixStream::pair().unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let env = Environment(Mutex::new(observation()));
    let b = binding();
    let backend = Stop {
        expected: b.clone(),
        requests: Mutex::new(0),
    };
    let mut c = config();
    c.agent_uid = if uid == 1003 { 1004 } else { 1003 };
    c.ordinary_uid = if uid == 1001 { 1005 } else { 1001 };
    c.operator_uid = if uid == 1002 { 1006 } else { 1002 };
    let wrong = OrdinaryPolicy::new(c, &env).unwrap();
    assert!(
        SessionOperator::authenticate(&wrong, &socket, &TestClock(100), 500, &backend).is_err()
    );
    if uid == 0 {
        // Root is deliberately never a positive operator fixture.
        return;
    }
    let mut c = config();
    c.agent_uid = if uid == 1003 { 1004 } else { 1003 };
    c.ordinary_uid = if uid == 1001 { 1005 } else { 1001 };
    c.operator_uid = uid;
    let policy = OrdinaryPolicy::new(c, &env).unwrap();
    let clock = TestClock(100);
    assert!(SessionOperator::authenticate(&policy, &socket, &clock, 100, &backend).is_err());
    let operator = SessionOperator::authenticate(&policy, &socket, &clock, 500, &backend).unwrap();
    assert!(policy.current(&b).is_ok());
    operator.revoke().unwrap();
    assert!(policy.current(&b).is_err());
    assert_eq!(*backend.requests.lock().unwrap(), 0);
    env.0.lock().unwrap().wall_ms = 400;
    let mut other = b.clone();
    other.scope.generation = id("other");
    assert!(operator.request_stop(&other).is_err());
    operator.request_stop(&b).unwrap();
    assert_eq!(*backend.requests.lock().unwrap(), 1);
}

// Explicit inert broker: exposes lexical admission, never allocates a scope
// or produces successful effect/stop evidence.
struct LexicalBroker;

impl llmd_process::session::IndependentBroker for LexicalBroker {
    fn allocate(&self, _: &llmd_agent::v2::AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
        Err(ErrorCode::Unavailable.into())
    }
    fn prepare<'a>(
        &'a self,
        _: &'a SessionBinding,
        _: &'a llmd_process::v2::Spec,
    ) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    fn arm<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    fn observe<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    fn start<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, llmd_process::v2::OwnedIo> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    fn stop<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    fn recover_stop<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
}

#[test]
fn canonical_profile_matches_provider_without_ipc() {
    let env = Environment(Mutex::new(observation()));
    let policy = OrdinaryPolicy::new(config(), &env).unwrap();
    let b = binding();
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let admission = Admission {
        agent: &b.opening.request.agent_id,
        policy: &FixturePolicy,
        store: &JobStore,
        clock: &TestClock(100),
        control: &control,
        cancellation: &cancellation,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let intent = rt
        .block_on(admission.authorize_claim(b.actor.clone(), b.opening.clone()))
        .unwrap();
    assert!(policy.approve_open(&intent).is_ok());
    assert_eq!(policy.ordinary_uid(), 1001);
    let provider = llmd_process::session::SessionProvider::explicit(LexicalBroker);
    // Unavailable is the explicit inert broker's response, not success.
    // Forbidden would mean the provider rejected the profile before dispatch.
    assert!(matches!(provider.allocate(&intent), Err(e) if e.code == ErrorCode::Unavailable));
    for profile in ["ordinary", "ordinary-fixture", "root", "Personal-shell"] {
        let mut job = b.opening.clone();
        job.request.operation = w::Operation::TerminalOpen {
            profile_id: id(profile),
            rows: 24,
            cols: 80,
            ttl_ms: 300,
        };
        let wrong = rt
            .block_on(admission.authorize_claim(b.actor.clone(), job))
            .unwrap();
        assert!(matches!(policy.approve_open(&wrong), Err(e) if e.code == ErrorCode::Forbidden));
        assert!(matches!(provider.allocate(&wrong), Err(e) if e.code == ErrorCode::Forbidden));
    }
}

#[test]
fn live_policy_end_and_stale_control_are_irreversible() {
    let mut b = binding();
    b.opening.request.operation = w::Operation::TerminalOpenLive {
        profile_id: id("personal-shell"),
        rows: 24,
        cols: 80,
    };
    b.lifetime = SessionLifetime::Live { policy_end: None };
    let env = Environment(Mutex::new(observation()));
    let policy = OrdinaryPolicy::new(
        OrdinaryConfig {
            lifetime: OrdinaryLifetime::Live {
                policy_end_at: None,
            },
            ..config()
        },
        &env,
    )
    .unwrap();
    assert!(policy.current(&b).is_ok());
    let mut later = observation();
    later.wall_ms += 400_000;
    later.monotonic_ms += 400_000;
    *env.0.lock().unwrap() = later.clone();
    assert!(policy.current(&b).is_ok());
    assert!(policy
        .current(&SessionBinding {
            boot: id("other"),
            ..b.clone()
        })
        .is_err());
    env.0.lock().unwrap().heartbeat_age_ms = Some(30_000);
    assert!(policy.current(&b).is_err());
    *env.0.lock().unwrap() = later;
    assert!(policy.current(&b).is_err());

    let env = Environment(Mutex::new(observation()));
    let end = SessionEnd {
        wall_ms: 500,
        monotonic_ms: 420,
    };
    b.lifetime = SessionLifetime::Live {
        policy_end: Some(end),
    };
    let policy = OrdinaryPolicy::new(
        OrdinaryConfig {
            lifetime: OrdinaryLifetime::Live {
                policy_end_at: Some(end.wall_ms),
            },
            ..config()
        },
        &env,
    )
    .unwrap();
    assert!(policy.current(&b).is_ok());
    env.0.lock().unwrap().monotonic_ms = end.monotonic_ms;
    assert!(policy.current(&b).is_err());
}
