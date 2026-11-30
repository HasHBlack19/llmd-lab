use llmd_agent::session::{SessionBinding, SessionObservation, SessionStopEvidence};
use llmd_process::session::{GuardState, WatchdogGuard};
use llmd_protocol::{v2 as w, AgentId, JobId, LeaseId, RequestId};

fn id(s: &str) -> RequestId {
    RequestId::new(s).unwrap()
}

fn fixture() -> (SessionBinding, SessionObservation) {
    let opening = w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: id("open"),
            agent_id: AgentId::new("agent").unwrap(),
            job_id: JobId::new("open").unwrap(),
            deadline: 200,
            operation: w::Operation::TerminalOpen {
                profile_id: id("personal-shell"),
                rows: 24,
                cols: 80,
                ttl_ms: 300,
            },
        },
        lease: w::Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 1,
            expires_at: 180,
        },
    };
    let binding = SessionBinding {
        actor: id("actor"),
        session_id: id("session"),
        scope: w::ScopeIdentity {
            agent_id: opening.request.agent_id.clone(),
            job_id: opening.request.job_id.clone(),
            lease_id: opening.lease.lease_id.clone(),
            fencing_token: 1,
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
    };
    let observation = SessionObservation {
        boot: id("boot"),
        broker: id("broker"),
        wall_ms: 100,
        monotonic_ms: 20,
        heartbeat_age_ms: Some(0),
        accepting: true,
        clock_certain: true,
    };
    (binding, observation)
}

#[test]
fn exact_scope_and_one_attempt() {
    let (b, o) = fixture();
    let mut guard = WatchdogGuard::prepared(b.clone(), o).unwrap();
    let mut wrong = b.clone();
    wrong.scope.generation = id("replacement");
    assert!(guard.arm(&wrong).is_err());
    assert!(guard.begin_start(&b, 175).is_err());
    guard.arm(&b).unwrap();
    guard.begin_start(&b, 175).unwrap();
    assert!(guard.begin_start(&b, 175).is_err());
    guard.running(&b).unwrap();
    assert!(guard.arm(&b).is_err());
    assert!(guard.require_stop(&wrong).is_err());
    assert_eq!(guard.state(), GuardState::Running);
    guard.require_stop(&b).unwrap();
    assert!(guard.running(&b).is_err());
}

#[test]
fn live_session_outlasts_opening_job_but_not_ttl() {
    let (b, mut o) = fixture();
    let mut guard = WatchdogGuard::prepared(b.clone(), o.clone()).unwrap();
    guard.arm(&b).unwrap();
    guard.begin_start(&b, 175).unwrap();
    guard.running(&b).unwrap();
    o.wall_ms = 220;
    o.monotonic_ms = 140;
    assert!(guard.tick(Some(o.clone()), true));
    o.monotonic_ms = 320;
    assert!(!guard.tick(Some(o), true));
    assert_eq!(guard.state(), GuardState::StopRequired);
}

#[test]
fn independent_control_model_is_irreversible() {
    let (b, o) = fixture();
    let cases = [
        (None, true),
        (Some(o.clone()), false),
        (
            Some(SessionObservation {
                heartbeat_age_ms: Some(30_000),
                ..o.clone()
            }),
            true,
        ),
        (
            Some(SessionObservation {
                clock_certain: false,
                ..o.clone()
            }),
            true,
        ),
        (
            Some(SessionObservation {
                boot: id("new-boot"),
                ..o.clone()
            }),
            true,
        ),
        (
            Some(SessionObservation {
                wall_ms: 99,
                ..o.clone()
            }),
            true,
        ),
        (
            Some(SessionObservation {
                wall_ms: 400,
                ..o.clone()
            }),
            true,
        ),
    ];
    for (sample, policy) in cases {
        let mut guard = WatchdogGuard::prepared(b.clone(), o.clone()).unwrap();
        guard.arm(&b).unwrap();
        assert!(!guard.tick(sample, policy));
        assert!(!guard.tick(Some(o.clone()), true));
        assert!(guard.begin_start(&b, 175).is_err());
    }
}

#[test]
fn expired_opening_never_starts_and_evidence_is_exact() {
    let (b, mut o) = fixture();
    let mut guard = WatchdogGuard::prepared(b.clone(), o.clone()).unwrap();
    guard.arm(&b).unwrap();
    o.wall_ms = 180;
    assert!(guard.tick(Some(o), true));
    assert!(guard.begin_start(&b, 175).is_err());
    assert_eq!(guard.state(), GuardState::StopRequired);
    let mut proof = SessionStopEvidence {
        binding: b.clone(),
        sealed_empty: true,
        root_reaped: false,
        cleanup_observed: true,
    };
    assert!(proof.validate_for(&b).is_err());
    proof.root_reaped = true;
    proof.binding.scope.generation = id("other");
    assert!(proof.validate_for(&b).is_err());
}
