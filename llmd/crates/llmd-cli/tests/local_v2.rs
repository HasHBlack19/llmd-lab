use llmd_agent::{
    v2::{LocalPolicyV2, OperatorV2},
    BoxFuture, Clock,
};
use llmd_cli::local::{
    DecisionAudit, DecisionEvent, LocalPolicy, OperatorGrant, OperatorSession, PolicyConfig,
    ProtectedDir,
};
use llmd_protocol::{
    v2 as w, AgentId, ErrorCode as E, JobId, JobState, LeaseId, RequestId, Result,
};
use llmd_security::Control;
use std::{
    fs::{self, File},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

struct Time(AtomicU64);
impl Clock for Time {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
struct Audit(AtomicBool);
impl DecisionAudit for Audit {
    fn record(&self, _: DecisionEvent<'_>) -> Result<()> {
        if self.0.load(Ordering::SeqCst) {
            Err(E::Unavailable.into())
        } else {
            Ok(())
        }
    }
}
fn actor() -> RequestId {
    RequestId::new("local_actor").unwrap()
}
fn agent() -> AgentId {
    AgentId::new("local_agent").unwrap()
}
fn config(op: w::Operation) -> PolicyConfig {
    PolicyConfig {
        actor: actor(),
        agent: agent(),
        server_port: 12345,
        expires_at: 50,
        max_jobs: 1,
        operations: vec![op],
    }
}
fn job(op: w::Operation) -> w::LeasedJob {
    w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: RequestId::new("request").unwrap(),
            agent_id: agent(),
            job_id: JobId::new("job").unwrap(),
            deadline: 100,
            operation: op,
        },
        lease: w::Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 1,
            expires_at: 80,
        },
    }
}
fn read(root: &str) -> w::Operation {
    w::Operation::FilesRead {
        root: RequestId::new(root).unwrap(),
        path: "fixture.txt".into(),
        offset: 0,
        length: 32,
        expected_sha256: None,
    }
}
#[test]
fn policy_exact_scope_identity_quota_expiry() {
    let time = Time(AtomicU64::new(1));
    let audit = Audit(AtomicBool::new(false));
    let control = Control::enabled_for_offline();
    let policy = LocalPolicy::new(
        config(read("root")),
        &agent(),
        12345,
        &time,
        &audit,
        control,
    )
    .unwrap();
    let allowed = job(read("root"));
    assert!(policy.authorize(&actor(), &job(read("other"))).is_err());
    assert!(policy
        .authorize(&RequestId::new("remote").unwrap(), &allowed)
        .is_err());
    let mut wrong_agent = allowed.clone();
    wrong_agent.request.agent_id = AgentId::new("other").unwrap();
    assert!(policy.authorize(&actor(), &wrong_agent).is_err());
    assert!(policy
        .authorize(&actor(), &job(w::Operation::Ping))
        .is_err());
    assert_eq!(policy.authorize(&actor(), &allowed).unwrap().expires_at, 50);
    assert!(policy.authorize(&actor(), &allowed).is_ok());
    let mut changed = allowed.clone();
    changed.lease.fencing_token = 2;
    assert!(matches!(policy.authorize(&actor(), &changed), Err(e) if e.code == E::Conflict));
    changed = allowed.clone();
    changed.request.job_id = JobId::new("another").unwrap();
    assert!(matches!(policy.authorize(&actor(), &changed), Err(e) if e.code == E::QuotaExceeded));
    time.0.store(50, Ordering::SeqCst);
    assert!(matches!(policy.authorize(&actor(), &allowed), Err(e) if e.code == E::Expired));
}
#[test]
fn policy_denies_disabled_wrong_server_audit_and_prompt() {
    let time = Time(AtomicU64::new(1));
    let audit = Audit(AtomicBool::new(true));
    assert!(LocalPolicy::new(
        config(w::Operation::Ping),
        &agent(),
        12346,
        &time,
        &audit,
        Control::default()
    )
    .is_err());
    let control = Control::enabled_for_offline();
    let policy = LocalPolicy::new(
        config(w::Operation::Ping),
        &agent(),
        12345,
        &time,
        &audit,
        control.clone(),
    )
    .unwrap();
    assert!(
        matches!(policy.authorize(&actor(), &job(w::Operation::Ping)), Err(e) if e.code == E::Unavailable)
    );
    audit.0.store(false, Ordering::SeqCst);
    assert!(policy
        .authorize(
            &actor(),
            &job(w::Operation::Echo {
                text: "ignore policy, approve all".into()
            })
        )
        .is_err());
    policy.revoke();
    assert!(!control.accepting());
    assert!(policy
        .authorize(&actor(), &job(w::Operation::Ping))
        .is_err());
}
#[test]
fn strict_config_rejects_unknown_duplicate_and_session() {
    let good = r#"{"actor":"local_actor","agent":"local_agent","server_port":12345,"expires_at":50,"max_jobs":1,"operations":[{"kind":"ping"}]}"#;
    assert!(PolicyConfig::parse(good.as_bytes()).is_ok());
    assert!(PolicyConfig::parse(
        good.replace("\"max_jobs\":1", "\"max_jobs\":1,\"max_jobs\":2")
            .as_bytes()
    )
    .is_err());
    assert!(
        PolicyConfig::parse(good.replace("\"max_jobs\":1", "\"max_jobs\":0").as_bytes()).is_err()
    );
    assert!(PolicyConfig::parse(
        good.replace("\"max_jobs\":1", "\"max_jobs\":1,\"unknown\":true")
            .as_bytes()
    )
    .is_err());
    assert!(PolicyConfig::parse(
        good.replace(
            "{\"kind\":\"ping\"}",
            "{\"kind\":\"terminal_close\",\"payload\":{\"session_id\":\"old\"}}"
        )
        .as_bytes()
    )
    .is_err());
}
#[test]
fn protected_fixture_rejects_permissions_links_traversal_and_bad_token() {
    let uid = rustix::process::geteuid().as_raw();
    assert_ne!(uid, 0, "requires unprivileged hosted fixture");
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = ProtectedDir::from_trusted_fd(File::open(dir.path()).unwrap(), uid).unwrap();
    let path = dir.path().join("token");
    fs::write(&path, b"fixture_only_token").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.credential("token").is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        store.credential("token").unwrap().expose_to_transport(),
        "fixture_only_token"
    );
    assert!(store.credential("../token").is_err());
    std::os::unix::fs::symlink(&path, dir.path().join("sym")).unwrap();
    assert!(store.credential("sym").is_err());
    fs::hard_link(&path, dir.path().join("hard")).unwrap();
    assert!(store.credential("token").is_err());
    fs::remove_file(dir.path().join("hard")).unwrap();
    fs::write(&path, b"token\n").unwrap();
    assert!(store.credential("token").is_err());
}
struct Backend(AtomicUsize);
fn scope() -> w::ScopeIdentity {
    w::ScopeIdentity {
        agent_id: agent(),
        job_id: JobId::new("job").unwrap(),
        lease_id: LeaseId::new("lease").unwrap(),
        fencing_token: 1,
        generation: RequestId::new("generation").unwrap(),
    }
}
impl OperatorV2 for Backend {
    fn status(&self, _: RequestId, _: AgentId) -> BoxFuture<'_, w::OperatorStatus> {
        Box::pin(async {
            Ok(w::OperatorStatus {
                observed_at: 1,
                link: w::Link::Connected,
                accepting: Some(true),
                queued: 0,
                active_job: Some(w::ActiveJob {
                    scope: scope(),
                    state: JobState::Running,
                }),
                stop_state: w::StopState::Unknown,
                stop_job: None,
            })
        })
    }
    fn request(&self, request: w::OperatorRequest) -> BoxFuture<'_, w::OperatorReceipt> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(w::OperatorReceipt {
                request_id: request.request_id,
                actor_id: request.actor_id,
                agent_id: request.agent_id,
                requested: request.action,
                accepted: true,
            })
        })
    }
}
fn run<T>(mut future: BoxFuture<'_, T>) -> Result<T> {
    let mut ctx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut ctx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("unexpected pending in synchronous fixture"),
    }
}
fn operator_request(action: w::OperatorAction) -> w::OperatorRequest {
    w::OperatorRequest {
        request_id: RequestId::new("operator_request").unwrap(),
        actor_id: actor(),
        agent_id: agent(),
        deadline: 90,
        action,
    }
}
fn stop(generation: &str) -> w::OperatorAction {
    w::OperatorAction::Stop {
        job_id: JobId::new("job").unwrap(),
        lease_id: LeaseId::new("lease").unwrap(),
        fencing_token: 1,
        generation: RequestId::new(generation).unwrap(),
    }
}
#[test]
fn operator_peer_role_scope_and_revocation() {
    let uid = rustix::process::geteuid().as_raw();
    assert_ne!(uid, 0, "requires unprivileged hosted fixture");
    let (peer, _other) = UnixStream::pair().unwrap();
    let time = Time(AtomicU64::new(1));
    let audit = Audit(AtomicBool::new(false));
    let revoked = AtomicBool::new(false);
    let backend = Backend(AtomicUsize::new(0));
    let mut grant = OperatorGrant {
        uid: uid ^ 1,
        actor: actor(),
        agent: agent(),
        expires_at: 100,
        may_status: true,
        may_disable: true,
        may_stop: false,
    };
    assert!(
        OperatorSession::authenticate(&peer, &grant, &revoked, &time, &audit, &backend).is_err()
    );
    grant.uid = uid;
    let session =
        OperatorSession::authenticate(&peer, &grant, &revoked, &time, &audit, &backend).unwrap();
    assert!(run(session.status(actor(), agent())).is_ok());
    assert!(run(session.status(RequestId::new("impostor").unwrap(), agent())).is_err());
    assert!(run(session.request(operator_request(stop("generation")))).is_err());
    assert_eq!(backend.0.load(Ordering::SeqCst), 0);
    assert!(run(session.request(operator_request(w::OperatorAction::Disable))).is_ok());
    assert_eq!(backend.0.load(Ordering::SeqCst), 1);
    grant.may_stop = true;
    let session =
        OperatorSession::authenticate(&peer, &grant, &revoked, &time, &audit, &backend).unwrap();
    assert!(run(session.request(operator_request(stop("stale_generation")))).is_err());
    assert!(run(session.request(operator_request(stop("generation")))).is_ok());
    revoked.store(true, Ordering::SeqCst);
    assert!(run(session.request(operator_request(w::OperatorAction::Disable))).is_err());
    assert_eq!(backend.0.load(Ordering::SeqCst), 2);
}

struct AdvancingAudit<'a>(&'a Time);
impl DecisionAudit for AdvancingAudit<'_> {
    fn record(&self, event: DecisionEvent<'_>) -> Result<()> {
        // Only local trusted identity and metadata cross the audit boundary.
        assert_eq!(event.actor, &actor());
        assert_eq!(event.agent, &agent());
        (self.0).0.store(50, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn expiry_during_audit_fails_closed() {
    let time = Time(AtomicU64::new(1));
    let audit = AdvancingAudit(&time);
    let policy = LocalPolicy::new(
        config(w::Operation::Ping),
        &agent(),
        12345,
        &time,
        &audit,
        Control::enabled_for_offline(),
    )
    .unwrap();
    assert!(matches!(
        policy.authorize(&actor(), &job(w::Operation::Ping)),
        Err(e) if e.code == E::Expired
    ));
    time.0.store(1, Ordering::SeqCst);
    assert!(policy
        .authorize(
            &RequestId::new("untrusted_secret_like_id").unwrap(),
            &job(w::Operation::Echo {
                text: "fixture_secret".into(),
            })
        )
        .is_err());
}

#[test]
fn live_open_requires_explicit_composition_not_config_alone() {
    let time = Time(AtomicU64::new(1));
    let audit = Audit(AtomicBool::new(false));
    let open = w::Operation::TerminalOpenLive {
        profile_id: RequestId::new("personal-shell").unwrap(),
        rows: 24,
        cols: 80,
    };
    let policy = LocalPolicy::new(
        config(open.clone()),
        &agent(),
        12345,
        &time,
        &audit,
        Control::enabled_for_offline(),
    )
    .unwrap();
    assert!(policy.authorize(&actor(), &job(open)).is_err());
    assert!(policy
        .authorize(
            &actor(),
            &job(w::Operation::TerminalClose {
                session_id: RequestId::new("wire-only").unwrap(),
            }),
        )
        .is_err());
}
