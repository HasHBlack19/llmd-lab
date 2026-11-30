use llmd_agent::*;
use llmd_protocol::*;
use llmd_security::*;
use std::sync::Mutex;

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        100
    }
}

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEvent>>);

impl AuditSink for &Audit {
    fn record(&self, event: &AuditEvent) -> Result<()> {
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }
}

fn req() -> Request {
    Request {
        protocol_version: VERSION,
        request_id: RequestId::new("r").unwrap(),
        agent_id: AgentId::new("a").unwrap(),
        job_id: JobId::new("j").unwrap(),
        deadline: 101,
        operation: Operation::Ping,
    }
}

fn error(code: ErrorCode) -> Outcome {
    Outcome::Error(code.into())
}

#[test]
fn defaults_deny_even_with_permissive_offline_policy() {
    let req = req();
    let audit = Audit::default();
    let mut agent = Agent::new(
        Config::new(req.agent_id.clone()),
        FixedClock,
        OfflineOnly,
        &audit,
        Control::enabled_for_offline(),
    )
    .unwrap();
    assert_eq!(
        agent
            .dispatch_offline(&req, &Cancellation::default())
            .outcome,
        error(ErrorCode::Forbidden)
    );
}

#[test]
fn dispatch_and_local_checks() {
    let mut req = req();
    let audit = Audit::default();
    let mut config = Config::offline_demo(req.agent_id.clone());
    config.max_echo_bytes = 4;
    let mut agent = Agent::new(
        config,
        FixedClock,
        OfflineOnly,
        &audit,
        Control::enabled_for_offline(),
    )
    .unwrap();
    let cancel = Cancellation::default();
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        Outcome::Success(OperationResult::Pong)
    );
    req.operation = Operation::Echo {
        text: "test".into(),
    };
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        Outcome::Success(OperationResult::Echo {
            text: "test".into()
        })
    );
    req.operation = Operation::Echo {
        text: "secret".into(),
    };
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        error(ErrorCode::QuotaExceeded)
    );
    req.operation = Operation::SystemStatus;
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        Outcome::Success(OperationResult::SystemStatus {
            accepting: true,
            active_job_limit: 1
        })
    );
    req.deadline = 100;
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        error(ErrorCode::Expired)
    );
    req.deadline = 101;
    req.agent_id = AgentId::new("b").unwrap();
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        error(ErrorCode::Forbidden)
    );
    req.agent_id = AgentId::new("a").unwrap();
    cancel.request();
    assert_eq!(
        agent.dispatch_offline(&req, &cancel).outcome,
        error(ErrorCode::Cancelled)
    );
    agent.control().disable();
    assert_eq!(
        agent
            .dispatch_offline(&req, &Cancellation::default())
            .outcome,
        error(ErrorCode::Forbidden)
    );
    let events = audit.0.lock().unwrap();
    assert_eq!(events.len(), 16);
    assert!(!format!("{events:?}").contains("secret"));
}

#[test]
fn configuration_rejects_unknown_duplicate_and_unsafe_values() {
    let mut config = Config::offline_demo(AgentId::new("a").unwrap());
    assert_eq!(
        Config::from_json(&encode(&config).unwrap()).unwrap(),
        config
    );
    config.max_active_jobs = 2;
    assert!(config.validate().is_err());
    config.max_active_jobs = 1;
    config.allowed_operations = vec![OperationKind::Ping, OperationKind::Ping];
    assert!(config.validate().is_err());
    assert!(Config::from_json(br#"{"credential":"secret"}"#).is_err());
}

struct BrokenAudit;

impl AuditSink for BrokenAudit {
    fn record(&self, _: &AuditEvent) -> Result<()> {
        Err(ErrorCode::Internal.into())
    }
}

#[test]
fn audit_failure_fails_closed() {
    let req = req();
    let mut agent = Agent::new(
        Config::offline_demo(req.agent_id.clone()),
        FixedClock,
        OfflineOnly,
        BrokenAudit,
        Control::enabled_for_offline(),
    )
    .unwrap();
    assert_eq!(
        agent
            .dispatch_offline(&req, &Cancellation::default())
            .outcome,
        error(ErrorCode::Unavailable)
    );
}

#[test]
fn golden_configuration_fixture() {
    let config = Config::from_json(include_bytes!("../../../tests/fixtures/config.json")).unwrap();
    assert_eq!(
        config,
        Config::offline_demo(AgentId::new("offline").unwrap())
    );
    assert_eq!(
        Config::from_json(&encode(&config).unwrap()).unwrap(),
        config
    );
}
