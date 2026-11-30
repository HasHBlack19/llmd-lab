//! Independent downstream tests of the frozen public API, not production tests.
use llmd_agent::{Agent, AuditEvent, AuditPhase, AuditSink, Clock, Config, ExecutionContext};
use llmd_protocol::*;
use llmd_security::{Authorization, Cancellation, Control, DenyAll, OfflineOnly, Origin, Policy};
use std::sync::{Arc, Mutex};

const REQUEST: &[u8] = include_bytes!("../../fixtures/echo-request.json");
const RESPONSE: &[u8] = include_bytes!("../../fixtures/echo-response.json");
const CONFIG: &[u8] = include_bytes!("../../fixtures/config.json");

fn request() -> Request {
    decode(REQUEST).unwrap()
}

fn lease() -> Lease {
    Lease {
        lease_id: LeaseId::new("lease-1").unwrap(),
        fencing_token: 1,
        expires_at: 150,
    }
}

fn err<T: std::fmt::Debug>(result: Result<T>, expected: ErrorCode) {
    assert_eq!(result.unwrap_err().code, expected);
}

#[derive(Clone, Copy)]
struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

#[derive(Clone, Default)]
struct Audit {
    records: Arc<Mutex<Vec<AuditEvent>>>,
    fail_at: Option<usize>,
}

impl AuditSink for Audit {
    fn record(&self, event: &AuditEvent) -> Result<()> {
        let mut records = self.records.lock().unwrap();
        if self.fail_at == Some(records.len()) {
            return Err(ErrorCode::Internal.into());
        }
        records.push(event.clone());
        Ok(())
    }
}

fn rejected(response: Response, expected: ErrorCode) {
    assert_eq!(response.outcome, Outcome::Error(expected.into()));
}

#[test]
fn golden_round_trip_and_offline_dispatch() {
    let req = request();
    let expected: Response = decode(RESPONSE).unwrap();
    let config = Config::from_json(CONFIG).unwrap();
    req.validate(100).unwrap();
    expected.validate_for(&req).unwrap();
    for (original, encoded) in [
        (REQUEST, encode(&req).unwrap()),
        (RESPONSE, encode(&expected).unwrap()),
        (CONFIG, encode(&config).unwrap()),
    ] {
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(original).unwrap(),
            serde_json::from_slice::<serde_json::Value>(&encoded).unwrap()
        );
    }
    let audit = Audit::default();
    let mut agent = Agent::new(
        config,
        FixedClock(100),
        OfflineOnly,
        audit.clone(),
        Control::enabled_for_offline(),
    )
    .unwrap();
    assert_eq!(
        agent.dispatch_offline(&req, &Cancellation::default()),
        expected
    );
    let records = audit.records.lock().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].phase, AuditPhase::Attempt);
    assert_eq!(records[1].phase, AuditPhase::Succeeded);
    assert_eq!(records[0].job_id, req.job_id);
}

#[test]
fn malformed_and_oversized_json() {
    for bytes in [
        b"{".as_slice(),
        b"null".as_slice(),
        b"[]".as_slice(),
        b"\xff".as_slice(),
        b"{} {}".as_slice(),
    ] {
        err(decode::<Request>(bytes), ErrorCode::InvalidRequest);
    }
    let mut raw: serde_json::Value = serde_json::from_slice(REQUEST).unwrap();
    raw["extra"] = serde_json::json!(true);
    err(
        decode::<Request>(&serde_json::to_vec(&raw).unwrap()),
        ErrorCode::InvalidRequest,
    );
    raw.as_object_mut().unwrap().remove("extra");
    raw["operation"]["kind"] = serde_json::json!("unknown");
    err(
        decode::<Request>(&serde_json::to_vec(&raw).unwrap()),
        ErrorCode::InvalidRequest,
    );
    let duplicate = String::from_utf8(REQUEST.to_vec()).unwrap().replacen(
        '{',
        r#"{"request_id":"duplicate","#,
        1,
    );
    err(
        decode::<Request>(duplicate.as_bytes()),
        ErrorCode::InvalidRequest,
    );

    let exact = "a".repeat(MAX_JSON_BYTES - 2);
    let bytes = encode(&exact).unwrap();
    assert_eq!(bytes.len(), MAX_JSON_BYTES);
    assert_eq!(decode::<String>(&bytes).unwrap(), exact);
    err(
        encode(&"a".repeat(MAX_JSON_BYTES - 1)),
        ErrorCode::QuotaExceeded,
    );
    err(
        decode::<Request>(&vec![b' '; MAX_JSON_BYTES + 1]),
        ErrorCode::QuotaExceeded,
    );
}

#[test]
fn utf8_and_escaped_envelopes() {
    let mut req = request();
    req.operation = Operation::Echo {
        text: "é".repeat(MAX_ECHO_BYTES / 2),
    };
    req.validate(100).unwrap();
    req.operation = Operation::Echo {
        text: "é".repeat(MAX_ECHO_BYTES / 2 + 1),
    };
    err(req.validate(100), ErrorCode::QuotaExceeded);
    // Decoded output fits 16 KiB, but NUL requires six encoded bytes each.
    let mut chunk = OutputChunk {
        seq: 1,
        stream: Stream::Stdout,
        text: "\0".repeat(MAX_OUTPUT_BYTES),
        truncated: false,
    };
    chunk.validate().unwrap();
    let make_event = |chunk| DeviceRequest {
        protocol_version: VERSION,
        request_id: req.request_id.clone(),
        agent_id: req.agent_id.clone(),
        deadline: 200,
        payload: JobEvent {
            job_id: req.job_id.clone(),
            lease: lease(),
            seq: 1,
            timestamp: 100,
            body: EventBody::Output(chunk),
        },
    };
    let envelope = make_event(chunk.clone());
    envelope.payload.validate_shape().unwrap();
    err(encode(&envelope), ErrorCode::QuotaExceeded);
    chunk.text = "é".repeat(MAX_OUTPUT_BYTES / 2);
    let envelope = make_event(chunk.clone());
    let encoded = encode(&envelope).unwrap();
    assert!(encoded.len() <= MAX_JSON_BYTES);
    assert_eq!(
        decode::<DeviceRequest<JobEvent>>(&encoded).unwrap(),
        envelope
    );
    chunk.text.push('a');
    err(chunk.validate(), ErrorCode::QuotaExceeded);
}

#[test]
fn identity_version_and_deadline() {
    for id in ["", "../x", "a b", "é", "a/b", "a\nb"] {
        err(AgentId::new(id), ErrorCode::InvalidRequest);
        err(RequestId::new(id), ErrorCode::InvalidRequest);
        err(JobId::new(id), ErrorCode::InvalidRequest);
        err(LeaseId::new(id), ErrorCode::InvalidRequest);
    }
    assert!(AgentId::new("a".repeat(MAX_ID_BYTES)).is_ok());
    err(
        AgentId::new("a".repeat(MAX_ID_BYTES + 1)),
        ErrorCode::InvalidRequest,
    );
    let mut req = request();
    req.validate(199).unwrap();
    err(req.validate(200), ErrorCode::Expired);
    req.protocol_version.minor += 1;
    err(req.validate(100), ErrorCode::UnsupportedVersion);

    let req = request();
    let expected: Response = decode(RESPONSE).unwrap();
    let mut response = expected.clone();
    response.agent_id = AgentId::new("other").unwrap();
    err(response.validate_for(&req), ErrorCode::Conflict);
    response = expected.clone();
    response.job_id = JobId::new("other").unwrap();
    err(response.validate_for(&req), ErrorCode::Conflict);
    response = expected;
    response.request_id = RequestId::new("other").unwrap();
    err(response.validate_for(&req), ErrorCode::Conflict);
    response.request_id = req.request_id.clone();
    response.outcome = Outcome::Success(OperationResult::Pong);
    err(response.validate_for(&req), ErrorCode::Conflict);

    let device = DeviceRequest {
        protocol_version: VERSION,
        request_id: req.request_id,
        agent_id: req.agent_id,
        deadline: 200,
        payload: Claim { limit: 1 },
    };
    let mut ack = DeviceResponse {
        protocol_version: VERSION,
        request_id: device.request_id.clone(),
        agent_id: device.agent_id.clone(),
        payload: Ack { accepted: true },
    };
    ack.validate_for(&device).unwrap();
    ack.request_id = RequestId::new("wrong").unwrap();
    err(ack.validate_for(&device), ErrorCode::Conflict);
    ack.request_id = device.request_id.clone();
    ack.agent_id = AgentId::new("wrong").unwrap();
    err(ack.validate_for(&device), ErrorCode::Conflict);
}

#[test]
fn claim_lease_and_heartbeat_limits() {
    let req = request();
    let agent = req.agent_id.clone();
    let claim = Claim { limit: 1 };
    let mut leased = LeasedJob {
        request: req,
        lease: lease(),
    };
    let claimed = |job| Claimed { jobs: vec![job] };
    claimed(leased.clone())
        .validate(&agent, &claim, 149)
        .unwrap();
    err(
        claimed(leased.clone()).validate(&agent, &claim, 150),
        ErrorCode::Expired,
    );
    err(
        claimed(leased.clone()).validate(&AgentId::new("other").unwrap(), &claim, 100),
        ErrorCode::Forbidden,
    );
    err(Claim { limit: 0 }.validate(), ErrorCode::QuotaExceeded);
    err(Claim { limit: 2 }.validate(), ErrorCode::QuotaExceeded);
    err(
        Claimed {
            jobs: vec![leased.clone(), leased.clone()],
        }
        .validate(&agent, &claim, 100),
        ErrorCode::QuotaExceeded,
    );
    leased.lease.fencing_token = 0;
    err(
        claimed(leased).validate(&agent, &claim, 100),
        ErrorCode::InvalidRequest,
    );
    err(
        Heartbeat {
            capabilities: vec![OperationKind::Ping; 2],
            accepting: true,
        }
        .validate(),
        ErrorCode::InvalidRequest,
    );
    err(
        HeartbeatAck {
            server_time: 100,
            cancel_jobs: vec![JobId::new("a").unwrap(), JobId::new("b").unwrap()],
        }
        .validate(),
        ErrorCode::QuotaExceeded,
    );
}

#[test]
fn complete_transition_matrix() {
    use JobState::*;
    let states = [
        Queued,
        Leased,
        Running,
        Succeeded,
        Failed,
        Cancelled,
        TimedOut,
        UnknownOutcome,
    ];
    let allowed = [
        (Queued, Leased),
        (Queued, Cancelled),
        (Queued, TimedOut),
        (Leased, Running),
        (Leased, Failed),
        (Leased, Cancelled),
        (Leased, TimedOut),
        (Leased, UnknownOutcome),
        (Running, Succeeded),
        (Running, Failed),
        (Running, Cancelled),
        (Running, TimedOut),
        (Running, UnknownOutcome),
    ];
    for from in states {
        assert_eq!(
            from.is_terminal(),
            ![Queued, Leased, Running].contains(&from)
        );
        for to in states {
            assert_eq!(
                from.can_transition_to(to),
                allowed.contains(&(from, to)),
                "{from:?} -> {to:?}"
            );
        }
    }
}

#[test]
fn negative_authorization_and_audit_fail_closed() {
    let req = request();
    let config = Config::from_json(CONFIG).unwrap();
    let ctx = Authorization {
        origin: Origin::AuthenticatedDevice,
        agent_id: &req.agent_id,
        operation: OperationKind::Echo,
    };
    err(OfflineOnly.authorize(&ctx), ErrorCode::Forbidden);
    err(DenyAll.authorize(&ctx), ErrorCode::Forbidden);
    let mut agent = Agent::new(
        config.clone(),
        FixedClock(100),
        DenyAll,
        Audit::default(),
        Control::enabled_for_offline(),
    )
    .unwrap();
    rejected(
        agent.dispatch_offline(&req, &Cancellation::default()),
        ErrorCode::Forbidden,
    );
    let mut agent = Agent::new(
        Config::new(req.agent_id.clone()),
        FixedClock(100),
        OfflineOnly,
        Audit::default(),
        Control::enabled_for_offline(),
    )
    .unwrap();
    rejected(
        agent.dispatch_offline(&req, &Cancellation::default()),
        ErrorCode::Forbidden,
    );
    let mut agent = Agent::new(
        config.clone(),
        FixedClock(100),
        OfflineOnly,
        Audit::default(),
        Control::default(),
    )
    .unwrap();
    rejected(
        agent.dispatch_offline(&req, &Cancellation::default()),
        ErrorCode::Forbidden,
    );
    let mut other = req.clone();
    other.agent_id = AgentId::new("other").unwrap();
    let mut agent = Agent::new(
        config.clone(),
        FixedClock(100),
        OfflineOnly,
        Audit::default(),
        Control::enabled_for_offline(),
    )
    .unwrap();
    rejected(
        agent.dispatch_offline(&other, &Cancellation::default()),
        ErrorCode::Forbidden,
    );
    for fail_at in [0, 1] {
        let audit = Audit {
            fail_at: Some(fail_at),
            ..Audit::default()
        };
        let mut agent = Agent::new(
            config.clone(),
            FixedClock(100),
            OfflineOnly,
            audit.clone(),
            Control::enabled_for_offline(),
        )
        .unwrap();
        rejected(
            agent.dispatch_offline(&req, &Cancellation::default()),
            ErrorCode::Unavailable,
        );
        assert_eq!(audit.records.lock().unwrap().len(), fail_at);
    }
}

#[test]
fn cancellation_and_checkpoint_are_not_containment() {
    let req = request();
    let control = Control::enabled_for_offline();
    let cancel = Cancellation::default();
    let clock = FixedClock(100);
    let ctx = ExecutionContext::for_offline_fixture(&req, &clock, &control, &cancel);
    ctx.checkpoint().unwrap();
    cancel.clone().request();
    err(ctx.checkpoint(), ErrorCode::Cancelled);
    let config = Config::from_json(CONFIG).unwrap();
    let mut agent = Agent::new(
        config,
        clock,
        OfflineOnly,
        Audit::default(),
        control.clone(),
    )
    .unwrap();
    rejected(agent.dispatch_offline(&req, &cancel), ErrorCode::Cancelled);
    control.clone().disable();
    err(ctx.checkpoint(), ErrorCode::Forbidden);
    let fresh = Control::enabled_for_offline();
    let fresh_cancel = Cancellation::default();
    let late = FixedClock(200);
    let ctx = ExecutionContext::for_offline_fixture(&req, &late, &fresh, &fresh_cancel);
    err(ctx.checkpoint(), ErrorCode::Expired);
    // This test asserts only cooperative local state, not actual process stop.
}

#[test]
fn config_rejects_limits_and_duplicate_operations() {
    let mut config = Config::from_json(CONFIG).unwrap();
    config.max_active_jobs = 2;
    err(config.validate(), ErrorCode::InvalidRequest);
    config.max_active_jobs = 1;
    config.http_timeout_ms = 99;
    err(config.validate(), ErrorCode::InvalidRequest);
    config.http_timeout_ms = 5000;
    config.allowed_operations = vec![OperationKind::Ping; 2];
    err(config.validate(), ErrorCode::InvalidRequest);
    config.allowed_operations.clear();
    config.max_echo_bytes = MAX_ECHO_BYTES + 1;
    err(config.validate(), ErrorCode::InvalidRequest);
}
