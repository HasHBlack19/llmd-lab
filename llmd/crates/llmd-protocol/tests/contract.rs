use llmd_protocol::*;

fn request() -> Request {
    Request {
        protocol_version: VERSION,
        request_id: RequestId::new("request-1").unwrap(),
        agent_id: AgentId::new("offline").unwrap(),
        job_id: JobId::new("job-1").unwrap(),
        deadline: 200,
        operation: Operation::Echo {
            text: "hello".into(),
        },
    }
}

#[test]
fn round_trip_and_wire_shape() {
    let req = request();
    let bytes = encode(&req).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["operation"]["kind"], "echo");
    assert_eq!(json["operation"]["payload"]["text"], "hello");
    assert_eq!(decode::<Request>(&bytes).unwrap(), req);
    assert!(req.validate(199).is_ok());
}

#[test]
fn strict_version_deadline_and_id() {
    let mut req = request();
    assert_eq!(req.validate(200).unwrap_err().code, ErrorCode::Expired);
    req.protocol_version.major = 1;
    assert_eq!(
        req.validate(100).unwrap_err().code,
        ErrorCode::UnsupportedVersion
    );
    assert!(AgentId::new("../x").is_err());
    assert!(decode::<AgentId>(br#""""#).is_err());
    assert!(AgentId::new("a".repeat(MAX_ID_BYTES + 1)).is_err());
}

#[test]
fn unknown_and_extra_fields_rejected() {
    assert!(decode::<Operation>(br#"{"kind":"shell","payload":{}}"#).is_err());
    assert!(
        decode::<Operation>(br#"{"kind":"echo","payload":{"text":"x","extra":true}}"#).is_err()
    );
    assert!(decode::<Version>(br#"{"major":0,"minor":1,"extra":true}"#).is_err());
}

#[test]
fn byte_caps_and_output() {
    assert_eq!(
        decode::<Request>(&vec![b' '; MAX_JSON_BYTES + 1])
            .unwrap_err()
            .code,
        ErrorCode::QuotaExceeded
    );
    assert_eq!(
        encode(&"x".repeat(MAX_JSON_BYTES)).unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    let op = Operation::Echo {
        text: "é".repeat(MAX_ECHO_BYTES / 2 + 1),
    };
    assert_eq!(op.validate().unwrap_err().code, ErrorCode::QuotaExceeded);
    let chunk = OutputChunk {
        seq: 0,
        stream: Stream::Stdout,
        text: "x".repeat(MAX_OUTPUT_BYTES + 1),
        truncated: false,
    };
    assert!(chunk.validate().is_err());
}

#[test]
fn claim_binding_and_lease() {
    let req = request();
    let agent = req.agent_id.clone();
    let mut claimed = Claimed {
        jobs: vec![LeasedJob {
            request: req,
            lease: Lease {
                lease_id: LeaseId::new("lease").unwrap(),
                fencing_token: 1,
                expires_at: 150,
            },
        }],
    };
    let claim = Claim { limit: 1 };
    assert!(claimed.validate(&agent, &claim, 100).is_ok());
    assert_eq!(
        claimed.validate(&agent, &claim, 150).unwrap_err().code,
        ErrorCode::Expired
    );
    claimed.jobs[0].request.agent_id = AgentId::new("other").unwrap();
    assert_eq!(
        claimed.validate(&agent, &claim, 100).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert!(Claim { limit: 0 }.validate().is_err());
    assert!(Claim { limit: 2 }.validate().is_err());
}

#[test]
fn terminal_is_immutable_and_ambiguous_not_requeued() {
    use JobState::*;
    for state in [Succeeded, Failed, Cancelled, TimedOut, UnknownOutcome] {
        assert!(state.is_terminal());
        for next in [
            Queued,
            Leased,
            Running,
            Succeeded,
            Failed,
            Cancelled,
            TimedOut,
            UnknownOutcome,
        ] {
            assert!(!state.can_transition_to(next));
        }
    }
    assert!(Leased.can_transition_to(UnknownOutcome));
    assert!(!Leased.can_transition_to(Queued));
    assert!(Running.can_transition_to(Succeeded));
}

#[test]
fn device_response_must_match_request() {
    let req = DeviceRequest {
        protocol_version: VERSION,
        request_id: RequestId::new("r").unwrap(),
        agent_id: AgentId::new("a").unwrap(),
        deadline: 10,
        payload: Claim { limit: 1 },
    };
    let mut reply = DeviceResponse {
        protocol_version: VERSION,
        request_id: req.request_id.clone(),
        agent_id: req.agent_id.clone(),
        payload: Claimed { jobs: vec![] },
    };
    assert!(reply.validate_for(&req).is_ok());
    reply.agent_id = AgentId::new("b").unwrap();
    assert_eq!(
        reply.validate_for(&req).unwrap_err().code,
        ErrorCode::Conflict
    );
}

#[test]
fn golden_fixture_and_correlated_response() {
    let req: Request = decode(include_bytes!("../../../tests/fixtures/echo-request.json")).unwrap();
    let response: Response =
        decode(include_bytes!("../../../tests/fixtures/echo-response.json")).unwrap();
    assert!(req.validate(100).is_ok());
    assert!(response.validate_for(&req).is_ok());
    for (original, encoded) in [
        (
            include_bytes!("../../../tests/fixtures/echo-request.json").as_slice(),
            encode(&req).unwrap(),
        ),
        (
            include_bytes!("../../../tests/fixtures/echo-response.json").as_slice(),
            encode(&response).unwrap(),
        ),
    ] {
        let expected: serde_json::Value = serde_json::from_slice(original).unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(actual, expected);
    }
    assert_eq!(
        response.outcome,
        Outcome::Success(OperationResult::Echo {
            text: "fixture".into()
        })
    );
    let mut wrong = response;
    wrong.job_id = JobId::new("different").unwrap();
    assert_eq!(
        wrong.validate_for(&req).unwrap_err().code,
        ErrorCode::Conflict
    );
}

#[test]
fn heartbeat_and_event_bounds() {
    assert!(Heartbeat {
        capabilities: vec![OperationKind::Ping, OperationKind::Ping],
        accepting: true,
    }
    .validate()
    .is_err());
    assert!(HeartbeatAck {
        server_time: 100,
        cancel_jobs: vec![JobId::new("a").unwrap(), JobId::new("b").unwrap()],
    }
    .validate()
    .is_err());
    let completion = Completion {
        job_id: JobId::new("j").unwrap(),
        lease: Lease {
            lease_id: LeaseId::new("l").unwrap(),
            fencing_token: 0,
            expires_at: 200,
        },
        timestamp: 100,
        body: CompletionBody::Cancelled,
    };
    assert!(completion.validate_shape().is_err());
}
