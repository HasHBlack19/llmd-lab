use llmd_protocol::{v2 as w, AgentId, ErrorCode, JobId, LeaseId, RequestId, Stream};
use w::Wire;

fn id(s: &str) -> RequestId {
    RequestId::new(s).unwrap()
}
fn job() -> JobId {
    JobId::new("job").unwrap()
}
fn agent() -> AgentId {
    AgentId::new("agent").unwrap()
}
fn lease() -> w::Lease {
    w::Lease {
        lease_id: LeaseId::new("lease").unwrap(),
        fencing_token: 1,
        expires_at: 100,
    }
}
fn envelope<T>(p: T) -> w::DeviceRequest<T> {
    w::DeviceRequest {
        protocol_version: w::VERSION,
        request_id: id("r"),
        agent_id: agent(),
        deadline: 200,
        payload: p,
    }
}
fn event(seq: u64, stream_seq: u64) -> w::JobEvent {
    w::JobEvent {
        job_id: job(),
        lease: lease(),
        seq,
        timestamp: 1,
        body: w::EventBody::Output(w::OutputChunk {
            seq: stream_seq,
            stream: Stream::Stdout,
            text: "x".into(),
            truncated: false,
        }),
    }
}
#[test]
fn strict_numeric_and_duplicate_vectors() {
    for bad in [
        r#"{"n":-0}"#,
        r#"{"n":-1}"#,
        r#"{"n":1.0}"#,
        r#"{"n":1e0}"#,
        r#"{"n":+1}"#,
        r#"{"n":01}"#,
        r#"{"n":9007199254740992}"#,
        r#"{"a":{"x":1,"\u0078":2}}"#,
        r#"{"a":"\ud800"}"#,
        r#"{"a":"\udc00"}"#,
        r#"{"a":1,"a":1}"#,
    ] {
        assert!(w::strict_json(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(w::strict_json(b"{\"a\":\"\xff\"}").is_err());
    for good in [
        r#"{"n":0}"#,
        r#"{"n":9007199254740991}"#,
        r#"{"a":"-0 1e3 \ud83d\ude00"}"#,
    ] {
        assert!(w::strict_json(good.as_bytes()).is_ok(), "{good}");
    }
    assert_eq!(
        w::strict_json(&vec![b' '; 65537]).unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
}
#[test]
fn exact_shape_and_version() {
    let r = envelope(w::Claim { limit: 1 });
    let bytes = w::encode(&r).unwrap();
    assert_eq!(w::decode::<w::DeviceRequest<w::Claim>>(&bytes).unwrap(), r);
    let s = String::from_utf8(bytes).unwrap();
    for bad in [
        s.replace("\"limit\":1", "\"limit\":1,\"extra\":1"),
        s.replace("\"minor\":2", "\"minor\":1"),
        s.replace("\"limit\":1", "\"limit\":1.0"),
        s.replace("\"limit\":1", "\"limit\":1,\"limit\":1"),
    ] {
        assert!(w::decode::<w::DeviceRequest<w::Claim>>(bad.as_bytes()).is_err());
    }
    assert!(w::decode::<w::Operation>(br#"{"kind":"ping","payload":null}"#).is_err());
    assert!(
        w::decode::<w::Operation>(br#"{"kind":"echo","payload":{"text":"x","extra":0}}"#).is_err()
    );
}
#[test]
fn seq_replay_and_encoded_cap() {
    let e = event(3, 5);
    assert_eq!(
        w::classify_event(&e, None, 1, 1).unwrap(),
        w::SequenceDecision::New
    );
    assert_eq!(
        w::classify_event(&e, Some(&e), 9, 9).unwrap(),
        w::SequenceDecision::Replay
    );
    assert!(w::classify_event(&event(3, 6), Some(&e), 3, 5).is_err());
    assert!(w::classify_event(&e, None, 3, 1).is_err());
    assert!(w::classify_event(&e, None, 1, 5).is_err());
    assert!(event(0, 1).validate().is_err());
    assert!(event(1, 0).validate().is_err());
    let mut e = event(1, 1);
    if let w::EventBody::Output(c) = &mut e.body {
        c.text = "\0".repeat(16384);
    }
    assert!(e.validate().is_ok());
    assert_eq!(
        w::encode(&envelope(e)).unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
}
#[test]
fn exact_echo_and_correlation() {
    let r = w::Request {
        protocol_version: w::VERSION,
        request_id: id("r"),
        agent_id: agent(),
        job_id: job(),
        deadline: 200,
        operation: w::Operation::Echo { text: "abc".into() },
    };
    let mut a = w::Response {
        protocol_version: w::VERSION,
        request_id: id("r"),
        agent_id: agent(),
        job_id: job(),
        outcome: w::Outcome::Success(w::OperationResult::Echo { text: "abc".into() }),
    };
    a.validate_for(&r).unwrap();
    a.outcome = w::Outcome::Success(w::OperationResult::Echo { text: "abd".into() });
    assert!(a.validate_for(&r).is_err());
    a.request_id = id("other");
    assert!(a.validate_for(&r).is_err());
}
#[test]
fn renew_receipt_and_replay_identity() {
    let r = w::Renew {
        job_id: job(),
        old_lease: lease(),
        requested_expires_at: 150,
    };
    let g = w::RenewGrant {
        job_id: job(),
        old_lease: lease(),
        approved_expires_at: 140,
    };
    let original = envelope(w::Mutation::Renew(r.clone()));
    let receipt = w::Receipt {
        original: original.clone(),
        reply: w::DeviceResponse {
            protocol_version: w::VERSION,
            request_id: id("r"),
            agent_id: agent(),
            payload: w::MutationReply::Renew(g.clone()),
        },
    };
    receipt.validate_original(&original).unwrap();
    let q = envelope(w::ReceiptQuery {
        route: w::Route::Renew,
        original_request_id: id("r"),
        job_id: Some(job()),
        lease: Some(lease()),
    });
    receipt.validate_query(&q).unwrap();
    let mut changed = original.clone();
    changed.deadline += 1;
    assert!(!w::same_mutation(&original, &changed));
    assert!(receipt.validate_original(&changed).is_err());
    let leased = w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: id("job-r"),
            agent_id: agent(),
            job_id: job(),
            deadline: 200,
            operation: w::Operation::Ping,
        },
        lease: lease(),
    };
    assert_eq!(
        g.validate_bound(&r, &leased, 99, 145).unwrap().expires_at,
        140
    );
    assert!(g.validate_bound(&r, &leased, 100, 145).is_err());
    assert!(g.validate_bound(&r, &leased, 99, 139).is_err());
}
#[test]
fn heartbeat_and_http_errors() {
    assert!(w::heartbeat_fresh(29999, true));
    assert!(!w::heartbeat_fresh(30000, true));
    assert!(!w::heartbeat_fresh(0, false));
    assert!(w::error_matches_status(400, ErrorCode::UnsupportedVersion));
    assert!(!w::error_matches_status(400, ErrorCode::Conflict));
    assert!(!w::error_matches_status(500, ErrorCode::Internal));
    assert_eq!(w::Route::Reconcile.path(), "/v2/agent/reconcile");
}
#[test]
fn shared_golden_vectors() {
    let raw = include_str!("../../../tests/fixtures/v2/vectors.json");
    let vectors: serde_json::Value = serde_json::from_str(raw).unwrap();
    for row in vectors["strict_json"].as_array().unwrap() {
        let bytes = row["json"].as_str().unwrap().as_bytes();
        assert_eq!(
            w::strict_json(bytes).is_ok(),
            row["valid"].as_bool().unwrap(),
            "{row}"
        );
    }
    let routes = vectors["requests"].as_object().unwrap();
    macro_rules! check {
        ($key:literal,$ty:ty) => {{
            let raw = routes[$key].to_string();
            let parsed = w::decode::<w::DeviceRequest<$ty>>(raw.as_bytes()).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&w::encode(&parsed).unwrap()).unwrap(),
                routes[$key]
            );
        }};
    }
    check!("heartbeat", w::Heartbeat);
    check!("claim", w::Claim);
    check!("events", w::JobEvent);
    check!("complete", w::Completion);
    check!("renew", w::Renew);
    check!("receipt", w::ReceiptQuery);
    check!("reconcile", w::Reconcile);
}

#[test]
fn response_vectors_and_typed_negative_cases() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/v2/vectors.json")).unwrap();
    let responses = vectors["responses"].as_object().unwrap();
    macro_rules! check {
        ($key:literal, $ty:ty) => {{
            let raw = responses[$key].to_string();
            let parsed = w::decode::<w::DeviceResponse<$ty>>(raw.as_bytes()).unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&w::encode(&parsed).unwrap()).unwrap(),
                responses[$key]
            );
        }};
    }
    check!("heartbeat", w::HeartbeatAck);
    check!("claim", w::Claimed);
    check!("events", w::Ack);
    check!("complete", w::Ack);
    check!("renew", w::RenewGrant);
    check!("receipt", w::ReceiptLookup);
    check!("receipt_missing", w::ReceiptLookup);
    check!("reconcile", w::ReconcileAck);
    check!("error_unsupported", w::ErrorBody);
    for row in vectors["typed_negative"].as_array().unwrap() {
        let raw = row["json"].as_str().unwrap().as_bytes();
        let error = match row["type"].as_str().unwrap() {
            "claim" => w::decode::<w::DeviceRequest<w::Claim>>(raw).unwrap_err(),
            "events" => w::decode::<w::DeviceRequest<w::JobEvent>>(raw).unwrap_err(),
            _ => panic!("unknown vector type"),
        };
        assert_eq!(serde_json::to_value(error.code).unwrap(), row["code"]);
    }
}

#[test]
fn local_operation_shape_is_bounded() {
    for url in [
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/fixture/page",
    ] {
        let b = w::BrowserBatch {
            timeout_ms: 100,
            actions: vec![w::BrowserAction::Navigate { url: url.into() }],
        };
        assert!(b.validate().is_ok());
    }
    for url in [
        "http://127.0.0.1:8080@evil.invalid/",
        "http://127.0.0.1:8080/../x",
        "http://127.0.0.1:8080//x",
        "http://127.0.0.1:8080/x?y",
        "http://127.0.0.1:0/",
    ] {
        let b = w::BrowserBatch {
            timeout_ms: 100,
            actions: vec![w::BrowserAction::Navigate { url: url.into() }],
        };
        assert!(b.validate().is_err());
    }
    for path in ["../secret", "/root", ".llmd-stage-x", "a//b"] {
        assert!(w::Operation::FilesStat {
            root: id("root"),
            path: path.into(),
        }
        .validate()
        .is_err());
    }
}

#[test]
fn live_terminal_wire_is_explicit_and_correlated() {
    let raw = br#"{"kind":"terminal_open_live","payload":{"profile_id":"personal-shell","rows":24,"cols":80}}"#;
    let open = w::decode::<w::Operation>(raw).unwrap();
    assert_eq!(open.kind(), w::OperationKind::TerminalOpenLive);
    assert_eq!(w::encode(&open).unwrap(), raw);
    let result =
        br#"{"kind":"terminal_opened_live","payload":{"session_id":"s","policy_end_at":null}}"#;
    let opened = w::decode::<w::OperationResult>(result).unwrap();
    assert_eq!(w::encode(&opened).unwrap(), result);
    opened.validate_for(&open).unwrap();
    let bounded = w::Operation::TerminalOpen {
        profile_id: id("personal-shell"),
        rows: 24,
        cols: 80,
        ttl_ms: 300_000,
    };
    let old_result = w::OperationResult::TerminalOpened {
        session_id: id("s"),
        expires_at: 300_001,
    };
    assert!(opened.validate_for(&bounded).is_err());
    assert!(old_result.validate_for(&open).is_err());
    old_result.validate_for(&bounded).unwrap();
    for bad in [
        r#"{"kind":"terminal_opened_live","payload":{"session_id":"s"}}"#,
        r#"{"kind":"terminal_opened_live","payload":{"session_id":"s","policy_end_at":0}}"#,
        r#"{"kind":"terminal_opened_live","payload":{"session_id":"s","policy_end_at":9007199254740992}}"#,
        r#"{"kind":"terminal_opened_live","payload":{"session_id":"s","policy_end_at":null,"expires_at":1}}"#,
    ] {
        assert!(w::decode::<w::OperationResult>(bad.as_bytes()).is_err());
    }
    for bad in [
        r#"{"kind":"terminal_open_live","payload":{"profile_id":"personal-shell","rows":24,"cols":80,"ttl_ms":300000}}"#,
        r#"{"kind":"terminal_open_live","payload":{"profile_id":"personal-shell","rows":0,"cols":80}}"#,
    ] {
        assert!(w::decode::<w::Operation>(bad.as_bytes()).is_err());
    }
}
