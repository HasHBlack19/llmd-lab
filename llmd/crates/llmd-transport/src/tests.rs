use super::*;
use llmd_protocol::{
    CompletionBody, EventBody, JobId, Lease, LeaseId, OperationKind, OutputChunk, RequestId,
    Stream, MAX_OUTPUT_BYTES, VERSION,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        1_000
    }
}

fn agent() -> AgentId {
    AgentId::new("fixture-agent").unwrap()
}

fn request<T>(payload: T) -> DeviceRequest<T> {
    DeviceRequest {
        protocol_version: VERSION,
        request_id: RequestId::new("fixture-request").unwrap(),
        agent_id: agent(),
        deadline: 10_000,
        payload,
    }
}

fn heartbeat() -> DeviceRequest<Heartbeat> {
    request(Heartbeat {
        capabilities: vec![OperationKind::Ping],
        accepting: true,
    })
}

fn lease() -> Lease {
    Lease {
        lease_id: LeaseId::new("fixture-lease").unwrap(),
        fencing_token: 1,
        expires_at: 8_000,
    }
}

fn event(text: String) -> DeviceRequest<JobEvent> {
    request(JobEvent {
        job_id: JobId::new("fixture-job").unwrap(),
        lease: lease(),
        seq: 1,
        timestamp: 1_000,
        body: EventBody::Output(OutputChunk {
            seq: 1,
            stream: Stream::Stdout,
            text,
            truncated: false,
        }),
    })
}

fn completion() -> DeviceRequest<Completion> {
    request(Completion {
        job_id: JobId::new("fixture-job").unwrap(),
        lease: lease(),
        timestamp: 1_000,
        body: CompletionBody::Cancelled,
    })
}

fn credentials() -> Credentials {
    Credentials::new(Some("synthetic-platform"), "synthetic-device").unwrap()
}

fn limits() -> Limits {
    Limits {
        connect_ms: 100,
        read_ms: 200,
        total_ms: 1_000,
        heartbeat_attempts: 3,
    }
}

fn transport(origin: &str) -> HttpsTransport {
    HttpsTransport::build(
        origin,
        agent(),
        credentials(),
        Arc::new(FixedClock),
        limits(),
        true,
        None,
    )
    .unwrap()
}

fn envelope(payload: Value) -> Value {
    json!({
        "protocol_version": {"major": 0, "minor": 1},
        "request_id": "fixture-request",
        "agent_id": "fixture-agent",
        "payload": payload
    })
}

fn ack() -> Value {
    envelope(json!({"accepted": true}))
}

fn heartbeat_ack() -> Value {
    envelope(json!({"server_time": 1000, "cancel_jobs": []}))
}

fn http(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    ).into_bytes();
    result.extend_from_slice(body);
    result
}

fn ok(value: &Value) -> Reply {
    Reply::Bytes(http("200 OK", "", &serde_json::to_vec(value).unwrap()))
}

enum Reply {
    Bytes(Vec<u8>),
    Disconnect,
    Stall,
}

struct Seen {
    header: String,
    body: Vec<u8>,
}

async fn read_request(socket: &mut TcpStream) -> Seen {
    let mut bytes = Vec::new();
    let split = loop {
        let mut buf = [0; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() <= MAX_JSON_BYTES + 16384);
        if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let header = String::from_utf8(bytes[..split].to_vec()).unwrap();
    let length = header
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap();
    assert!(length <= MAX_JSON_BYTES);
    while bytes.len() < split + length {
        let mut buf = [0; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    assert_eq!(bytes.len(), split + length);
    Seen {
        header,
        body: bytes.split_off(split),
    }
}

/// Only binds 127.0.0.1 on an ephemeral port. Every accept/read is bounded.
async fn server(replies: Vec<Reply>) -> (String, JoinHandle<Vec<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let mut seen = Vec::new();
        for reply in replies {
            let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            seen.push(
                timeout(Duration::from_secs(2), read_request(&mut socket))
                    .await
                    .unwrap(),
            );
            match reply {
                Reply::Bytes(bytes) => {
                    let _ = timeout(Duration::from_secs(1), socket.write_all(&bytes))
                        .await
                        .unwrap();
                }
                Reply::Disconnect => {}
                Reply::Stall => sleep(Duration::from_millis(350)).await,
            }
        }
        // Covers the maximum first-retry jitter; unexpected retries/redirects fail.
        assert!(timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err());
        seen
    });
    (origin, handle)
}

fn assert_wire<T: Serialize>(seen: &Seen, route: &str, input: &DeviceRequest<T>) {
    assert_eq!(
        seen.header.lines().next().unwrap(),
        format!("POST {route} HTTP/1.1")
    );
    let lower = seen.header.to_ascii_lowercase();
    assert!(lower.contains("\r\nauthorization: bearer synthetic-device\r\n"));
    assert!(lower.contains("\r\noai-sites-authorization: synthetic-platform\r\n"));
    assert!(lower.contains("\r\ncontent-type: application/json\r\n"));
    assert_eq!(seen.body, encode(input).unwrap());
}

#[tokio::test]
async fn four_routes_exact_wire() {
    let (origin, mock) = server(vec![
        ok(&heartbeat_ack()),
        ok(&envelope(json!({"jobs": []}))),
        ok(&ack()),
        ok(&ack()),
    ])
    .await;
    let transport = transport(&origin);
    let h = heartbeat();
    let c = request(Claim { limit: 1 });
    let e = event("fixture".into());
    let f = completion();
    transport.heartbeat(h.clone()).await.unwrap();
    transport.claim(c.clone()).await.unwrap();
    transport.events(e.clone()).await.unwrap();
    transport.complete(f.clone()).await.unwrap();
    let seen = mock.await.unwrap();
    assert_wire(&seen[0], HEARTBEAT, &h);
    assert_wire(&seen[1], CLAIM, &c);
    assert_wire(&seen[2], EVENTS, &e);
    assert_wire(&seen[3], COMPLETE, &f);
}

#[tokio::test]
async fn rejects_wrong_correlation_version_and_semantics() {
    let mut wrong_id = heartbeat_ack();
    wrong_id["request_id"] = json!("other-request");
    let mut wrong_agent = heartbeat_ack();
    wrong_agent["agent_id"] = json!("other-agent");
    let mut wrong_version = heartbeat_ack();
    wrong_version["protocol_version"]["minor"] = json!(2);
    let invalid = envelope(json!({"server_time":1000,"cancel_jobs":["one","two"]}));
    let (origin, mock) = server(vec![
        ok(&wrong_id),
        ok(&wrong_agent),
        ok(&wrong_version),
        ok(&invalid),
    ])
    .await;
    let t = transport(&origin);
    for expected in [
        ErrorCode::Conflict,
        ErrorCode::Conflict,
        ErrorCode::UnsupportedVersion,
        ErrorCode::QuotaExceeded,
    ] {
        assert_eq!(t.heartbeat(heartbeat()).await.unwrap_err().code, expected);
    }
    mock.await.unwrap();
}

#[tokio::test]
async fn validates_claimed_job_shape_identity_expiry_and_limit() {
    let job = json!({
        "request": {
            "protocol_version":{"major":0,"minor":1},
            "request_id":"job-request","agent_id":"fixture-agent",
            "job_id":"fixture-job","deadline":8000,"operation":{"kind":"ping"}
        },
        "lease":{"lease_id":"fixture-lease","fencing_token":1,"expires_at":7000}
    });
    let mut foreign = job.clone();
    foreign["request"]["agent_id"] = json!("other-agent");
    let mut stale = job.clone();
    stale["lease"]["expires_at"] = json!(1000);
    let mut zero_fence = job.clone();
    zero_fence["lease"]["fencing_token"] = json!(0);
    let (origin, mock) = server(vec![
        ok(&envelope(json!({"jobs":[job.clone()]}))),
        ok(&envelope(json!({"jobs":[foreign]}))),
        ok(&envelope(json!({"jobs":[stale]}))),
        ok(&envelope(json!({"jobs":[zero_fence]}))),
        ok(&envelope(json!({"jobs":[job.clone(),job]}))),
    ])
    .await;
    let t = transport(&origin);
    assert_eq!(
        t.claim(request(Claim { limit: 1 }))
            .await
            .unwrap()
            .payload
            .jobs
            .len(),
        1
    );
    for _ in 0..4 {
        assert_eq!(
            t.claim(request(Claim { limit: 1 })).await.unwrap_err().code,
            ErrorCode::UnknownOutcome
        );
    }
    mock.await.unwrap();
}

#[tokio::test]
async fn malformed_json_and_oversized_chunked_body() {
    let malformed = http("200 OK", "", b"{broken");
    let mut chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for _ in 0..17 {
        chunked.extend_from_slice(b"1000\r\n");
        chunked.extend_from_slice(&[b'x'; 4096]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let declared = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n".to_vec();
    let (origin, mock) = server(vec![
        Reply::Bytes(malformed),
        Reply::Bytes(chunked),
        Reply::Bytes(declared),
    ])
    .await;
    let t = transport(&origin);
    for expected in [
        ErrorCode::InvalidRequest,
        ErrorCode::QuotaExceeded,
        ErrorCode::QuotaExceeded,
    ] {
        assert_eq!(t.heartbeat(heartbeat()).await.unwrap_err().code, expected);
    }
    mock.await.unwrap();
}

#[tokio::test]
async fn heartbeat_retries_preserve_entire_envelope() {
    let (origin, mock) = server(vec![
        Reply::Disconnect,
        Reply::Bytes(http("503 Service Unavailable", "", b"synthetic-private")),
        ok(&heartbeat_ack()),
    ])
    .await;
    let h = heartbeat();
    transport(&origin).heartbeat(h.clone()).await.unwrap();
    let seen = mock.await.unwrap();
    for request in &seen {
        assert_wire(request, HEARTBEAT, &h);
    }
}

#[tokio::test]
async fn heartbeat_retry_limit_and_timeout() {
    let (origin, mock) = server(vec![
        Reply::Disconnect,
        Reply::Disconnect,
        Reply::Disconnect,
    ])
    .await;
    assert_eq!(
        transport(&origin)
            .heartbeat(heartbeat())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );
    mock.await.unwrap();
    let (origin, mock) = server(vec![Reply::Stall]).await;
    let mut options = limits();
    options.heartbeat_attempts = 1;
    let t = HttpsTransport::build(
        &origin,
        agent(),
        credentials(),
        Arc::new(FixedClock),
        options,
        true,
        None,
    )
    .unwrap();
    assert_eq!(
        t.heartbeat(heartbeat()).await.unwrap_err().code,
        ErrorCode::TimedOut
    );
    mock.await.unwrap();
}

#[tokio::test]
async fn no_retry_of_ambiguous_claim_event_or_completion() {
    for route in [CLAIM, EVENTS, COMPLETE] {
        let (origin, mock) = server(vec![Reply::Disconnect]).await;
        let t = transport(&origin);
        let err = match route {
            CLAIM => t.claim(request(Claim { limit: 1 })).await.unwrap_err(),
            EVENTS => t.events(event("fixture".into())).await.unwrap_err(),
            _ => t.complete(completion()).await.unwrap_err(),
        };
        assert_eq!(err.code, ErrorCode::UnknownOutcome);
        assert_eq!(mock.await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn explicit_rejections_redacted_redirect_and_negative_ack() {
    let (origin, mock) = server(vec![
        Reply::Bytes(http(
            "401 Unauthorized",
            "",
            b"synthetic-device synthetic-platform",
        )),
        Reply::Bytes(http("403 Forbidden", "", b"synthetic-private")),
        Reply::Bytes(http(
            "307 Temporary Redirect",
            "Location: /must-not-follow\r\n",
            b"",
        )),
        ok(&envelope(json!({"accepted":false}))),
        ok(&envelope(json!({"accepted":false}))),
    ])
    .await;
    let t = transport(&origin);
    let err = t.heartbeat(heartbeat()).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthorized);
    assert!(!format!("{err:?} {err}").contains("synthetic"));
    assert_eq!(
        t.claim(request(Claim { limit: 1 })).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        t.heartbeat(heartbeat()).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    assert_eq!(
        t.events(event("fixture".into())).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        t.complete(completion()).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    let seen = mock.await.unwrap();
    assert_eq!(
        seen[3].header.lines().next().unwrap(),
        "POST /v1/agent/events HTTP/1.1"
    );
}

#[tokio::test]
async fn deadline_and_outgoing_encoded_bounds() {
    let (origin, mock) = server(vec![]).await;
    let t = transport(&origin);
    let mut h = heartbeat();
    h.deadline = 1000;
    assert_eq!(t.heartbeat(h).await.unwrap_err().code, ErrorCode::Expired);
    let mut h = heartbeat();
    h.agent_id = AgentId::new("foreign").unwrap();
    assert_eq!(t.heartbeat(h).await.unwrap_err().code, ErrorCode::Forbidden);
    let mut h = heartbeat();
    h.payload.capabilities.push(OperationKind::Ping);
    assert_eq!(
        t.heartbeat(h).await.unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        t.claim(request(Claim { limit: 2 })).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    // Decoded output satisfies the 16 KiB limit; JSON escapes exceed 64 KiB.
    assert_eq!(
        t.events(event("\0".repeat(MAX_OUTPUT_BYTES)))
            .await
            .unwrap_err()
            .code,
        ErrorCode::QuotaExceeded
    );
    assert!(mock.await.unwrap().is_empty());

    let (origin, mock) = server(vec![Reply::Stall]).await;
    let mut c = request(Claim { limit: 1 });
    c.deadline = 1050;
    assert_eq!(
        transport(&origin).claim(c).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    mock.await.unwrap();
}

#[tokio::test]
async fn rejects_non_https_and_bad_local_configuration() {
    for url in [
        "http://127.0.0.1:12345",
        "https://fixture.invalid/path",
        "https://user:pass@fixture.invalid",
        "https://fixture.invalid/?secret=1",
        "https://fixture.invalid/#fragment",
    ] {
        assert!(
            HttpsTransport::new(url, agent(), credentials(), Arc::new(FixedClock), limits())
                .is_err()
        );
    }
    assert!(Credentials::new(Some("x\r\ny"), "synthetic-device").is_err());
    assert!(Credentials::new(Some("synthetic-device"), "synthetic-device").is_err());
    assert!(Credentials::new(None, "a b").is_err());
    assert!(Credentials::new(None, "").is_err());
    let mut options = limits();
    options.heartbeat_attempts = 5;
    assert!(HttpsTransport::new(
        "https://fixture.invalid",
        agent(),
        credentials(),
        Arc::new(FixedClock),
        options
    )
    .is_err());
}

#[tokio::test]
async fn rejects_invalid_framing_encoding_and_content_type() {
    let malformed = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nnot-hex\r\n".to_vec();
    let compressed = http("200 OK", "Content-Encoding: gzip\r\n", b"synthetic");
    let wrong_type = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec();
    let (origin, mock) = server(vec![
        Reply::Bytes(malformed),
        Reply::Bytes(compressed),
        Reply::Bytes(wrong_type),
    ])
    .await;
    let mut options = limits();
    options.heartbeat_attempts = 1;
    let t = HttpsTransport::build(
        &origin,
        agent(),
        credentials(),
        Arc::new(FixedClock),
        options,
        true,
        None,
    )
    .unwrap();
    assert_eq!(
        t.heartbeat(heartbeat()).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    for _ in 0..2 {
        assert_eq!(
            t.heartbeat(heartbeat()).await.unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }
    mock.await.unwrap();
}

#[tokio::test]
async fn optional_platform_header_is_not_invented() {
    let (origin, mock) = server(vec![ok(&heartbeat_ack())]).await;
    let t = HttpsTransport::build(
        &origin,
        agent(),
        Credentials::new(None, "synthetic-device").unwrap(),
        Arc::new(FixedClock),
        limits(),
        true,
        None,
    )
    .unwrap();
    t.heartbeat(heartbeat()).await.unwrap();
    let seen = mock.await.unwrap();
    let header = seen[0].header.to_ascii_lowercase();
    assert!(header.contains("\r\nauthorization: bearer synthetic-device\r\n"));
    assert!(!header.contains("oai-sites-authorization:"));
}

#[cfg(feature = "fixture-tls")]
#[test]
fn fixture_ca_input_is_bounded() {
    for ca in [
        b"".as_slice(),
        b"not a certificate".as_slice(),
        b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n".as_slice(),
    ] {
        let result = HttpsTransport::new_tls_fixture(
            "https://127.0.0.1:4443",
            agent(),
            Credentials::new(None, "synthetic-device").unwrap(),
            Arc::new(FixedClock),
            limits(),
            ca,
        );
        assert!(matches!(
            result,
            Err(ProtocolError {
                code: ErrorCode::InvalidRequest
            })
        ));
    }
}

fn v2_request<T>(payload: T) -> llmd_protocol::v2::DeviceRequest<T> {
    llmd_protocol::v2::DeviceRequest {
        protocol_version: llmd_protocol::v2::VERSION,
        request_id: RequestId::new("fixture-request").unwrap(),
        agent_id: agent(),
        deadline: 10_000,
        payload,
    }
}

fn v2_response(payload: Value) -> Value {
    json!({
        "protocol_version": {"major": 0, "minor": 2},
        "request_id": "fixture-request",
        "agent_id": "fixture-agent",
        "payload": payload
    })
}

#[tokio::test]
async fn v2_fixed_routes_and_receipts() {
    use llmd_agent::v2::TransportV2;
    use llmd_protocol::v2 as w;
    let old_lease = w::Lease {
        lease_id: LeaseId::new("fixture-lease").unwrap(),
        fencing_token: 1,
        expires_at: 8_000,
    };
    let job_id = JobId::new("fixture-job").unwrap();
    let renew = w::Renew {
        job_id: job_id.clone(),
        old_lease: old_lease.clone(),
        requested_expires_at: 9_000,
    };
    let grant = w::RenewGrant {
        job_id: job_id.clone(),
        old_lease: old_lease.clone(),
        approved_expires_at: 8_500,
    };
    let reconcile = w::Reconcile {
        job_id: job_id.clone(),
        historical_lease: old_lease.clone(),
        outcome: w::ReconcileOutcome::UnknownOutcome,
        reconciliation_id: RequestId::new("reconcile").unwrap(),
    };
    let reconciled = w::ReconcileAck {
        job_id: job_id.clone(),
        historical_lease: old_lease.clone(),
        reconciliation_id: reconcile.reconciliation_id.clone(),
        accepted: true,
    };
    let (origin, mock) = server(vec![
        ok(&v2_response(
            json!({"server_time": 1000, "cancel_jobs": []}),
        )),
        ok(&v2_response(json!({"jobs": []}))),
        ok(&v2_response(json!({"accepted": true}))),
        ok(&v2_response(json!({"accepted": true}))),
        ok(&v2_response(json!(grant))),
        ok(&v2_response(json!({"status": "missing"}))),
        ok(&v2_response(json!(reconciled))),
    ])
    .await;
    let t = transport(&origin);
    t.heartbeat_v2(v2_request(w::Heartbeat {
        capabilities: vec![w::OperationKind::Ping],
        accepting: true,
    }))
    .await
    .unwrap();
    t.claim_v2(v2_request(w::Claim { limit: 1 })).await.unwrap();
    t.events_v2(v2_request(w::JobEvent {
        job_id: job_id.clone(),
        lease: old_lease.clone(),
        seq: 1,
        timestamp: 1000,
        body: w::EventBody::State(llmd_protocol::JobState::Running),
    }))
    .await
    .unwrap();
    t.complete_v2(v2_request(w::Completion {
        job_id: job_id.clone(),
        lease: old_lease.clone(),
        timestamp: 1000,
        body: w::CompletionBody::Cancelled,
    }))
    .await
    .unwrap();
    t.renew_v2(v2_request(renew)).await.unwrap();
    let receipt = t
        .receipt_v2(v2_request(w::ReceiptQuery {
            route: w::Route::Renew,
            original_request_id: RequestId::new("original").unwrap(),
            job_id: Some(job_id),
            lease: Some(old_lease),
        }))
        .await
        .unwrap();
    assert_eq!(receipt.payload, w::ReceiptLookup::Missing);
    t.reconcile_v2(v2_request(reconcile)).await.unwrap();
    let seen = mock.await.unwrap();
    for (s, route) in seen.iter().zip([
        w::Route::Heartbeat,
        w::Route::Claim,
        w::Route::Events,
        w::Route::Complete,
        w::Route::Renew,
        w::Route::Receipt,
        w::Route::Reconcile,
    ]) {
        assert_eq!(
            s.header.lines().next().unwrap(),
            format!("POST {} HTTP/1.1", route.path())
        );
        let header = s.header.to_ascii_lowercase();
        assert!(header.contains("\r\nauthorization: bearer synthetic-device\r\n"));
        assert!(!header.contains("oai-sites-authorization"));
        assert_eq!(
            w::strict_json(&s.body).unwrap()["protocol_version"]["minor"],
            2
        );
    }
}

#[tokio::test]
async fn v2_rejection_requires_typed_correlated_body() {
    use llmd_agent::v2::TransportV2;
    use llmd_protocol::v2 as w;
    let valid = v2_response(json!({"code": "unsupported_version"}));
    let mut wrong = valid.clone();
    wrong["request_id"] = json!("wrong");
    let bad_code = v2_response(json!({"code": "conflict"}));
    let (origin, mock) = server(vec![
        Reply::Bytes(http(
            "400 Bad Request",
            "",
            &serde_json::to_vec(&valid).unwrap(),
        )),
        Reply::Bytes(http(
            "400 Bad Request",
            "",
            &serde_json::to_vec(&wrong).unwrap(),
        )),
        Reply::Bytes(http(
            "400 Bad Request",
            "",
            &serde_json::to_vec(&bad_code).unwrap(),
        )),
        Reply::Bytes(http("400 Bad Request", "", b"{}")),
        Reply::Disconnect,
        ok(&v2_response(json!({"jobs": [], "extra": 0}))),
    ])
    .await;
    let t = transport(&origin);
    for expected in [
        ErrorCode::UnsupportedVersion,
        ErrorCode::UnknownOutcome,
        ErrorCode::UnknownOutcome,
        ErrorCode::UnknownOutcome,
        ErrorCode::UnknownOutcome,
        ErrorCode::UnknownOutcome,
    ] {
        assert_eq!(
            t.claim_v2(v2_request(w::Claim { limit: 1 }))
                .await
                .unwrap_err()
                .code,
            expected
        );
    }
    assert_eq!(mock.await.unwrap().len(), 6);
}

#[tokio::test]
async fn site_v2_dual_headers_and_no_redirect() {
    use llmd_agent::v2::TransportV2;
    use llmd_protocol::v2 as w;
    let (origin, mock) = server(vec![
        ok(&v2_response(json!({"jobs": []}))),
        Reply::Bytes(http(
            "307 Temporary Redirect",
            "Location: /must-not-follow\r\n",
            b"",
        )),
    ])
    .await;
    // Private test-only switch exercises the same send path on loopback.
    let mut t = transport(&origin);
    t.v2_site = true;
    t.claim_v2(v2_request(w::Claim { limit: 1 })).await.unwrap();
    assert_eq!(
        t.claim_v2(v2_request(w::Claim { limit: 1 }))
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    assert_eq!(
        t.heartbeat(heartbeat()).await.unwrap_err().code,
        ErrorCode::Forbidden
    );
    for seen in mock.await.unwrap() {
        let header = seen.header.to_ascii_lowercase();
        assert!(header.contains("\r\nauthorization: bearer synthetic-device\r\n"));
        assert!(header.contains("\r\noai-sites-authorization: synthetic-platform\r\n"));
        assert_eq!(
            seen.header.lines().next().unwrap(),
            "POST /v2/agent/claim HTTP/1.1"
        );
    }
}

#[tokio::test]
async fn site_v2_exact_origin_and_default_deny() {
    use llmd_agent::v2::TransportV2;
    use llmd_protocol::v2 as w;
    for origin in [
        "http://llmd-test.synthetic-ci-lab.invalid",
        "https://llmd-test.synthetic-ci-lab.invalid:444",
        "https://llmd-test.synthetic-ci-lab.invalid.evil.invalid",
        "https://llmd-test.synthetic-ci-lab.invalid/a/..",
        "https://llmd-test.synthetic-ci-lab.invalid/?x",
        "https://llmd-test.synthetic-ci-lab.invalid/#x",
        "https://user@llmd-test.synthetic-ci-lab.invalid",
    ] {
        assert!(HttpsTransport::new_site_v2(
            origin,
            agent(),
            credentials(),
            Arc::new(FixedClock),
            limits()
        )
        .is_err());
    }
    assert!(HttpsTransport::new_site_v2(
        SITE_ORIGIN,
        agent(),
        Credentials::new(None, "synthetic-device").unwrap(),
        Arc::new(FixedClock),
        limits()
    )
    .is_err());
    assert!(Credentials::new(Some("Bearer synthetic-device"), "synthetic-device").is_err());
    let site = HttpsTransport::new_site_v2(
        SITE_ORIGIN,
        agent(),
        credentials(),
        Arc::new(FixedClock),
        limits(),
    )
    .unwrap();
    assert!(site.v2_site);
    assert!(!site.v2_fixture);
    let default = HttpsTransport::new(
        SITE_ORIGIN,
        agent(),
        credentials(),
        Arc::new(FixedClock),
        limits(),
    )
    .unwrap();
    assert_eq!(
        default
            .claim_v2(v2_request(w::Claim { limit: 1 }))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}
