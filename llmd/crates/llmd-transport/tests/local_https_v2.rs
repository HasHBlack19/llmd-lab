#![cfg(feature = "fixture-tls")]
use llmd_agent::{v2::TransportV2, Clock};
use llmd_protocol::{v2 as w, AgentId, ErrorCode, RequestId, Timestamp};
use llmd_transport::{Credentials, HttpsTransport, Limits};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

const ECHO: &str = "fixture: Привет 🌍\n\0\"\\";
struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        1000
    }
}

struct Fixture {
    directory: PathBuf,
    child: Option<Child>,
    origin: String,
}
impl Fixture {
    fn start(mode: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "llmd-tls-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let mut fixture = Self {
            directory,
            child: None,
            origin: String::new(),
        };
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../simulator/rust_tls_v2_fixture.py");
        let mut command = Command::new("python3");
        command.arg(script).arg(&fixture.directory);
        if !mode.is_empty() {
            command.arg(mode);
        }
        fixture.child = Some(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            if let Ok(port) = fs::read_to_string(fixture.directory.join("ready")) {
                let port: u16 = port.parse().unwrap();
                assert_ne!(port, 0);
                fixture.origin = format!("https://127.0.0.1:{port}");
                return fixture;
            }
            assert!(
                fixture
                    .child
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .unwrap()
                    .is_none(),
                "Python fixture exited before readiness"
            );
            assert!(
                Instant::now() < deadline,
                "Python fixture readiness timeout"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn ca(&self) -> Vec<u8> {
        fs::read(self.directory.join("ca.pem")).unwrap()
    }

    fn transport(&self, ca: &[u8], token: &str) -> HttpsTransport {
        self.transport_with_limits(ca, token, Limits::default())
    }

    fn transport_with_limits(&self, ca: &[u8], token: &str, limits: Limits) -> HttpsTransport {
        HttpsTransport::new_tls_fixture(
            &self.origin,
            AgentId::new("device-a").unwrap(),
            Credentials::new(None, token).unwrap(),
            Arc::new(FixedClock),
            limits,
            ca,
        )
        .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn req<T>(rid: &str, payload: T) -> w::DeviceRequest<T> {
    w::DeviceRequest {
        protocol_version: w::VERSION,
        request_id: RequestId::new(rid).unwrap(),
        agent_id: AgentId::new("device-a").unwrap(),
        deadline: 100_000,
        payload,
    }
}

fn hb(rid: &str) -> w::DeviceRequest<w::Heartbeat> {
    req(
        rid,
        w::Heartbeat {
            capabilities: vec![w::OperationKind::Ping, w::OperationKind::Echo],
            accepting: true,
        },
    )
}

fn claim(rid: &str) -> w::DeviceRequest<w::Claim> {
    req(rid, w::Claim { limit: 1 })
}

fn event(job: &w::LeasedJob, seq: u64, body: w::EventBody) -> w::JobEvent {
    w::JobEvent {
        job_id: job.request.job_id.clone(),
        lease: job.lease.clone(),
        seq,
        timestamp: 1000,
        body,
    }
}

fn lookup(
    rid: &str,
    route: w::Route,
    original: &str,
    job: Option<&w::LeasedJob>,
) -> w::DeviceRequest<w::ReceiptQuery> {
    req(
        rid,
        w::ReceiptQuery {
            route,
            original_request_id: RequestId::new(original).unwrap(),
            job_id: job.map(|j| j.request.job_id.clone()),
            lease: job.map(|j| j.lease.clone()),
        },
    )
}

#[tokio::test]
async fn seven_routes_and_historical_receipt() {
    let f = Fixture::start("");
    let t = f.transport(&f.ca(), "llmd-test-a");
    t.heartbeat_v2(hb("hb")).await.unwrap();
    let mut j = t
        .claim_v2(claim("claim"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    assert_eq!(j.request.operation, w::Operation::Ping);
    let run = event(&j, 2, w::EventBody::State(llmd_protocol::JobState::Running));
    t.events_v2(req("run", run)).await.unwrap();
    t.heartbeat_v2(hb("advance")).await.unwrap();
    let renewal = req(
        "lost-renew",
        w::Renew {
            job_id: j.request.job_id.clone(),
            old_lease: j.lease.clone(),
            requested_expires_at: 1200,
        },
    );
    assert_eq!(
        t.renew_v2(renewal.clone()).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    let query = lookup(&"x".repeat(64), w::Route::Renew, "lost-renew", Some(&j));
    let reply = t.receipt_v2(query.clone()).await.unwrap();
    let w::ReceiptLookup::Found(found) = reply.payload else {
        panic!("missing renewal")
    };
    let original = req("lost-renew", w::Mutation::Renew(renewal.payload.clone()));
    found.validate_original(&original).unwrap();
    let w::MutationReply::Renew(grant) = &found.reply.payload else {
        panic!("wrong grant")
    };
    assert_eq!(grant.approved_expires_at, 1150);
    let old = j.clone();
    j.lease = grant
        .validate_bound(&renewal.payload, &j, 1050, 1150)
        .unwrap();
    let done = w::Completion {
        job_id: j.request.job_id.clone(),
        lease: j.lease.clone(),
        timestamp: 1050,
        body: w::CompletionBody::Succeeded(w::OperationResult::Pong),
    };
    t.complete_v2(req("done", done)).await.unwrap();
    let echo = t
        .claim_v2(claim("echo"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    assert_eq!(
        echo.request.operation,
        w::Operation::Echo { text: ECHO.into() }
    );
    t.events_v2(req(
        "echo-start",
        event(
            &echo,
            1,
            w::EventBody::State(llmd_protocol::JobState::Running),
        ),
    ))
    .await
    .unwrap();
    let mut c = w::Completion {
        job_id: echo.request.job_id.clone(),
        lease: echo.lease.clone(),
        timestamp: 1050,
        body: w::CompletionBody::Succeeded(w::OperationResult::Echo {
            text: "wrong".into(),
        }),
    };
    assert_eq!(
        t.complete_v2(req("wrong-echo", c.clone()))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    c.body = w::CompletionBody::Succeeded(w::OperationResult::Echo { text: ECHO.into() });
    t.complete_v2(req("echo-done", c)).await.unwrap();
    let third = t
        .claim_v2(claim("third"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    t.heartbeat_v2(hb("expire")).await.unwrap();
    assert_eq!(
        t.events_v2(req(
            "late",
            event(
                &third,
                1,
                w::EventBody::State(llmd_protocol::JobState::Running)
            )
        ))
        .await
        .unwrap_err()
        .code,
        ErrorCode::Expired
    );
    assert_eq!(
        t.receipt_v2(query).await.unwrap().payload,
        w::ReceiptLookup::Found(found)
    );
    let r = w::Reconcile {
        job_id: third.request.job_id.clone(),
        historical_lease: third.lease.clone(),
        outcome: w::ReconcileOutcome::UnknownOutcome,
        reconciliation_id: RequestId::new("reconcile").unwrap(),
    };
    assert!(
        t.reconcile_v2(req("reconcile", r))
            .await
            .unwrap()
            .payload
            .accepted
    );
    assert!(t
        .claim_v2(claim("after"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
    let other = f.transport(&f.ca(), "llmd-test-other");
    assert_eq!(
        other
            .receipt_v2(lookup("foreign", w::Route::Renew, "lost-renew", Some(&old)))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}

#[tokio::test]
async fn tls_and_malformed_replies() {
    let f = Fixture::start("");
    let t = f.transport(&f.ca(), "llmd-test-a");
    t.heartbeat_v2(hb("valid")).await.unwrap();
    let unauthorized = f.transport(&f.ca(), "llmd-test-b");
    assert_eq!(
        unauthorized
            .heartbeat_v2(hb("wrong-token"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    let wrong = Fixture::start("--wrong-san");
    let wrong_ca = f.transport(&wrong.ca(), "llmd-test-a");
    assert_eq!(
        wrong_ca
            .heartbeat_v2(hb("wrong-ca"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    let wrong_san = wrong.transport(&wrong.ca(), "llmd-test-a");
    assert_eq!(
        wrong_san
            .heartbeat_v2(hb("wrong-san"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    let expired = Fixture::start("--expired");
    let expired_transport = expired.transport(&expired.ca(), "llmd-test-a");
    assert_eq!(
        expired_transport
            .heartbeat_v2(hb("expired-leaf"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    for rid in ["malformed", "oversized", "bad-correlation"] {
        assert_eq!(
            t.heartbeat_v2(hb(rid)).await.unwrap_err().code,
            ErrorCode::UnknownOutcome
        );
    }
}

#[tokio::test]
async fn receipt_budget_rejects_before_commit() {
    let f = Fixture::start("");
    let t = f.transport(&f.ca(), "llmd-test-a");
    t.heartbeat_v2(hb("hb")).await.unwrap();
    let j = t
        .claim_v2(claim("claim"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    t.events_v2(req(
        "run",
        event(&j, 1, w::EventBody::State(llmd_protocol::JobState::Running)),
    ))
    .await
    .unwrap();
    let mut output = w::OutputChunk {
        seq: 3,
        stream: llmd_protocol::Stream::Stdout,
        text: String::new(),
        truncated: false,
    };
    let empty = req("large", event(&j, 3, w::EventBody::Output(output.clone())));
    let count = (65_536 - w::encode(&empty).unwrap().len()) / 6;
    output.text = "\0".repeat(count);
    let large = req("large", event(&j, 3, w::EventBody::Output(output.clone())));
    assert!(w::encode(&large).unwrap().len() <= 65_536);
    assert_eq!(
        t.events_v2(large).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    assert_eq!(
        t.receipt_v2(lookup("missing", w::Route::Events, "large", Some(&j)))
            .await
            .unwrap()
            .payload,
        w::ReceiptLookup::Missing
    );
    output.text = ECHO.into();
    let small = req("small", event(&j, 3, w::EventBody::Output(output)));
    t.events_v2(small.clone()).await.unwrap();
    let r = t
        .receipt_v2(lookup(&"x".repeat(64), w::Route::Events, "small", Some(&j)))
        .await
        .unwrap();
    let w::ReceiptLookup::Found(found) = r.payload else {
        panic!("missing event")
    };
    found
        .validate_original(&req("small", w::Mutation::Events(small.payload)))
        .unwrap();
}
