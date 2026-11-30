#![cfg(feature = "fixture-tls")]
//! Real loopback TLS against the pinned Python simulator, no execution adapter.
use llmd_agent::{Clock, Transport};
use llmd_protocol::{
    AgentId, Claim, Completion, CompletionBody, DeviceRequest, ErrorCode, EventBody, Heartbeat,
    JobEvent, JobState, LeasedJob, Operation, OperationKind, OperationResult, RequestId, Timestamp,
    VERSION,
};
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
    fn start(wrong_san: bool) -> Self {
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
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../simulator/rust_tls_fixture.py");
        let mut command = Command::new("python3");
        command.arg(script).arg(&fixture.directory);
        if wrong_san {
            command.arg("--wrong-san");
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

    fn result(&self, name: &str) -> Completion {
        let bytes = fs::read(self.directory.join(format!("{name}.result"))).unwrap();
        llmd_protocol::decode(&bytes).unwrap()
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

fn request<T>(rid: &str, payload: T) -> DeviceRequest<T> {
    DeviceRequest {
        protocol_version: VERSION,
        request_id: RequestId::new(rid).unwrap(),
        agent_id: AgentId::new("device-a").unwrap(),
        deadline: 10_000,
        payload,
    }
}

fn heartbeat(rid: &str) -> DeviceRequest<Heartbeat> {
    request(
        rid,
        Heartbeat {
            capabilities: vec![OperationKind::Ping, OperationKind::Echo],
            accepting: true,
        },
    )
}

fn claim(rid: &str) -> DeviceRequest<Claim> {
    request(rid, Claim { limit: 1 })
}

fn running(job: &LeasedJob, rid: &str) -> DeviceRequest<JobEvent> {
    request(
        rid,
        JobEvent {
            job_id: job.request.job_id.clone(),
            lease: job.lease.clone(),
            seq: 0,
            timestamp: 1000,
            body: EventBody::State(JobState::Running),
        },
    )
}

fn completion(job: &LeasedJob, rid: &str, result: OperationResult) -> DeviceRequest<Completion> {
    request(
        rid,
        Completion {
            job_id: job.request.job_id.clone(),
            lease: job.lease.clone(),
            timestamp: 1000,
            body: CompletionBody::Succeeded(result),
        },
    )
}

#[tokio::test]
async fn verified_ping_echo_and_exact_receipts() {
    let fixture = Fixture::start(false);
    let transport = fixture.transport(&fixture.ca(), "llmd-test-a");
    let ack = transport.heartbeat(heartbeat("hb")).await.unwrap();
    assert_eq!(ack.payload.server_time, 1000);
    assert!(ack.payload.cancel_jobs.is_empty());
    let ping = transport
        .claim(claim("ping"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    assert_eq!(ping.request.operation, Operation::Ping);
    assert!(
        transport
            .events(running(&ping, "run-ping"))
            .await
            .unwrap()
            .payload
            .accepted
    );
    let done = completion(&ping, "done-ping", OperationResult::Pong);
    assert!(
        transport
            .complete(done.clone())
            .await
            .unwrap()
            .payload
            .accepted
    );
    assert_eq!(fixture.result("ping"), done.payload);
    let echo = transport
        .claim(claim("echo"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    assert_eq!(
        echo.request.operation,
        Operation::Echo { text: ECHO.into() }
    );
    assert!(
        transport
            .events(running(&echo, "run-echo"))
            .await
            .unwrap()
            .payload
            .accepted
    );
    let done = completion(
        &echo,
        "done-echo",
        OperationResult::Echo { text: ECHO.into() },
    );
    assert!(
        transport
            .complete(done.clone())
            .await
            .unwrap()
            .payload
            .accepted
    );
    assert_eq!(fixture.result("echo"), done.payload);
}

#[tokio::test]
async fn lost_replies_and_expiry_never_reassign_ambiguous_job() {
    let fixture = Fixture::start(false);
    let transport = fixture.transport(&fixture.ca(), "llmd-test-a");
    transport.heartbeat(heartbeat("hb")).await.unwrap();
    let lost = claim("lost-claim");
    assert_eq!(
        transport.claim(lost.clone()).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    assert!(transport
        .claim(claim("fresh"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
    let job = transport
        .claim(lost.clone())
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    assert_eq!(
        transport.claim(lost).await.unwrap().payload.jobs,
        vec![job.clone()]
    );
    transport.events(running(&job, "run")).await.unwrap();
    let done = completion(&job, "lost-complete", OperationResult::Pong);
    assert_eq!(
        transport.complete(done.clone()).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    assert!(
        transport
            .complete(done.clone())
            .await
            .unwrap()
            .payload
            .accepted
    );
    assert_eq!(fixture.result("ping"), done.payload);
    let next = transport
        .claim(claim("next"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    transport.heartbeat(heartbeat("advance")).await.unwrap();
    assert_eq!(
        transport
            .events(running(&next, "late"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Expired
    );
    assert!(transport
        .claim(claim("quarantined"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
}

#[tokio::test]
async fn verified_tls_rejects_wrong_ca_san_and_auth() {
    let fixture = Fixture::start(false);
    let wrong = Fixture::start(true);
    let valid = fixture.transport(&fixture.ca(), "llmd-test-a");
    valid.heartbeat(heartbeat("valid")).await.unwrap();
    let unauth = fixture.transport(&fixture.ca(), "llmd-test-b");
    assert_eq!(
        unauth
            .heartbeat(heartbeat("wrong-token"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    let limits = Limits {
        heartbeat_attempts: 1,
        ..Limits::default()
    };
    let wrong_ca = fixture.transport_with_limits(&wrong.ca(), "llmd-test-a", limits);
    assert_eq!(
        wrong_ca.claim(claim("wrong-ca")).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    let wrong_san = wrong.transport_with_limits(&wrong.ca(), "llmd-test-a", limits);
    assert_eq!(
        wrong_san.claim(claim("wrong-san")).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    assert!(HttpsTransport::new_tls_fixture(
        &fixture.origin,
        AgentId::new("device-a").unwrap(),
        Credentials::new(None, "llmd-test-a").unwrap(),
        Arc::new(FixedClock),
        limits,
        b"not a certificate",
    )
    .is_err());
    // The rejected TLS request did not claim the job.
    assert_eq!(
        valid
            .claim(claim("after-negative"))
            .await
            .unwrap()
            .payload
            .jobs
            .remove(0)
            .request
            .operation,
        Operation::Ping
    );
}

#[tokio::test]
async fn correlation_and_timeout_fail_closed() {
    let fixture = Fixture::start(false);
    let transport = fixture.transport(&fixture.ca(), "llmd-test-a");
    transport.heartbeat(heartbeat("hb")).await.unwrap();
    assert_eq!(
        transport
            .claim(claim("bad-correlation"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnknownOutcome
    );
    assert!(transport
        .claim(claim("after-corrupt"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
    let slow = Fixture::start(false);
    let limits = Limits {
        connect_ms: 500,
        read_ms: 250,
        total_ms: 750,
        heartbeat_attempts: 1,
    };
    let transport = slow.transport_with_limits(&slow.ca(), "llmd-test-a", limits);
    transport.heartbeat(heartbeat("hb")).await.unwrap();
    assert_eq!(
        transport.claim(claim("slow-claim")).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    assert!(transport
        .claim(claim("after-slow"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
}
