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
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../simulator/finite_stat_tls_fixture.py");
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
            capabilities: vec![w::OperationKind::FilesStat],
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

fn stat() -> w::Operation {
    w::Operation::FilesStat {
        root: RequestId::new("fixture-root").unwrap(),
        path: "fixture.txt".into(),
    }
}

fn completion(j: &w::LeasedJob) -> w::Completion {
    w::Completion {
        job_id: j.request.job_id.clone(),
        lease: j.lease.clone(),
        timestamp: 1000,
        body: w::CompletionBody::Succeeded(w::OperationResult::FilesStat(w::FileEntry {
            path: "fixture.txt".into(),
            directory: false,
            size: 17,
        })),
    }
}

async fn start_job(t: &HttpsTransport) -> w::LeasedJob {
    t.heartbeat_v2(hb("hb")).await.unwrap();
    let j = t
        .claim_v2(claim("claim"))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    assert_eq!(j.request.operation, stat());
    t.events_v2(req(
        "running",
        event(&j, 1, w::EventBody::State(llmd_protocol::JobState::Running)),
    ))
    .await
    .unwrap();
    j
}

#[tokio::test]
async fn exact_fixed_stat_and_historical_receipt() {
    let f = Fixture::start("");
    let t = f.transport(&f.ca(), "llmd-test-a");
    let mut wrong = hb("wrong-cap");
    wrong.payload.capabilities = vec![w::OperationKind::Ping];
    t.heartbeat_v2(wrong).await.unwrap();
    assert!(t
        .claim_v2(claim("wrong-cap-claim"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
    let j = start_job(&t).await;
    let done = completion(&j);
    let mut wrong = done.clone();
    wrong.body = w::CompletionBody::Succeeded(w::OperationResult::FilesStat(w::FileEntry {
        path: "wrong.txt".into(),
        directory: false,
        size: 17,
    }));
    assert_eq!(
        t.complete_v2(req("wrong-path", wrong))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let mut wrong = done.clone();
    wrong.body = w::CompletionBody::Succeeded(w::OperationResult::Pong);
    assert_eq!(
        t.complete_v2(req("wrong-operation", wrong))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let other = f.transport(&f.ca(), "llmd-test-other");
    assert_eq!(
        other
            .complete_v2(req("foreign", done.clone()))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let sent = req("lost-complete", done);
    assert_eq!(
        t.complete_v2(sent.clone()).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    let query = lookup("receipt", w::Route::Complete, "lost-complete", Some(&j));
    let reply = t.receipt_v2(query).await.unwrap();
    let w::ReceiptLookup::Found(found) = reply.payload else {
        panic!("missing completion receipt")
    };
    found
        .validate_original(&req(
            "lost-complete",
            w::Mutation::Complete(sent.payload.clone()),
        ))
        .unwrap();
    assert!(t.complete_v2(sent).await.unwrap().payload.accepted);
    assert!(t
        .claim_v2(claim("after"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
}

#[tokio::test]
async fn stale_lease_wrong_auth_and_ca() {
    let f = Fixture::start("");
    let t = f.transport(&f.ca(), "llmd-test-a");
    let other = f.transport(&f.ca(), "llmd-test-b");
    assert_eq!(
        other.heartbeat_v2(hb("bad-auth")).await.unwrap_err().code,
        ErrorCode::Unauthorized
    );
    let other_fixture = Fixture::start("");
    let wrong_ca = f.transport(&other_fixture.ca(), "llmd-test-a");
    assert_eq!(
        wrong_ca.heartbeat_v2(hb("bad-ca")).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    let j = start_job(&t).await;
    let done = completion(&j);
    t.heartbeat_v2(hb("expire")).await.unwrap();
    assert_eq!(
        t.complete_v2(req("late", done)).await.unwrap_err().code,
        ErrorCode::Expired
    );
    assert!(t
        .claim_v2(claim("after"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
}

#[tokio::test]
async fn lost_claim_exact_replay() {
    let f = Fixture::start("");
    let t = f.transport(&f.ca(), "llmd-test-a");
    t.heartbeat_v2(hb("hb")).await.unwrap();
    let sent = claim("lost-claim");
    assert_eq!(
        t.claim_v2(sent.clone()).await.unwrap_err().code,
        ErrorCode::UnknownOutcome
    );
    let reply = t
        .receipt_v2(lookup("lookup", w::Route::Claim, "lost-claim", None))
        .await
        .unwrap();
    let w::ReceiptLookup::Found(found) = reply.payload else {
        panic!("missing claim receipt")
    };
    found
        .validate_original(&req("lost-claim", w::Mutation::Claim(sent.payload.clone())))
        .unwrap();
    let j = t.claim_v2(sent).await.unwrap().payload.jobs.remove(0);
    assert_eq!(j.request.operation, stat());
    assert!(t
        .claim_v2(claim("second"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
}
