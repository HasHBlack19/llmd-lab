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
        let simulator = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../simulator");
        let script = simulator.join("session_tls_fixture.py");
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
            capabilities: vec![
                w::OperationKind::TerminalOpen,
                w::OperationKind::TerminalWrite,
                w::OperationKind::TerminalRead,
                w::OperationKind::TerminalResize,
                w::OperationKind::TerminalClose,
                w::OperationKind::FilesStat,
            ],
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
        timestamp: job.lease.expires_at - 100,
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

fn id(value: &str) -> RequestId {
    RequestId::new(value).unwrap()
}

fn operations(sid: &str, expires: u64) -> Vec<(w::Operation, w::OperationResult)> {
    vec![
        (
            w::Operation::TerminalOpen {
                profile_id: id("personal-shell"),
                rows: 24,
                cols: 80,
                ttl_ms: 1000,
            },
            w::OperationResult::TerminalOpened {
                session_id: id(sid),
                expires_at: expires,
            },
        ),
        (
            w::Operation::TerminalWrite {
                session_id: id(sid),
                write_id: id("write-fixed"),
                data: w::Data::Hex("00ff41".into()),
            },
            w::OperationResult::TerminalWritten {
                session_id: id(sid),
                write_id: id("write-fixed"),
                bytes: 3,
            },
        ),
        (
            w::Operation::TerminalRead {
                session_id: id(sid),
                cursor: 0,
                max_bytes: 4,
            },
            w::OperationResult::TerminalRead(w::TerminalRead {
                cursor: 0,
                next_cursor: 3,
                data: w::Data::Hex("00ff41".into()),
                eof: false,
            }),
        ),
        (
            w::Operation::TerminalResize {
                session_id: id(sid),
                rows: 30,
                cols: 90,
            },
            w::OperationResult::TerminalResized {
                session_id: id(sid),
                rows: 30,
                cols: 90,
            },
        ),
        (
            w::Operation::TerminalClose {
                session_id: id(sid),
            },
            w::OperationResult::TerminalClosed {
                session_id: id(sid),
                state: w::StopState::StoppedVerified,
            },
        ),
    ]
}

async fn start_job(t: &HttpsTransport, n: usize) -> w::LeasedJob {
    let j = t
        .claim_v2(claim(&format!("claim-{n}")))
        .await
        .unwrap()
        .payload
        .jobs
        .remove(0);
    let body = event(&j, 1, w::EventBody::State(llmd_protocol::JobState::Running));
    let mut sent = req(&format!("run-{n}"), body);
    sent.deadline = j.lease.expires_at;
    t.events_v2(sent).await.unwrap();
    j
}

fn completion(
    rid: &str,
    j: &w::LeasedJob,
    value: w::OperationResult,
) -> w::DeviceRequest<w::Completion> {
    let body = w::Completion {
        job_id: j.request.job_id.clone(),
        lease: j.lease.clone(),
        timestamp: j.lease.expires_at - 100,
        body: w::CompletionBody::Succeeded(value),
    };
    let mut sent = req(rid, body);
    sent.deadline = j.lease.expires_at;
    sent
}

#[tokio::test]
async fn independent_lease_and_exact_typed_followups() {
    let f = Fixture::start("normal");
    let t = f.transport(&f.ca(), "llmd-test-a");
    t.heartbeat_v2(hb("hb")).await.unwrap();
    let mut ops = operations("session-fixed", 2000);
    ops.extend(operations("actual-second", 2100));
    ops.push((
        w::Operation::FilesStat {
            root: id("fixture-root"),
            path: "fixture.txt".into(),
        },
        w::OperationResult::FilesStat(w::FileEntry {
            path: "fixture.txt".into(),
            directory: false,
            size: 17,
        }),
    ));
    for (n, (op, value)) in ops.into_iter().enumerate() {
        let j = start_job(&t, n).await;
        assert_eq!(j.request.operation, op);
        let expected = 1100 + 100 * u64::from(n > 0) + 100 * u64::from(n > 5);
        assert_eq!(j.lease.expires_at, expected);
        let done = completion(&format!("done-{n}"), &j, value);
        if n == 0 {
            let other = f.transport(&f.ca(), "llmd-test-other");
            let error = other.complete_v2(done.clone()).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::Forbidden);
            let mut wrong = done.clone();
            let wrong_result = w::OperationResult::TerminalOpened {
                session_id: id("wrong-session"),
                expires_at: 1999,
            };
            wrong.payload.body = w::CompletionBody::Succeeded(wrong_result);
            assert_eq!(
                t.complete_v2(wrong).await.unwrap_err().code,
                ErrorCode::Conflict
            );
        }
        let first = t.complete_v2(done.clone()).await.unwrap();
        let replay = t.complete_v2(done).await.unwrap();
        assert!(first.payload.accepted);
        assert_eq!(first, replay);
        if n == 0 {
            let ack = t.heartbeat_v2(hb("after-open")).await.unwrap();
            assert_eq!(ack.payload.server_time, j.lease.expires_at);
        }
    }
    assert!(t
        .claim_v2(claim("after-close"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
}

#[tokio::test]
async fn ambiguous_open_is_quarantined_and_receipt_is_exact() {
    for mode in ["lost-before", "lost-after"] {
        let f = Fixture::start(mode);
        let t = f.transport(&f.ca(), "llmd-test-a");
        t.heartbeat_v2(hb("hb")).await.unwrap();
        let j = start_job(&t, 0).await;
        let done = completion("done", &j, operations("session-fixed", 2000).remove(0).1);
        assert_eq!(
            t.complete_v2(done.clone()).await.unwrap_err().code,
            ErrorCode::UnknownOutcome
        );
        assert!(t
            .claim_v2(claim("before-lookup"))
            .await
            .unwrap()
            .payload
            .jobs
            .is_empty());
        let reply = t
            .receipt_v2(lookup("lookup", w::Route::Complete, "done", Some(&j)))
            .await
            .unwrap();
        match reply.payload {
            w::ReceiptLookup::Found(found) => {
                assert_eq!(mode, "lost-after");
                let mut original = req("done", w::Mutation::Complete(done.payload));
                original.deadline = done.deadline;
                found.validate_original(&original).unwrap();
            }
            w::ReceiptLookup::Missing => assert_eq!(mode, "lost-before"),
        }
        let jobs = t.claim_v2(claim("blocked")).await.unwrap().payload.jobs;
        if mode == "lost-after" {
            assert_eq!(jobs.len(), 1);
            assert_eq!(
                jobs[0].request.operation,
                operations("session-fixed", 2000)[1].0
            );
        } else {
            assert!(jobs.is_empty());
        }
        t.heartbeat_v2(hb("expire-session")).await.unwrap();
        assert!(t
            .claim_v2(claim("expired"))
            .await
            .unwrap()
            .payload
            .jobs
            .is_empty());
    }
}

#[tokio::test]
async fn expiry_and_wrong_trust() {
    let f = Fixture::start("normal");
    let t = f.transport(&f.ca(), "llmd-test-a");
    let bad = f.transport(&f.ca(), "llmd-test-b");
    assert_eq!(
        bad.heartbeat_v2(hb("wrong")).await.unwrap_err().code,
        ErrorCode::Unauthorized
    );
    t.heartbeat_v2(hb("hb")).await.unwrap();
    let j = start_job(&t, 0).await;
    let done = completion("done", &j, operations("session-fixed", 2000).remove(0).1);
    t.complete_v2(done).await.unwrap();
    t.heartbeat_v2(hb("expire-session")).await.unwrap();
    assert!(t
        .claim_v2(claim("expired"))
        .await
        .unwrap()
        .payload
        .jobs
        .is_empty());
    let wrong = Fixture::start("wrong-san");
    let bad = wrong.transport(&wrong.ca(), "llmd-test-a");
    assert!(bad.heartbeat_v2(hb("wrong-san")).await.is_err());
    let bad = f.transport(&wrong.ca(), "llmd-test-a");
    assert!(bad.heartbeat_v2(hb("wrong-ca")).await.is_err());
}
