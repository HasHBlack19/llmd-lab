//! Actual rooted attempt -> Rust HTTPS -> Python SQLite -> restart lookup.
use llmd_agent::{
    v2::{Admission, DurableStoreV2, LocalPolicyV2, PolicyGrant},
    Clock,
};
use llmd_files::artifact_v2::RootedHttpsWorker;
use llmd_protocol::{v2 as w, ErrorCode as E, RequestId, Result};
use llmd_security::{Cancellation, Control};
use llmd_store::v2::SqliteStoreV2;
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Cursor},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

struct Wall;
impl Clock for Wall {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}
struct Policy<'a> {
    cancel: &'a Cancellation,
    remaining: AtomicUsize,
}
impl LocalPolicyV2 for Policy<'_> {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
        if self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            == Ok(1)
        {
            self.cancel.request();
            return Err(E::Cancelled.into());
        }
        Ok(PolicyGrant {
            actor: actor.clone(),
            job: job.clone(),
            expires_at: job.lease.expires_at,
        })
    }
}
struct Server(Child);
impl Server {
    fn start(dir: &Path, mode: &str) -> (Self, Value) {
        let mut child = Command::new("python3")
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../simulator/test_artifact_https.py"),
            )
            .arg(format!("--rooted-{mode}"))
            .arg(dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (Self(child), serde_json::from_str(&line).unwrap())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn port(info: &Value) -> u16 {
    info["port"].as_u64().unwrap() as u16
}

fn run_case(mode: &str) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let (server, info) = Server::start(temp.path(), mode);
    let grant: w::ArtifactGrant = w::decode(&serde_json::to_vec(&info["grant"]).unwrap()).unwrap();
    let ca = fs::read(temp.path().join("rust-ca.pem")).unwrap();
    let wrong_ca = if mode == "wrong-ca" {
        fs::read(temp.path().join("other-ca.pem")).unwrap()
    } else {
        ca.clone()
    };
    let clock = Arc::new(Wall);
    let store = SqliteStoreV2::open(
        temp.path().join("client.sqlite"),
        grant.agent_id.clone(),
        clock.clone(),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let job = w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: RequestId::new("fixture-job").unwrap(),
            agent_id: grant.agent_id.clone(),
            job_id: grant.job_id.clone(),
            deadline: grant.lease.expires_at,
            operation: w::Operation::Ping,
        },
        lease: grant.lease.clone(),
    };
    assert!(rt
        .block_on(store.claim_ready(grant.actor_id.clone(), grant.agent_id.clone()))
        .unwrap());
    let claim = w::DeviceRequest {
        protocol_version: w::VERSION,
        request_id: RequestId::new("claim-fixture").unwrap(),
        agent_id: grant.agent_id.clone(),
        deadline: clock.now() + 10000,
        payload: w::Mutation::Claim(w::Claim { limit: 1 }),
    };
    rt.block_on(store.persist_mutation(claim.clone())).unwrap();
    assert!(rt
        .block_on(store.begin_attempt(grant.actor_id.clone(), claim.clone()))
        .unwrap());
    rt.block_on(store.acknowledge_live_claim(
        grant.actor_id.clone(),
        w::Receipt {
            original: claim.clone(),
            reply: w::DeviceResponse {
                protocol_version: w::VERSION,
                request_id: claim.request_id,
                agent_id: grant.agent_id.clone(),
                payload: w::MutationReply::Claim(w::Claimed {
                    jobs: vec![job.clone()],
                }),
            },
        },
    ))
    .unwrap();
    let control = Control::enabled_for_offline();
    let cancel = Cancellation::default();
    let policy = Policy {
        cancel: &cancel,
        remaining: AtomicUsize::new(0),
    };
    let admission = Admission {
        agent: &grant.agent_id,
        policy: &policy,
        store: &store,
        clock: clock.as_ref(),
        control: &control,
        cancellation: &cancel,
    };
    let intent = rt
        .block_on(admission.authorize_claim(grant.actor_id.clone(), job))
        .unwrap();
    let worker =
        RootedHttpsWorker::new(File::open(&root).unwrap(), port(&info), &wrong_ca).unwrap();
    let mut data = b"\x89PNG\r\n\x1a\n\x00synthetic".to_vec();
    for _ in 0..65 {
        data.extend(0_u8..=255);
    }
    let staged = worker
        .stage(&intent, grant.clone(), Box::new(Cursor::new(data.clone())))
        .unwrap();
    if mode == "modified" {
        let stage = fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
        fs::write(stage, b"changed").unwrap();
        assert!(worker.publish(&intent, staged).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    } else {
        if mode == "cancel" {
            // Publish validation, durable attempt, begin, then cancel at first chunk.
            policy.remaining.store(4, Ordering::SeqCst);
        }
        assert_eq!(
            worker.publish(&intent, staged).unwrap_err().code,
            E::UnknownOutcome
        );
        if mode != "cancel" {
            let again = worker
                .stage(&intent, grant.clone(), Box::new(Cursor::new(data)))
                .unwrap();
            assert_eq!(
                worker.publish(&intent, again).unwrap_err().code,
                E::UnknownOutcome
            );
        } else {
            assert!(worker
                .stage(&intent, grant.clone(), Box::new(Cursor::new(data)))
                .is_err());
        }
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    }
    drop(worker);
    drop(server);
    let (_server, reopened) = Server::start(temp.path(), mode);
    assert_eq!(reopened["grant"], info["grant"]);
    let worker = RootedHttpsWorker::new(File::open(&root).unwrap(), port(&reopened), &ca).unwrap();
    let mut wrong = grant.clone();
    wrong.lease.fencing_token += 1;
    assert!(worker.recover(&wrong).is_err());
    cancel.request();
    // Historical lookup is independent of the revoked live authorization.
    if matches!(mode, "lost" | "bad-receipt") {
        assert_eq!(reopened["published"], 1);
        assert_eq!(reopened["rows"], 1);
        let receipt = worker.recover(&grant).unwrap();
        receipt.validate_for(&grant).unwrap();
        assert_eq!(fs::read_dir(&root).unwrap().count(), 3);
        assert_eq!(worker.recover(&grant).unwrap(), receipt);
    } else {
        assert_eq!(reopened["published"], 0);
        assert_eq!(reopened["rows"], usize::from(mode == "cancel"));
        assert!(worker.recover(&grant).is_err());
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            if mode == "modified" { 1 } else { 2 }
        );
    }
}

#[test]
fn rooted_https_lost_reply_reopen_and_no_republish() {
    run_case("lost");
}

#[test]
fn rooted_https_bad_receipt_recovery_only() {
    run_case("bad-receipt");
}

#[test]
fn rooted_https_wrong_ca() {
    run_case("wrong-ca");
}

#[test]
fn rooted_https_wrong_san() {
    run_case("wrong-san");
}

#[test]
fn rooted_https_cancellation_during_transfer() {
    run_case("cancel");
}

#[test]
fn rooted_https_modified_stage_rejected_before_attempt() {
    run_case("modified");
}
