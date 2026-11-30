use llmd_agent::{
    scheduler::MutationIds,
    v2::{DurableStoreV2, IntentDecisionV2},
};
use llmd_cli::fixture_runtime::{actor, agent, open_store, RandomIds, WallClock, ECHO};
use llmd_protocol::{v2 as w, ErrorCode, RequestId};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl ChildGuard {
    fn wait_bounded(&mut self, seconds: u64) -> ExitStatus {
        let end = Instant::now() + Duration::from_secs(seconds);
        loop {
            if let Some(s) = self.0.try_wait().unwrap() {
                return s;
            }
            assert!(Instant::now() < end, "fixture process timeout");
            thread::sleep(Duration::from_millis(20));
        }
    }
}
struct Fixture {
    _server: ChildGuard,
    root: TempDir,
    port: u16,
}
impl Fixture {
    fn new(mode: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../simulator/runtime_tls_fixture.py");
        let mut server = ChildGuard(
            Command::new("python3")
                .arg(script)
                .arg(root.path())
                .arg(mode)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let end = Instant::now() + Duration::from_secs(20);
        let port = loop {
            if let Ok(s) = fs::read_to_string(root.path().join("ready")) {
                break s.parse().unwrap();
            }
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "fixture server exited"
            );
            assert!(Instant::now() < end, "fixture server startup timeout");
            thread::sleep(Duration::from_millis(20));
        };
        Self {
            _server: server,
            root,
            port,
        }
    }
    fn path(&self) -> &Path {
        self.root.path()
    }
    fn run(&self, mode: &str, ticks: u8) -> (i32, String) {
        let out = self.path().join("client-stdout");
        let err = self.path().join("client-stderr");
        let mut child = ChildGuard(
            Command::new(env!("CARGO_BIN_EXE_llmd-client"))
                .arg(mode)
                .arg(self.path())
                .arg(self.port.to_string())
                .arg(ticks.to_string())
                .stdin(Stdio::null())
                .stdout(fs::File::create(&out).unwrap())
                .stderr(fs::File::create(&err).unwrap())
                .spawn()
                .unwrap(),
        );
        let status = child.wait_bounded(30);
        let stdout = fs::read_to_string(out).unwrap();
        let stderr = fs::read_to_string(err).unwrap();
        let combined = stdout + &stderr;
        assert!(!combined.contains("llmd-test-a") && !combined.contains(ECHO));
        (status.code().expect("normal process exit"), combined)
    }
    fn oracle(&self) -> Value {
        serde_json::from_slice(&fs::read(self.path().join("oracle.json")).unwrap()).unwrap()
    }
    fn routes(&self) -> Vec<String> {
        self.oracle()["trace"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["route"].as_str().unwrap().to_owned())
            .collect()
    }
    fn store(&self) -> llmd_store::v2::SqliteStoreV2 {
        open_store(self.path(), Arc::new(WallClock)).unwrap()
    }
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
fn assert_routes(f: &Fixture, expected: &[&str]) {
    assert_eq!(f.routes(), expected);
}
fn receipt(raw: &Value) -> w::Receipt {
    w::decode(raw.to_string().as_bytes()).unwrap()
}

#[test]
fn real_executable_three_jobs_idle_reopen_and_exact_receipts() {
    let f = Fixture::new("normal");
    let (code, text) = f.run("--fixture-run", 8);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("completed=3 idle=true"));
    assert_routes(
        &f,
        &[
            "heartbeat",
            "claim",
            "events",
            "complete",
            "heartbeat",
            "claim",
            "events",
            "complete",
            "heartbeat",
            "claim",
            "events",
            "complete",
            "heartbeat",
            "claim",
        ],
    );
    let oracle = f.oracle();
    let jobs = oracle["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 3);
    for job in jobs {
        assert_eq!(job["state"], "succeeded");
        assert_eq!(job["events"].as_object().unwrap().len(), 1);
    }
    assert_eq!(
        jobs[0]["completion"]["body"]["value"],
        json!({"kind":"pong"})
    );
    assert_eq!(
        jobs[1]["completion"]["body"]["value"],
        json!({"kind":"echo","payload":{"text":ECHO}})
    );
    assert_eq!(
        jobs[2]["completion"]["body"]["value"],
        json!({"kind":"system.status","payload":{"accepting":true,"active_job_limit":1}})
    );
    let rt = runtime();
    {
        let store = f.store();
        assert!(rt.block_on(store.claim_ready(actor(), agent())).unwrap());
        assert!(rt.block_on(store.pending_mutations(1)).unwrap().is_empty());
        assert!(rt
            .block_on(store.recover_incomplete(agent()))
            .unwrap()
            .is_empty());
        assert!(open_store(f.path(), Arc::new(WallClock)).is_err());
        let mut ids = std::collections::HashSet::new();
        for raw in oracle["receipts"].as_array().unwrap() {
            let r = receipt(raw);
            assert!(ids.insert(r.original.request_id.clone()));
            assert_eq!(
                store.receipt_by_id(&r.original.request_id).unwrap(),
                Some(r.clone())
            );
            assert!(!rt
                .block_on(store.begin_attempt(actor(), r.original.clone()))
                .unwrap());
            let mut conflict = r.original.clone();
            conflict.deadline -= 1;
            assert_eq!(
                rt.block_on(store.persist_mutation(conflict))
                    .unwrap_err()
                    .code,
                ErrorCode::Conflict
            );
            if let w::MutationReply::Claim(c) = r.reply.payload {
                if let Some(j) = c.jobs.into_iter().next() {
                    assert_eq!(
                        rt.block_on(store.record_intent(actor(), j)).unwrap(),
                        IntentDecisionV2::Replay
                    );
                }
            }
        }
        assert_eq!(ids.len(), 14);
    }
    assert_eq!(f.run("--fixture-recover", 1).0, 0);
    assert_eq!(f.routes().len(), 14); // clean reopen sends nothing
    assert_eq!(f.run("--fixture-run", 1).0, 0);
    assert_eq!(f.routes().len(), 16); // explicit new idle tick only
}

#[test]
fn lost_claim_lookup_orphan_never_reexecutes() {
    let f = Fixture::new("lost-claim");
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert_routes(&f, &["heartbeat", "claim"]);
    let original = receipt(&f.oracle()["receipts"][1]);
    {
        let s = f.store();
        assert_eq!(
            runtime().block_on(s.pending_mutations(1)).unwrap(),
            vec![original.original.clone()]
        );
        assert!(s
            .receipt_by_id(&original.original.request_id)
            .unwrap()
            .is_none());
    }
    let (code, output) = f.run("--fixture-recover", 1);
    assert_eq!(code, 4, "{output}");
    assert!(output.contains("recovered_receipt=true"));
    assert_routes(&f, &["heartbeat", "claim", "receipt"]);
    {
        let s = f.store();
        assert_eq!(
            s.receipt_by_id(&original.original.request_id).unwrap(),
            Some(original)
        );
        assert_eq!(s.orphan_claims().unwrap().len(), 1);
        assert!(!runtime().block_on(s.claim_ready(actor(), agent())).unwrap());
    }
    assert_eq!(f.run("--fixture-run", 8).0, 4);
    assert_eq!(f.run("--fixture-recover", 1).0, 4);
    assert_routes(&f, &["heartbeat", "claim", "receipt"]);
    assert_eq!(f.oracle()["jobs"][0]["state"], "leased");
}

#[test]
fn missing_claim_never_proves_no_effect() {
    let f = Fixture::new("missing-claim");
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert_eq!(f.run("--fixture-recover", 1).0, 4);
    assert_eq!(f.run("--fixture-run", 8).0, 4);
    assert_eq!(f.run("--fixture-recover", 1).0, 4);
    assert_routes(&f, &["heartbeat", "claim", "receipt", "receipt"]);
    let s = f.store();
    assert_eq!(runtime().block_on(s.pending_mutations(1)).unwrap().len(), 1);
    assert!(!runtime().block_on(s.claim_ready(actor(), agent())).unwrap());
    assert_eq!(f.oracle()["jobs"][0]["state"], "queued");
}

#[test]
fn lost_completion_recovers_exact_receipt_no_resend() {
    let f = Fixture::new("lost-complete");
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert_routes(&f, &["heartbeat", "claim", "events", "complete"]);
    let committed = receipt(&f.oracle()["receipts"][3]);
    assert_eq!(f.oracle()["jobs"][0]["state"], "succeeded");
    let (code, output) = f.run("--fixture-recover", 1);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("recovered_receipt=true"));
    assert_routes(&f, &["heartbeat", "claim", "events", "complete", "receipt"]);
    {
        let s = f.store();
        assert_eq!(
            s.receipt_by_id(&committed.original.request_id).unwrap(),
            Some(committed)
        );
        assert!(runtime().block_on(s.claim_ready(actor(), agent())).unwrap());
    }
    assert_eq!(f.run("--fixture-recover", 1).0, 0);
    assert_eq!(f.routes().len(), 5);
}

#[test]
fn policy_denial_after_live_claim_preserves_orphan_across_process_exit() {
    let f = Fixture::new("echo-first");
    let (code, output) = f.run("--fixture-ping-only", 1);
    assert_eq!(code, 4, "{output}");
    assert!(output.contains("Forbidden"));
    assert_routes(&f, &["heartbeat", "claim"]);
    {
        let s = f.store();
        let orphan = s.orphan_claims().unwrap();
        assert_eq!(orphan.len(), 1);
        assert_eq!(
            orphan[0].job.request.operation,
            w::Operation::Echo { text: ECHO.into() }
        );
        assert!(!runtime()
            .block_on(s.recovery_ready_for(actor(), orphan[0].job.clone()))
            .unwrap());
        assert!(runtime()
            .block_on(s.record_intent(actor(), orphan[0].job.clone()))
            .is_err());
    }
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert_routes(&f, &["heartbeat", "claim"]);
}

#[test]
fn disabled_revoked_and_unauthorized_no_claim() {
    let f = Fixture::new("normal");
    for mode in ["--fixture-disabled", "--fixture-revoked"] {
        assert_eq!(f.run(mode, 1).0, 4);
        assert!(f.routes().is_empty());
    }
    let (code, output) = f.run("--fixture-wrong-credential", 1);
    assert_eq!(code, 4, "{output}");
    assert!(output.contains("Unauthorized"));
    assert_routes(&f, &["heartbeat"]);
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert_routes(&f, &["heartbeat"]);
    assert!(f.oracle()["receipts"].as_array().unwrap().is_empty());
}

#[test]
fn wrong_ca_and_wrong_san_do_not_send_http() {
    let f = Fixture::new("normal");
    let other = Fixture::new("wrong-san");
    fs::copy(other.path().join("ca.pem"), f.path().join("ca.pem")).unwrap();
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert!(f.routes().is_empty());
    assert_eq!(other.run("--fixture-run", 1).0, 4);
    assert!(other.routes().is_empty());
}

#[test]
fn malformed_and_expired_lease_stop_before_effects() {
    let f = Fixture::new("malformed");
    assert_eq!(f.run("--fixture-run", 1).0, 4);
    assert_routes(&f, &["heartbeat"]);
    assert_eq!(f.run("--fixture-recover", 1).0, 0);
    assert_routes(&f, &["heartbeat", "receipt"]);
    let expired = Fixture::new("expired-lease");
    assert_eq!(expired.run("--fixture-run", 1).0, 4);
    assert_routes(&expired, &["heartbeat", "claim"]);
    assert_eq!(expired.oracle()["jobs"][0]["state"], "unknown_outcome");
    assert_eq!(expired.run("--fixture-recover", 1).0, 4);
    assert_routes(&expired, &["heartbeat", "claim", "receipt"]);
    assert_eq!(expired.store().orphan_claims().unwrap().len(), 1);
}

#[test]
fn random_ids_are_bounded_and_distinct() {
    let ids = RandomIds;
    let mut seen = std::collections::HashSet::<RequestId>::new();
    for _ in 0..128 {
        let id = ids.next_id().unwrap();
        assert_eq!(id.as_str().len(), 64);
        assert!(seen.insert(id));
    }
}
