use llmd_agent::v2::DurableStoreV2;
use llmd_cli::fixture_runtime::{actor, agent, WallClock};
use llmd_protocol::v2 as w;
use llmd_store::v2::SqliteStoreV2;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn exercise(mode: &str, expected: i32) {
    exercise_mode(mode, expected, 0);
}

fn exercise_mode(mode: &str, expected: i32, writes: u16) {
    let live = writes != 0;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../simulator/session_tls_fixture.py");
    let mut command = Command::new("python3");
    command.arg(script).arg(root.path()).arg(mode);
    if live {
        command
            .arg("--live")
            .arg("--live-writes")
            .arg(writes.to_string())
            .arg("--live-step-ms")
            .arg(if writes == 13 { "25000" } else { "350" });
    } else {
        command.arg("--integration-clock");
    }
    let mut server = ChildGuard(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(30);
    let port = loop {
        if let Ok(value) = fs::read_to_string(root.path().join("ready")) {
            break value;
        }
        assert!(server.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(20));
    };
    let mut client = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_llmd-client"))
            .arg(if live {
                "--session-fixture-live"
            } else {
                "--session-fixture"
            })
            .arg(root.path())
            .arg(port.trim())
            .arg(if live {
                (writes + 11).to_string()
            } else {
                "12".into()
            })
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(if writes > 13 { 630 } else { 85 });
    loop {
        if let Some(status) = client.0.try_wait().unwrap() {
            assert_eq!(status.code(), Some(expected), "{mode}");
            break;
        }
        assert!(Instant::now() < until, "client timeout: {mode}");
        thread::sleep(Duration::from_millis(20));
    }
    let stat_dir = root.path().join("stat");
    assert_eq!(
        fs::metadata(&stat_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(stat_dir.join("fixture.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    if mode == "lost-before" {
        // Exit 4 alone also covers bootstrap denial. Require the opening
        // completion to have actually reached durable transfer and remain
        // unacknowledged; recovery cannot admit another claim.
        let store = SqliteStoreV2::open(
            root.path().join("session-fixture.sqlite"),
            agent(),
            Arc::new(WallClock),
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let pending = rt.block_on(store.pending_mutations(128)).unwrap();
        assert_eq!(pending.len(), 1);
        let request = &pending[0];
        let w::Mutation::Complete(completion) = &request.payload else {
            panic!("missing opening completion");
        };
        assert_eq!(completion.job_id.as_str(), "open");
        assert!(matches!(
            &completion.body,
            w::CompletionBody::Succeeded(w::OperationResult::TerminalOpened { .. })
        ));
        assert!(store.receipt_by_id(&request.request_id).unwrap().is_none());
        assert!(!rt.block_on(store.claim_ready(actor(), agent())).unwrap());
    }
}

#[test]
fn two_sequential_sessions_direct() {
    exercise("normal", 0);
}

#[test]
fn two_sequential_sessions_lost_after() {
    exercise("lost-after", 0);
}

#[test]
fn missing_receipt_denies_session() {
    exercise("lost-before", 4);
}

#[test]
fn system_backend_not_activated() {
    assert!(llmd_cli::session_runtime::system::activation_preflight("invalid").is_err());
}

#[test]
fn rooted_stat_rejects_group_or_other_access() {
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let result = llmd_files::Root::new(
        fs::File::open(root.path()).unwrap(),
        llmd_files::Limits {
            file_bytes: 1024,
            root_bytes: 4096,
            entries: 8,
        },
    );
    assert_eq!(
        result.err().unwrap().code,
        llmd_protocol::ErrorCode::Forbidden
    );
}

#[test]
fn live_same_session_beyond_five_minutes_then_second_session() {
    exercise_mode("normal", 0, 13);
}

#[test]
fn live_1025_distinct_writes_with_fresh_heartbeats() {
    exercise_mode("normal", 0, 1025);
}
