use llmd_agent::{
    v2::{Admission, DurableStoreV2, LocalPolicyV2, PolicyGrant},
    Clock,
};
use llmd_files::{finite_stat::FiniteStat, Limits, Root};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, JobId, LeaseId, RequestId, Result};
use llmd_security::{Cancellation, Control};
use llmd_store::v2::SqliteStoreV2;
use std::{
    fs::{self, File, Permissions},
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

fn id(s: &str) -> RequestId {
    RequestId::new(s).unwrap()
}

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

enum Action {
    Revoke,
    Expire,
    Replace(PathBuf),
}
struct Policy {
    calls: AtomicUsize,
    action: Mutex<Option<(usize, Action)>>,
}
impl LocalPolicyV2 for Policy {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let mut action = self.action.lock().unwrap();
        if action.as_ref().is_some_and(|(at, _)| n >= *at) {
            match action.take().unwrap().1 {
                Action::Revoke => return Err(E::Forbidden.into()),
                Action::Expire => {
                    return Ok(PolicyGrant {
                        actor: actor.clone(),
                        job: job.clone(),
                        expires_at: 1,
                    });
                }
                Action::Replace(path) => {
                    fs::rename(&path, path.with_extension("old")).unwrap();
                    put(&path, b"replacement");
                }
            }
        }
        Ok(PolicyGrant {
            actor: actor.clone(),
            job: job.clone(),
            expires_at: 100,
        })
    }
}

fn put(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn stat_op(root: &str, path: &str) -> w::Operation {
    w::Operation::FilesStat {
        root: id(root),
        path: path.into(),
    }
}

fn run(
    operation: w::Operation,
    root_id: &str,
    path: &str,
    action: Option<(usize, Action)>,
    expired: bool,
) -> Result<w::OperationResult> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, Permissions::from_mode(0o700)).unwrap();
    let sub = root.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, Permissions::from_mode(0o700)).unwrap();
    put(&sub.join("file"), b"abc");
    put(&root.join("other"), b"private");
    put(&temp.path().join("outside"), b"outside");
    put(&root.join("large"), &[0; 65]);
    symlink(temp.path().join("outside"), root.join("link")).unwrap();
    symlink(temp.path(), root.join("escape")).unwrap();
    let adapter = FiniteStat::new(
        id("root"),
        Root::new(
            File::open(&root).unwrap(),
            Limits {
                file_bytes: 64,
                root_bytes: 256,
                entries: 32,
            },
        )
        .unwrap(),
    );
    let clock = Arc::new(TestClock(AtomicU64::new(1)));
    let agent = AgentId::new("agent").unwrap();
    let store = SqliteStoreV2::open(
        temp.path().join("store.sqlite"),
        agent.clone(),
        clock.clone(),
    )
    .unwrap();
    let policy = Policy {
        calls: AtomicUsize::new(0),
        action: Mutex::new(None),
    };
    let control = Control::enabled_for_offline();
    let cancel = Cancellation::default();
    let actor = id("actor");
    let job = w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: id("request"),
            agent_id: agent.clone(),
            job_id: JobId::new("job").unwrap(),
            deadline: 100,
            operation,
        },
        lease: w::Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 1,
            expires_at: 90,
        },
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let admission = Admission {
        agent: &agent,
        policy: &policy,
        store: &store,
        clock: clock.as_ref(),
        control: &control,
        cancellation: &cancel,
    };
    assert!(rt.block_on(store.claim_ready(actor.clone(), agent.clone()))?);
    let claim = w::DeviceRequest {
        protocol_version: w::VERSION,
        request_id: id("claim"),
        agent_id: agent.clone(),
        deadline: 80,
        payload: w::Mutation::Claim(w::Claim { limit: 1 }),
    };
    rt.block_on(store.persist_mutation(claim.clone()))?;
    assert!(rt.block_on(store.begin_attempt(actor.clone(), claim.clone()))?);
    rt.block_on(store.acknowledge_live_claim(
        actor.clone(),
        w::Receipt {
            original: claim.clone(),
            reply: w::DeviceResponse {
                protocol_version: w::VERSION,
                request_id: claim.request_id,
                agent_id: agent.clone(),
                payload: w::MutationReply::Claim(w::Claimed {
                    jobs: vec![job.clone()],
                }),
            },
        },
    ))?;
    let intent = rt.block_on(admission.authorize_claim(actor, job))?;
    if let Some((offset, action)) = action {
        let action = match action {
            Action::Replace(relative) => Action::Replace(root.join(relative)),
            other => other,
        };
        *policy.action.lock().unwrap() =
            Some((policy.calls.load(Ordering::SeqCst) + offset, action));
    }
    if expired {
        clock.0.store(90, Ordering::SeqCst);
    }
    adapter.stat(&intent, &id(root_id), path)
}

#[test]
fn exact_file_and_directory() {
    for (path, directory, size) in [("sub/file", false, 3), ("sub", true, 0)] {
        assert_eq!(
            run(stat_op("root", path), "root", path, None, false).unwrap(),
            w::OperationResult::FilesStat(w::FileEntry {
                path: path.into(),
                directory,
                size,
            })
        );
    }
}

#[test]
fn wrong_operation_root_and_path() {
    for (operation, root, path) in [
        (w::Operation::Ping, "root", "sub/file"),
        (stat_op("root", "sub/file"), "other", "sub/file"),
        (stat_op("other", "sub/file"), "other", "sub/file"),
        (stat_op("root", "sub/file"), "root", "other"),
    ] {
        assert_eq!(
            run(operation, root, path, None, false).unwrap_err().code,
            E::Forbidden
        );
    }
}

#[test]
fn symlink_missing_traversal_and_quota() {
    for path in ["link", "escape/outside", "missing", "large"] {
        assert!(run(stat_op("root", path), "root", path, None, false).is_err());
    }
    assert!(run(
        stat_op("root", "sub/file"),
        "root",
        "../outside",
        None,
        false
    )
    .is_err());
}

#[test]
fn revoked_or_expired_during_probe() {
    for (action, code) in [(Action::Revoke, E::Forbidden), (Action::Expire, E::Expired)] {
        assert_eq!(
            run(
                stat_op("root", "sub/file"),
                "root",
                "sub/file",
                Some((4, action)),
                false,
            )
            .unwrap_err()
            .code,
            code
        );
    }
    assert_eq!(
        run(stat_op("root", "sub/file"), "root", "sub/file", None, true)
            .unwrap_err()
            .code,
        E::Expired
    );
}

#[test]
fn replacement_race_is_rejected() {
    assert_eq!(
        run(
            stat_op("root", "sub/file"),
            "root",
            "sub/file",
            Some((5, Action::Replace("sub/file".into()))),
            false,
        )
        .unwrap_err()
        .code,
        E::Conflict
    );
}
