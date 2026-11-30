//! Explicitly synthetic composition. No production mode or effectful routing.
use crate::local::{DecisionAudit, DecisionEvent, LocalPolicy, PolicyConfig};
use llmd_agent::{
    scheduler::{Dependencies, MutationIds, Scheduler, Tick},
    v2::DurableStoreV2,
    Clock,
};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, RequestId, Result};
use llmd_security::Control;
use llmd_store::{
    delivery::{DeliveryStatus, DeliveryWorker},
    v2::SqliteStoreV2,
};
use llmd_transport::{Credentials, HttpsTransport, Limits};
use rand::{rngs::OsRng, TryRngCore};
use std::{
    fmt::Write,
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const ECHO: &str = "fixture: Привет 🌍\n\0\"\\";
pub const DB_NAME: &str = "client.sqlite";
pub const CA_NAME: &str = "ca.pem";
pub const MAX_TICKS: u8 = 8;

pub struct WallClock;
impl Clock for WallClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .filter(|n| *n <= w::MAX_SAFE)
            .unwrap_or(w::MAX_SAFE + 1)
    }
}
pub struct RandomIds;
impl MutationIds for RandomIds {
    fn next_id(&self) -> Result<RequestId> {
        let mut bytes = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| E::Unavailable)?;
        let mut id = String::with_capacity(64);
        for b in bytes {
            write!(&mut id, "{b:02x}").map_err(|_| E::Internal)?;
        }
        RequestId::new(id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Run,
    Recover,
    Disabled,
    Revoked,
    PingOnly,
    WrongCredential,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Summary {
    pub completed: u8,
    pub idle: bool,
    pub recovered_receipt: bool,
    pub pending: bool,
    pub orphan_count: usize,
    pub status: w::Link,
    pub error: Option<E>,
}
impl Summary {
    pub fn exit_code(&self) -> u8 {
        if self.error.is_some() || self.pending || self.orphan_count != 0 {
            4
        } else {
            0
        }
    }
}
struct MetadataAudit;
impl DecisionAudit for MetadataAudit {
    fn record(&self, _: DecisionEvent<'_>) -> Result<()> {
        Ok(())
    }
}

pub fn agent() -> AgentId {
    AgentId::new("device-a").expect("constant fixture identity")
}
pub fn actor() -> RequestId {
    RequestId::new("actor-a").expect("constant fixture identity")
}

// The caller must own a disposable local directory. No path is taken from
// network input. Same-UID hostile replacement is outside this fixture trust
// boundary; never point this at user or production data.
pub(crate) fn private_root(root: &Path) -> Result<PathBuf> {
    let uid = rustix::process::geteuid().as_raw();
    if uid == 0 || !root.is_absolute() {
        return Err(E::Forbidden.into());
    }
    let canonical = root.canonicalize().map_err(|_| E::Unavailable)?;
    if canonical != root {
        return Err(E::Forbidden.into());
    }
    let m = fs::symlink_metadata(root).map_err(|_| E::Unavailable)?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(E::Forbidden.into());
    }
    Ok(canonical)
}
fn check_file(path: &Path, private: bool) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| E::Unavailable)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & if private { 0o077 } else { 0o022 } != 0
    {
        return Err(E::Forbidden.into());
    }
    Ok(())
}
pub(crate) fn read_ca(root: &Path) -> Result<Vec<u8>> {
    use rustix::fs::{self as rf, Mode as Permissions, OFlags};
    let path = root.join(CA_NAME);
    check_file(&path, false)?;
    let fd = rf::open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Permissions::empty(),
    )
    .map_err(|_| E::Forbidden)?;
    let f = File::from(fd);
    let m = f.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o022 != 0
    {
        return Err(E::Forbidden.into());
    }
    let mut ca = Vec::new();
    f.take(16_385)
        .read_to_end(&mut ca)
        .map_err(|_| E::Unavailable)?;
    if ca.is_empty() || ca.len() > 16_384 {
        return Err(E::InvalidRequest.into());
    }
    Ok(ca)
}

pub fn open_store(root: &Path, clock: Arc<dyn Clock>) -> Result<SqliteStoreV2> {
    let root = private_root(root)?;
    let db = root.join(DB_NAME);
    for path in [
        &db,
        &root.join("client.sqlite-journal"),
        &root.join("client.sqlite-wal"),
        &root.join("client.sqlite-shm"),
    ] {
        match fs::symlink_metadata(path) {
            Ok(_) => check_file(path, true)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(E::Unavailable.into()),
        }
    }
    SqliteStoreV2::open(db, agent(), clock)
}

/// Bounded current-thread fixture; no detached tasks. SQLite calls execute
/// synchronously on this single thread. No real-time latency guarantee.
pub async fn run(root: &Path, port: u16, ticks: u8, mode: Mode) -> Result<Summary> {
    if port == 0 || !(1..=MAX_TICKS).contains(&ticks) {
        return Err(E::InvalidRequest.into());
    }
    let root = private_root(root)?;
    let ca = read_ca(&root)?;
    let clock = Arc::new(WallClock);
    let now = clock.now();
    let deadline = now
        .checked_add(60_000)
        .filter(|n| *n <= w::MAX_SAFE)
        .ok_or(E::Expired)?;
    let store = open_store(&root, clock.clone())?;
    let token = if mode == Mode::WrongCredential {
        "llmd-fixture-invalid"
    } else {
        "llmd-test-a"
    };
    let transport = HttpsTransport::new_tls_fixture(
        &format!("https://127.0.0.1:{port}"),
        agent(),
        Credentials::new(None, token)?,
        clock.clone(),
        Limits {
            connect_ms: 1000,
            read_ms: 2000,
            total_ms: 3000,
            heartbeat_attempts: 1,
        },
        &ca,
    )?;
    let control = if mode == Mode::Disabled {
        Control::default()
    } else {
        Control::enabled_for_offline()
    };
    let audit = MetadataAudit;
    let mut operations = vec![w::Operation::Ping];
    if mode != Mode::PingOnly {
        operations.extend([
            w::Operation::Echo {
                text: ECHO.to_owned(),
            },
            w::Operation::SystemStatus,
        ]);
    }
    let policy = LocalPolicy::new(
        PolicyConfig {
            actor: actor(),
            agent: agent(),
            server_port: port,
            expires_at: deadline,
            max_jobs: u16::from(MAX_TICKS),
            operations,
        },
        &agent(),
        port,
        clock.as_ref(),
        &audit,
        control.clone(),
    )?;
    if mode == Mode::Revoked {
        policy.revoke();
    }
    let ids = RandomIds;
    let mut result = Summary {
        completed: 0,
        idle: false,
        recovered_receipt: false,
        pending: false,
        orphan_count: 0,
        status: w::Link::Unknown,
        error: None,
    };
    let actor = policy.actor().clone();
    // Never run scheduler after historical lookup during this invocation.
    // Reopening increments the store boot: all old delivery entries are
    // lookup-only under the D16 attempt marker.
    if mode == Mode::Recover {
        if store.claim_ready(actor.clone(), agent()).await? {
            result.idle = true;
        } else if store.next_delivery(&actor)?.is_some() {
            let mut worker = DeliveryWorker::default();
            match tokio::time::timeout(
                Duration::from_secs(5),
                worker.tick(
                    &store,
                    &transport,
                    actor.clone(),
                    clock.now(),
                    ids.next_id()?,
                    || control.check(),
                ),
            )
            .await
            {
                Ok(Ok(DeliveryStatus::Delivered)) => result.recovered_receipt = true,
                Ok(Ok(DeliveryStatus::Idle)) => result.idle = true,
                Ok(Ok(DeliveryStatus::Unknown { .. })) | Err(_) => {
                    result.error = Some(E::UnknownOutcome)
                }
                Ok(Err(e)) => result.error = Some(e.code),
            }
        } else {
            result.error = Some(E::UnknownOutcome);
        }
    } else {
        let mut scheduler = Scheduler::new(
            Dependencies {
                transport: &transport,
                store: &store,
                policy: &policy,
                clock: clock.as_ref(),
                ids: &ids,
            },
            agent(),
            actor.clone(),
            control.clone(),
        );
        let stop = scheduler.stop_control();
        let run_until = tokio::time::Instant::now() + Duration::from_secs(20);
        for _ in 0..ticks {
            match tokio::time::timeout_at(run_until, scheduler.tick()).await {
                Ok(Ok(Tick::Completed)) => result.completed += 1,
                Ok(Ok(Tick::Idle)) => {
                    result.idle = true;
                    break;
                }
                Ok(Err(e)) => {
                    result.error = Some(e.code);
                    break;
                }
                Err(_) => {
                    result.error = Some(E::UnknownOutcome);
                    break;
                }
            }
        }
        let status = scheduler.status();
        result.status = status.link;
        stop.disable();
    }
    result.pending = !store.pending_mutations(1).await?.is_empty();
    result.orphan_count = store.orphan_claims()?.len();
    // Active intent or unconsumed live reservation is a barrier even if no
    // pending mutation is visible. Do not report a successful clean exit.
    if !store.claim_ready(actor, agent()).await? && result.error.is_none() {
        result.error = Some(E::UnknownOutcome);
    }
    Ok(result)
}
