//! Explicit bounded local acceptance. Physical containment remains unverified.
use super::{heartbeat::Heartbeats, OpeningReceipts};
use crate::{
    admin::session_policy::{OrdinaryConfig, OrdinaryLifetime, OrdinaryPolicy},
    fixture_runtime::{actor, agent, private_root, RandomIds, WallClock},
    local::{DecisionAudit, DecisionEvent, LocalPolicy, PolicyConfig},
    personal_runtime::{SessionAcceptance, SiteAcceptance},
};
use llmd_agent::{
    scheduler::{
        session_runtime::{HeartbeatFeed, SessionRoute},
        Dependencies, Scheduler, Tick,
    },
    session::{
        OperationPermit, SessionAdmission, SessionBinding, SessionObservation, SessionState,
        SessionStore, WatchdogState,
    },
    v2::{AuthorizedIntent, DurableStoreV2},
    BoxFuture,
};
use llmd_process::{
    session::{IndependentBroker, SessionProvider},
    session_ipc::SessionIpc,
    v2::{OwnedIo, Profile, Spec},
    Limits,
};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, RequestId, Result};
use llmd_security::Control;
use llmd_store::v2::SqliteStoreV2;
use llmd_terminal::linux_pty::{
    session_adapter::{
        BorrowedSessionRoute, BoundIo, ReadStatus, SessionIo, TerminalSessionProvider,
    },
    Master,
};
use llmd_transport::{Credentials, HttpsTransport};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

struct MediatedIo(SessionIpc, AcceptanceMode);

impl SessionIo for MediatedIo {
    fn read(&mut self, _: &mut [u8]) -> Result<ReadStatus> {
        Err(E::Forbidden.into())
    }

    fn write_once(&mut self, _: &[u8]) -> Result<usize> {
        Err(E::Forbidden.into())
    }

    fn resize(&mut self, _: u16, _: u16) -> Result<()> {
        Err(E::Forbidden.into())
    }

    fn confirmed_effect<'a>(
        &'a mut self,
        permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        Box::pin(async move {
            // IPC has already authenticated the peer and correlated the exact
            // request/job/lease/fence. Reject incomplete read evidence before
            // the borrowed route or scheduler can durably finish the effect.
            let result = self.0.effect(permit).await?;
            if matches!(
                &permit.job().request.operation,
                w::Operation::TerminalRead { .. }
            ) {
                validate_acceptance_read(&result, self.1)?;
            }
            Ok(result)
        })
    }
}

struct Provider {
    ipc: SessionIpc,
    mode: AcceptanceMode,
    limits: Limits,
}

impl TerminalSessionProvider for Provider {
    type Io = MediatedIo;

    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            intent.checkpoint()?;
            if intent.actor() != &binding.actor || intent.job() != &binding.opening {
                return Err(E::Forbidden.into());
            }
            let (profile_id, rows, cols, launch_ms) = match &intent.job().request.operation {
                w::Operation::TerminalOpen {
                    profile_id,
                    rows,
                    cols,
                    ttl_ms,
                } => (profile_id, rows, cols, *ttl_ms),
                w::Operation::TerminalOpenLive {
                    profile_id,
                    rows,
                    cols,
                } => {
                    let end = binding.lifetime.limit(
                        intent
                            .job()
                            .request
                            .deadline
                            .min(intent.job().lease.expires_at),
                    );
                    (
                        profile_id,
                        rows,
                        cols,
                        end.checked_sub(binding.issued_wall_ms).ok_or(E::Expired)?,
                    )
                }
                _ => return Err(E::Forbidden.into()),
            };
            if profile_id.as_str() != "personal-shell" || launch_ms > self.limits.runtime_ms {
                return Err(E::Forbidden.into());
            }
            let spec = Spec::new(
                Profile::Terminal {
                    id: profile_id.clone(),
                    rows: *rows,
                    cols: *cols,
                },
                Limits {
                    runtime_ms: launch_ms,
                    ..self.limits
                },
            )?;
            let observed = self.ipc.prepare(binding, &spec).await?;
            if observed.binding != *binding || observed.state != WatchdogState::Prepared {
                return Err(E::UnknownOutcome.into());
            }
            intent.checkpoint()
        })
    }

    fn start<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, BoundIo<Self::Io>> {
        Box::pin(async move {
            intent.checkpoint()?;
            if intent.actor() != &binding.actor || intent.job() != &binding.opening {
                return Err(E::Forbidden.into());
            }
            let OwnedIo::Terminal { master } = self.ipc.start(binding).await? else {
                return Err(E::UnknownOutcome.into());
            };
            // Compatibility descriptor is detached from the inner terminal.
            // Validate and immediately close it; never issue raw I/O.
            drop(Master::from_owned(master.into())?);
            let observed = self.ipc.observe(binding).await?;
            if observed.binding != *binding || observed.state != WatchdogState::Running {
                return Err(E::UnknownOutcome.into());
            }
            intent.checkpoint()?;
            Ok(BoundIo {
                binding: binding.clone(),
                io: MediatedIo(self.ipc, self.mode),
            })
        })
    }
}

/// Existing mediated route, selected only by protected local acceptance.
pub struct SystemRoute<'a> {
    route: BorrowedSessionRoute<Provider>,
    feed: &'a Heartbeats<'a>,
    store: &'a dyn SessionStore,
    binding: Mutex<Option<SessionBinding>>,
    ipc: SessionIpc,
    policy: &'a LocalPolicy<'a>,
    acceptance: &'a ActiveAcceptance,
}

impl SystemRoute<'_> {
    fn forward(&self, binding: &SessionBinding) -> Result<()> {
        let result = (|| {
            self.acceptance.current()?;
            let (seq, receipt, mono_end, wall_end) = self.feed.authority(binding)?;
            self.ipc
                .accepted_control(binding, seq, &self.feed.actor, &receipt, mono_end, wall_end)
        })();
        if result.is_err() {
            // The independent supervisor and broker stop the exact binding.
            // Never retry AUTH or allow a later receipt to resurrect it.
            self.feed.control.disable();
        }
        result
    }
}

impl HeartbeatFeed for SystemRoute<'_> {
    fn accepted(
        &self,
        actor: &RequestId,
        receipt: &w::Receipt,
        started: &SessionObservation,
        finished: &SessionObservation,
    ) -> Result<()> {
        self.acceptance.current()?;
        self.feed.accepted(actor, receipt, started, finished)?;
        let binding = self.binding.lock().map_err(|_| E::Unavailable)?;
        if let Some(b) = binding.as_ref() {
            self.forward(b)?;
        }
        Ok(())
    }
}

impl SessionRoute for SystemRoute<'_> {
    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.acceptance.current()?;
            if !matches!(
                binding.lifetime,
                llmd_agent::session::SessionLifetime::Bounded(_)
            ) {
                return Err(E::Forbidden.into());
            }
            self.route.prepare(intent, binding).await?;
            {
                let mut slot = self.binding.lock().map_err(|_| E::Unavailable)?;
                if slot.is_some() {
                    return Err(E::Conflict.into());
                }
                *slot = Some(binding.clone());
            }
            // BIND precedes AUTH, AUTH precedes the grant's ARM.
            self.forward(binding)
        })
    }

    fn launch<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.acceptance.current()?;
            self.route.launch(intent, binding).await
        })
    }

    fn durable_handoff<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let record = self.store.lookup(binding).await?;
            record.validate()?;
            if record.binding != *binding || record.state != SessionState::LivePendingAck {
                return Err(E::Conflict.into());
            }
            self.acceptance.current()?;
            self.ipc
                .durable_handoff(binding, self.feed.next(binding)?)?;
            for operation in acceptance_operations(&binding.session_id)? {
                self.policy.approve_owned_handle(operation)?;
            }
            Ok(())
        })
    }

    fn release_stopped<'a>(
        &'a self,
        binding: &'a SessionBinding,
        store: &'a dyn SessionStore,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if !std::ptr::addr_eq(store, self.store) {
                return Err(E::Forbidden.into());
            }
            self.route.release_stopped(binding, self.store).await?;
            let mut slot = self.binding.lock().map_err(|_| E::Unavailable)?;
            if slot.as_ref() != Some(binding) {
                return Err(E::Conflict.into());
            }
            *slot = None;
            Ok(())
        })
    }

    fn action<'a>(
        &'a self,
        permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        Box::pin(async move {
            self.acceptance.current()?;
            self.route.action(permit).await
        })
    }
}

pub fn activation_preflight(reviewed_sha: &str) -> Result<()> {
    let c = SessionAcceptance::load(reviewed_sha)?;
    let (boot, broker) = SessionIpc::reviewed(c.broker_pid)?.identity()?;
    if boot.as_str() != c.boot || broker.as_str() != c.broker {
        return Err(E::Forbidden.into());
    }
    Ok(())
}

// Keep the pre-S13 loopback oracle; only hosted requires a standalone line.
fn validate_acceptance_read(result: &w::OperationResult, mode: AcceptanceMode) -> Result<()> {
    let w::OperationResult::TerminalRead(read) = result else {
        return Err(E::UnknownOutcome.into());
    };
    let w::Data::Hex(encoded) = &read.data else {
        return Err(E::UnknownOutcome.into());
    };
    if read.cursor != 0
        || read.eof
        || encoded.is_empty()
        || encoded.len() > 512
        || !encoded.len().is_multiple_of(2)
        || read.next_cursor != (encoded.len() / 2) as u64
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(E::UnknownOutcome.into());
    }
    let bytes = (0..encoded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).map_err(|_| E::UnknownOutcome.into()))
        .collect::<Result<Vec<_>>>()?;
    let marker = match mode {
        AcceptanceMode::Site => bytes
            .split_inclusive(|b| *b == b'\n')
            .any(|line| line == b"LLMD_OK\n" || line == b"LLMD_OK\r\n"),
        AcceptanceMode::A03 | AcceptanceMode::Mcp => {
            bytes.windows(8).any(|w| w == b"LLMD_OK\n")
                || bytes.windows(9).any(|w| w == b"LLMD_OK\r\n")
        }
    };
    if !marker {
        return Err(E::UnknownOutcome.into());
    }
    Ok(())
}

const WRITE_HEX: &str = "7072696e746620274c4c4d445f25735c6e27204f4b0a";

fn acceptance_operations(sid: &RequestId) -> Result<[w::Operation; 4]> {
    Ok([
        w::Operation::TerminalWrite {
            session_id: sid.clone(),
            write_id: RequestId::new("write-fixed")?,
            data: w::Data::Hex(WRITE_HEX.into()),
        },
        w::Operation::TerminalRead {
            session_id: sid.clone(),
            cursor: 0,
            max_bytes: 256,
        },
        w::Operation::TerminalResize {
            session_id: sid.clone(),
            rows: 30,
            cols: 90,
        },
        w::Operation::TerminalClose {
            session_id: sid.clone(),
        },
    ])
}

struct Audit;
impl DecisionAudit for Audit {
    fn record(&self, event: DecisionEvent<'_>) -> Result<()> {
        writeln!(
            std::io::stderr().lock(),
            "session-acceptance at={} decision={:?} rejection={:?}",
            event.at,
            event.decision,
            event.rejection
        )
        .map_err(|_| E::Unavailable.into())
    }
}

/// Fixed loopback acceptance using the existing single grant owner. No live
/// operation, generic script, admin, remote endpoint, raw PTY or synthetic proof.
pub fn run_acceptance(root: &Path, reviewed_sha: &str) -> Result<u16> {
    run_bounded(root, reviewed_sha, AcceptanceMode::A03)
}

/// Explicit local selector, same reviewed broker and same scheduler. No MCP
/// server or operation generator exists in this client.
pub fn run_mcp_acceptance(root: &Path, reviewed_sha: &str) -> Result<u16> {
    run_bounded(root, reviewed_sha, AcceptanceMode::Mcp)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcceptanceMode {
    A03,
    Mcp,
    Site,
}

impl AcceptanceMode {
    fn expected(self) -> u16 {
        match self {
            Self::A03 => 10,
            Self::Mcp | Self::Site => 5,
        }
    }
}

fn fixed_open() -> Result<w::Operation> {
    Ok(w::Operation::TerminalOpen {
        profile_id: RequestId::new("personal-shell")?,
        rows: 24,
        cols: 80,
        ttl_ms: 30_000,
    })
}

enum ActiveAcceptance {
    Loopback(Box<SessionAcceptance>),
    Site(Box<SiteAcceptance>),
}
macro_rules! common_field {
    ($name:ident, $ty:ty) => {
        fn $name(&self) -> $ty {
            match self {
                Self::Loopback(c) => c.$name.clone(),
                Self::Site(c) => c.marker.$name.clone(),
            }
        }
    };
}
impl ActiveAcceptance {
    common_field!(broker_pid, u32);
    common_field!(boot, String);
    common_field!(broker, String);
    common_field!(guardian, String);
    common_field!(agent_uid, u32);
    common_field!(session_uid, u32);
    common_field!(operator_uid, u32);
    common_field!(expires_at, u64);
    fn current(&self) -> Result<()> {
        match self {
            Self::Loopback(c) => c.current(),
            Self::Site(c) => c.current(),
        }
    }
    fn identities(&self) -> Result<(RequestId, AgentId)> {
        match self {
            Self::Loopback(_) => Ok((actor(), agent())),
            Self::Site(c) => Ok((
                RequestId::new(c.marker.actor.as_str())?,
                AgentId::new(c.marker.agent.as_str())?,
            )),
        }
    }
}

pub fn run_site_acceptance(root: &Path, reviewed_sha: &str, config: &Path) -> Result<u16> {
    let (acceptance, credentials) = SiteAcceptance::load(reviewed_sha, config)?;
    run_active(
        root,
        ActiveAcceptance::Site(Box::new(acceptance)),
        AcceptanceMode::Site,
        Some(credentials),
    )
}

fn run_bounded(root: &Path, reviewed_sha: &str, mode: AcceptanceMode) -> Result<u16> {
    if mode == AcceptanceMode::Site {
        return Err(E::Forbidden.into());
    }
    run_active(
        root,
        ActiveAcceptance::Loopback(Box::new(SessionAcceptance::load(reviewed_sha)?)),
        mode,
        None,
    )
}

fn run_active(
    root: &Path,
    acceptance: ActiveAcceptance,
    mode: AcceptanceMode,
    credentials: Option<Credentials>,
) -> Result<u16> {
    let (actor_id, agent_id) = acceptance.identities()?;
    let ordered = mode != AcceptanceMode::A03;
    let ipc = SessionIpc::reviewed(acceptance.broker_pid())?;
    let (boot, broker) = ipc.identity()?;
    if boot.as_str() != acceptance.boot() || broker.as_str() != acceptance.broker() {
        return Err(E::Forbidden.into());
    }
    let root = private_root(root)?;
    let clock = Arc::new(WallClock);
    let db = if mode == AcceptanceMode::Site {
        "session-site.sqlite"
    } else {
        "session-real.sqlite"
    };
    if mode == AcceptanceMode::Site {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("site-attempted"))
            .map_err(|_| E::Conflict)?
            .sync_all()
            .map_err(|_| E::Unavailable)?;
        fs::File::open(&root)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| E::Unavailable)?;
    }
    for name in [
        db.to_string(),
        format!("{db}-journal"),
        format!("{db}-wal"),
        format!("{db}-shm"),
    ] {
        match fs::symlink_metadata(root.join(name)) {
            Ok(_) if ordered => return Err(E::Conflict.into()),
            Ok(m)
                if m.is_file()
                    && m.uid() == acceptance.agent_uid()
                    && m.nlink() == 1
                    && m.mode() & 0o077 == 0 => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(E::Forbidden.into()),
        }
    }
    // A new MCP trial must never replay an uncertain previous trial. Preserve
    // its database for independent review. create_new also rejects concurrent
    // launches sharing this private state directory.
    if ordered {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(db))
            .map_err(|_| E::Conflict)?;
    }
    let store = SqliteStoreV2::open(root.join(db), agent_id.clone(), clock.clone())?;
    let transport = match (&acceptance, credentials) {
        (ActiveAcceptance::Site(c), Some(credentials)) => HttpsTransport::new_site_v2(
            &c.marker.origin,
            agent_id.clone(),
            credentials,
            clock.clone(),
            llmd_transport::Limits {
                connect_ms: 1000,
                read_ms: 2000,
                total_ms: 3000,
                heartbeat_attempts: 1,
            },
        )?,
        (ActiveAcceptance::Loopback(acceptance), None) => HttpsTransport::new_tls_fixture(
            &format!("https://127.0.0.1:{}", acceptance.port),
            agent_id.clone(),
            Credentials::new(None, "llmd-test-a")?,
            clock.clone(),
            llmd_transport::Limits {
                connect_ms: 1000,
                read_ms: 2000,
                total_ms: 3000,
                heartbeat_attempts: 1,
            },
            &acceptance.ca()?,
        )?,
        _ => return Err(E::Forbidden.into()),
    };
    let control = Control::enabled_for_offline();
    let env = Heartbeats::new(
        actor_id.clone(),
        agent_id.clone(),
        boot,
        broker,
        RequestId::new(acceptance.guardian().as_str())?,
        (clock.as_ref(), &store),
        control.clone(),
    );
    let ordinary = OrdinaryPolicy::new(
        OrdinaryConfig {
            actor: actor_id.clone(),
            agent: agent_id.clone(),
            generation: env.generation.clone(),
            boot: env.boot.clone(),
            broker: env.broker.clone(),
            ordinary_uid: acceptance.session_uid(),
            operator_uid: acceptance.operator_uid(),
            agent_uid: acceptance.agent_uid(),
            lifetime: OrdinaryLifetime::Bounded {
                expires_at: acceptance.expires_at(),
                max_ttl_ms: 30_000,
            },
        },
        &env,
    )?;
    let policy = match &acceptance {
        ActiveAcceptance::Site(c) => LocalPolicy::new_site(
            c,
            &agent_id,
            fixed_open()?,
            clock.as_ref(),
            &Audit,
            control.clone(),
        )?,
        ActiveAcceptance::Loopback(c) => {
            let policy = LocalPolicy::new(
                PolicyConfig {
                    actor: actor_id.clone(),
                    agent: agent_id.clone(),
                    server_port: c.port,
                    expires_at: c.expires_at,
                    max_jobs: mode.expected(),
                    operations: vec![fixed_open()?],
                },
                &agent_id,
                c.port,
                clock.as_ref(),
                &Audit,
                control.clone(),
            )?;
            if ordered {
                policy.with_ordered_acceptance()?
            } else {
                policy
            }
        }
    };
    let watchdog = SessionProvider::explicit(ipc);
    let route = SystemRoute {
        route: BorrowedSessionRoute::new(Provider {
            ipc,
            mode,
            limits: Limits {
                memory_bytes: 128 * 1024 * 1024,
                tasks: 16,
                cpu_millis_per_second: 500,
                runtime_ms: 30_000,
            },
        }),
        feed: &env,
        store: &store,
        binding: Mutex::new(None),
        ipc,
        policy: &policy,
        acceptance: &acceptance,
    };
    let ids = RandomIds;
    let receipts = OpeningReceipts::new(
        &transport,
        &store,
        clock.as_ref(),
        &ids,
        actor_id.clone(),
        agent_id.clone(),
    );
    let scheduler = Scheduler::new(
        Dependencies {
            transport: &transport,
            store: &store,
            policy: &policy,
            clock: clock.as_ref(),
            ids: &ids,
        },
        agent_id.clone(),
        actor_id.clone(),
        control.clone(),
    );
    let admission = SessionAdmission {
        policy: &ordinary,
        environment: &env,
        store: &store,
        watchdog: &watchdog,
        receipts: &receipts,
    };
    let mut scheduler = if mode == AcceptanceMode::Site {
        scheduler.with_fixed_hosted_sessions(admission, &route)
    } else {
        scheduler.with_sessions(admission, &route)
    }
    .with_session_heartbeat(&route);
    let supervisor = scheduler.session_supervisor().ok_or(E::Unavailable)?;
    let done = AtomicBool::new(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| E::Unavailable)?;
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| -> Result<()> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| E::Unavailable)?;
            while !done.load(Ordering::Acquire) {
                if let Err(error) = acceptance.current().and_then(|()| supervisor.check()) {
                    control.disable();
                    let _ = rt.block_on(supervisor.request_stop());
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(())
        });
        let result = runtime.block_on(async {
            let end = tokio::time::Instant::now() + Duration::from_secs(85);
            let mut count = 0;
            loop {
                acceptance.current()?;
                control.check()?;
                match tokio::time::timeout_at(end, scheduler.tick()).await {
                    Ok(Ok(Tick::Completed)) => {
                        count += 1;
                        if ordered {
                            policy.confirm_ordered_completion(usize::from(count))?;
                        }
                    }
                    Ok(Ok(Tick::Idle)) if count == mode.expected() => break,
                    Ok(Ok(Tick::Idle)) => (),
                    Ok(Err(error)) => return Err(error),
                    Err(_) => return Err(E::UnknownOutcome.into()),
                }
                if count > mode.expected() || tokio::time::Instant::now() >= end {
                    return Err(E::UnknownOutcome.into());
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            if ordered {
                acceptance.current()?;
                control.check()?;
                if route.binding.lock().map_err(|_| E::Unavailable)?.is_some() {
                    return Err(E::UnknownOutcome.into());
                }
            }
            if !store
                .claim_ready(actor_id.clone(), agent_id.clone())
                .await?
                || !store.pending_mutations(1).await?.is_empty()
                || !store.recover(&agent_id).await?.is_empty()
            {
                return Err(E::UnknownOutcome.into());
            }
            Ok(count)
        });
        done.store(true, Ordering::Release);
        let worker_result = worker.join().map_err(|_| E::UnknownOutcome);
        if result.is_err() || !matches!(&worker_result, Ok(Ok(()))) {
            control.disable();
            let cleanup = runtime.block_on(scheduler.shutdown_sessions());
            if ordered && cleanup.is_err() {
                eprintln!("MCP acceptance cleanup uncertain; independent stop proof required");
                return Err(E::UnknownOutcome.into());
            }
        }
        let count = result?;
        worker_result??;
        Ok(count)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_result(encoded: &str, cursor: u64, next_cursor: u64, eof: bool) -> w::OperationResult {
        w::OperationResult::TerminalRead(w::TerminalRead {
            cursor,
            next_cursor,
            data: w::Data::Hex(encoded.into()),
            eof,
        })
    }

    #[test]
    fn real_read_requires_complete_actual_marker() {
        // Echo followed by fragments accumulated inside the single broker EFFECT.
        let accumulated = format!("{WRITE_HEX}4c4c4d445f4f4b0d0a");
        for valid in ["4c4c4d445f4f4b0a", "4c4c4d445f4f4b0d0a", &accumulated] {
            for mode in [AcceptanceMode::A03, AcceptanceMode::Mcp, AcceptanceMode::Site] {
                assert!(validate_acceptance_read(
                    &read_result(valid, 0, (valid.len() / 2) as u64, false),
                    mode,
                )
                .is_ok());
            }
        }
        let over_cap = format!("{}4c4c4d445f4f4b0a", "00".repeat(249));
        for invalid in [
            "",
            WRITE_HEX,
            "4c4c4d44",
            "4c4c4d445f4f4b",
            "4c4c4d445f4f4b0d",
            "4C4c4d445f4f4b0a",
            "4c4c4d445f4f4b0a0",
            "zz",
            &over_cap,
        ] {
            for mode in [AcceptanceMode::A03, AcceptanceMode::Mcp, AcceptanceMode::Site] {
                assert!(validate_acceptance_read(
                    &read_result(invalid, 0, (invalid.len() / 2) as u64, false),
                    mode,
                )
                .is_err());
            }
        }
        for invalid in [
            read_result("4c4c4d445f4f4b0a", 1, 9, false),
            read_result("4c4c4d445f4f4b0a", 0, 7, false),
            read_result("4c4c4d445f4f4b0a", 0, 8, true),
            w::OperationResult::TerminalRead(w::TerminalRead {
                cursor: 0,
                next_cursor: 8,
                data: w::Data::Utf8("LLMD_OK\n".into()),
                eof: false,
            }),
        ] {
            for mode in [AcceptanceMode::A03, AcceptanceMode::Mcp, AcceptanceMode::Site] {
                assert!(validate_acceptance_read(&invalid, mode).is_err());
            }
        }
        for prefixed in ["584c4c4d445f4f4b0a", "584c4c4d445f4f4b0d0a"] {
            let read = read_result(prefixed, 0, (prefixed.len() / 2) as u64, false);
            assert!(validate_acceptance_read(&read, AcceptanceMode::A03).is_ok());
            assert!(validate_acceptance_read(&read, AcceptanceMode::Mcp).is_ok());
            assert!(validate_acceptance_read(&read, AcceptanceMode::Site).is_err());
        }
    }

    #[test]
    fn mcp_admission_requires_exact_order_and_confirmed_ticks() {
        use llmd_agent::{v2::LocalPolicyV2, Clock};
        use llmd_protocol::{JobId, LeaseId};
        use std::sync::atomic::AtomicU64;

        struct TestClock(AtomicU64);
        impl Clock for TestClock {
            fn now(&self) -> u64 {
                self.0.load(Ordering::Relaxed)
            }
        }

        let clock = TestClock(AtomicU64::new(1));
        let policy = LocalPolicy::new(
            PolicyConfig {
                actor: actor(),
                agent: agent(),
                server_port: 12345,
                expires_at: 100,
                max_jobs: AcceptanceMode::Mcp.expected(),
                operations: vec![fixed_open().unwrap()],
            },
            &agent(),
            12345,
            &clock,
            &Audit,
            Control::enabled_for_offline(),
        )
        .unwrap()
        .with_ordered_acceptance()
        .unwrap();
        let job = |id: &str, operation| w::LeasedJob {
            request: w::Request {
                protocol_version: w::VERSION,
                request_id: RequestId::new(id).unwrap(),
                agent_id: agent(),
                job_id: JobId::new(id).unwrap(),
                deadline: 90,
                operation,
            },
            lease: w::Lease {
                lease_id: LeaseId::new(id).unwrap(),
                fencing_token: 1,
                expires_at: 80,
            },
        };
        let open = job("open", fixed_open().unwrap());
        let ops = acceptance_operations(&RequestId::new("scope").unwrap()).unwrap();
        let write = job("write", ops[0].clone());
        // Empty polls cannot manufacture a completed admission.
        assert!(policy.confirm_ordered_completion(1).is_err());
        assert!(policy.authorize(&actor(), &write).is_err());
        assert!(policy
            .authorize(&RequestId::new("other").unwrap(), &open)
            .is_err());
        assert!(policy.authorize(&actor(), &open).is_ok());
        assert!(policy.authorize(&actor(), &open).is_ok()); // checkpoint
        for op in &ops {
            policy.approve_owned_handle(op.clone()).unwrap();
        }
        assert!(policy.authorize(&actor(), &write).is_err());
        assert!(policy
            .authorize(&actor(), &job("another-open", fixed_open().unwrap()))
            .is_err());
        policy.confirm_ordered_completion(1).unwrap();
        assert!(policy.authorize(&actor(), &open).is_err());
        assert!(policy
            .authorize(&actor(), &job("early-close", ops[3].clone()))
            .is_err());
        assert!(policy
            .authorize(
                &actor(),
                &job(
                    "wrong-data",
                    w::Operation::TerminalWrite {
                        session_id: RequestId::new("scope").unwrap(),
                        write_id: RequestId::new("write-fixed").unwrap(),
                        data: w::Data::Hex("00".into()),
                    }
                ),
            )
            .is_err());
        for (i, op) in ops.into_iter().enumerate() {
            let id = format!("step-{i}");
            let current = job(&id, op);
            assert!(policy.authorize(&actor(), &current).is_ok());
            assert!(policy
                .authorize(&actor(), &job("retry", current.request.operation.clone()))
                .is_err());
            if i == 0 {
                clock.0.store(80, Ordering::Relaxed);
                assert!(policy.authorize(&actor(), &current).is_err());
                clock.0.store(1, Ordering::Relaxed);
            }
            policy.confirm_ordered_completion(i + 2).unwrap();
            assert!(policy.authorize(&actor(), &current).is_err());
        }
        assert!(policy.authorize(&actor(), &open).is_err());
        assert!(policy.confirm_ordered_completion(6).is_err());
        assert_eq!(AcceptanceMode::A03.expected(), 10);
        assert_eq!(AcceptanceMode::Site.expected(), 5);
        assert!(run_site_acceptance(
            Path::new("/nonexistent"),
            "not-a-sha",
            Path::new("/no-config")
        )
        .is_err());
        assert!(run_mcp_acceptance(Path::new("/nonexistent"), "not-a-sha").is_err());
    }

    #[test]
    fn fixed_operations_and_no_ambient_enable() {
        let ops = acceptance_operations(&RequestId::new("scope").unwrap()).unwrap();
        assert!(
            matches!(&ops[0], w::Operation::TerminalWrite { data: w::Data::Hex(bytes), .. } if bytes == WRITE_HEX)
        );
        assert!(matches!(
            &ops[1],
            w::Operation::TerminalRead {
                cursor: 0,
                max_bytes: 256,
                ..
            }
        ));
        assert!(activation_preflight("not-a-sha").is_err());
    }
}
