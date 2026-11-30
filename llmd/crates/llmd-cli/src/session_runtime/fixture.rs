//! Fixed benign synthetic acceptance mode. No process, shell, systemd or
//! production provider is launched. Stop evidence is a synthetic state assertion
//! confined to this disposable local database and test-only TLS identity.
use super::{heartbeat::Heartbeats, OpeningReceipts, StatModule};
use crate::{
    admin::session_policy::{OrdinaryConfig, OrdinaryLifetime, OrdinaryPolicy},
    fixture_runtime::{actor, agent, private_root, read_ca, RandomIds, WallClock},
    local::{DecisionAudit, DecisionEvent, LocalPolicy, PolicyConfig},
};
use llmd_agent::{
    scheduler::{
        routing::{FixedStatRoute, StatInput},
        session_runtime::SessionRoute,
        Dependencies, MutationIds, Scheduler, Tick,
    },
    session::{
        OperationPermit, SessionAdmission, SessionBinding, SessionEnvironment, SessionIdentifiers,
        SessionState, SessionStopEvidence, SessionStore, SessionWatchdog, WatchdogObservation,
        WatchdogState,
    },
    v2::{AuthorizedIntent, DurableStoreV2},
    BoxFuture, Clock,
};
use llmd_protocol::{v2 as w, ErrorCode as E, RequestId, Result};
use llmd_security::Control;
use llmd_store::v2::SqliteStoreV2;
use llmd_terminal::linux_pty::session_adapter::{
    BorrowedSessionRoute, BoundIo, ReadStatus, SessionIo, TerminalSessionProvider,
};
use llmd_transport::{Credentials, HttpsTransport, Limits};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

fn id(s: &str) -> Result<RequestId> {
    RequestId::new(s)
}

fn write_operation(sid: &RequestId, index: usize) -> Result<w::Operation> {
    let write_id = if index == 0 {
        id("write-fixed")?
    } else {
        id(&format!("write-{}", index + 2))?
    };
    Ok(w::Operation::TerminalWrite {
        session_id: sid.clone(),
        write_id,
        data: w::Data::Hex("00ff41".into()),
    })
}

fn operations(sid: &RequestId) -> Result<[w::Operation; 4]> {
    Ok([
        write_operation(sid, 0)?,
        w::Operation::TerminalRead {
            session_id: sid.clone(),
            cursor: 0,
            max_bytes: 4,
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
    fn record(&self, _: DecisionEvent<'_>) -> Result<()> {
        Ok(())
    }
}

struct Slot {
    binding: SessionBinding,
    phase: WatchdogState,
    handed: bool,
    bytes: Vec<u8>,
    writes: usize,
    size: (u16, u16),
}

#[derive(Default)]
struct State {
    slot: Option<Slot>,
    stopped: Vec<SessionBinding>,
    effects: usize,
}

struct FixtureProvider<'a> {
    env: &'a Heartbeats<'a>,
    first_writes: usize,
    state: Mutex<State>,
}

impl FixtureProvider<'_> {
    fn exact<'a>(state: &'a mut State, b: &SessionBinding) -> Result<&'a mut Slot> {
        let slot = state.slot.as_mut().ok_or(E::Unavailable)?;
        if slot.binding != *b {
            return Err(E::Forbidden.into());
        }
        Ok(slot)
    }

    fn live(&self, b: &SessionBinding) -> Result<()> {
        let now = self.env.observe()?;
        b.check_observation(&now, &now)
    }

    fn stop_exact(&self, b: &SessionBinding) -> Result<SessionStopEvidence> {
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        if !state.stopped.contains(b) {
            if state.stopped.len() >= 2 {
                return Err(E::QuotaExceeded.into());
            }
            Self::exact(&mut state, b)?;
            state.slot = None;
            state.stopped.push(b.clone());
        }
        // No child or descriptor exists in this synthetic provider.
        Ok(SessionStopEvidence {
            binding: b.clone(),
            sealed_empty: true,
            root_reaped: true,
            cleanup_observed: true,
        })
    }
}

impl SessionWatchdog for FixtureProvider<'_> {
    fn allocate(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
        intent.checkpoint()?;
        let state = self.state.lock().map_err(|_| E::Unavailable)?;
        if state.slot.is_some() || state.stopped.len() >= 2 {
            return Err(E::Conflict.into());
        }
        let job = intent.job();
        Ok(SessionIdentifiers {
            session_id: RandomIds.next_id()?,
            scope: w::ScopeIdentity {
                agent_id: job.request.agent_id.clone(),
                job_id: job.request.job_id.clone(),
                lease_id: job.lease.lease_id.clone(),
                fencing_token: job.lease.fencing_token,
                generation: RandomIds.next_id()?,
            },
        })
    }

    fn arm<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            self.live(b)?;
            let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
            let slot = Self::exact(&mut state, b)?;
            if slot.phase != WatchdogState::Prepared {
                return Err(E::Conflict.into());
            }
            slot.phase = WatchdogState::Armed;
            Ok(WatchdogObservation {
                binding: b.clone(),
                state: slot.phase,
            })
        })
    }

    fn observe<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            self.live(b)?;
            let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
            let slot = Self::exact(&mut state, b)?;
            Ok(WatchdogObservation {
                binding: b.clone(),
                state: slot.phase,
            })
        })
    }

    fn stop<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async move { self.stop_exact(b) })
    }

    fn recover_stop<'a>(&'a self, _: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        // Never invent stop proof for a record from a previous invocation.
        Box::pin(async { Err(E::UnknownOutcome.into()) })
    }
}

struct Channel<'a>(&'a FixtureProvider<'a>);

impl SessionIo for Channel<'_> {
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
            permit.checkpoint().await?;
            let b = permit.binding();
            let op = &permit.job().request.operation;
            let result = {
                let mut state = self.0.state.lock().map_err(|_| E::Unavailable)?;
                self.0.live(b)?;
                if self.0.env.clock.now() >= permit.deadline() {
                    return Err(E::Expired.into());
                }
                let writes = if state.stopped.is_empty() {
                    self.0.first_writes
                } else {
                    1
                };
                let exact = operations(&b.session_id)?;
                let slot = FixtureProvider::exact(&mut state, b)?;
                if !slot.handed || slot.phase != WatchdogState::Running {
                    return Err(E::Forbidden.into());
                }
                let result = if slot.writes < writes
                    && op == &write_operation(&b.session_id, slot.writes)?
                {
                    let w::Operation::TerminalWrite { write_id, .. } = op else {
                        return Err(E::Forbidden.into());
                    };
                    // This fixed synthetic oracle returns the first three bytes
                    // for its single read, not a physical PTY transcript.
                    if slot.writes == 0 {
                        slot.bytes.extend([0, 255, 65]);
                    }
                    slot.writes += 1;
                    w::OperationResult::TerminalWritten {
                        session_id: b.session_id.clone(),
                        write_id: write_id.clone(),
                        bytes: 3,
                    }
                } else if slot.writes == writes && op == &exact[1] && slot.bytes == [0, 255, 65] {
                    let hex = slot
                        .bytes
                        .iter()
                        .map(|v| format!("{v:02x}"))
                        .collect::<String>();
                    w::OperationResult::TerminalRead(w::TerminalRead {
                        cursor: 0,
                        next_cursor: slot.bytes.len() as u64,
                        data: w::Data::Hex(hex),
                        eof: false,
                    })
                } else if slot.writes == writes && op == &exact[2] && slot.size == (24, 80) {
                    slot.size = (30, 90);
                    w::OperationResult::TerminalResized {
                        session_id: b.session_id.clone(),
                        rows: slot.size.0,
                        cols: slot.size.1,
                    }
                } else {
                    return Err(E::Forbidden.into());
                };
                state.effects += 1;
                result
            };
            permit.checkpoint().await?;
            Ok(result)
        })
    }
}

impl<'p> TerminalSessionProvider for &'p FixtureProvider<'p> {
    type Io = Channel<'p>;

    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        b: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            intent.checkpoint()?;
            self.live(b)?;
            if intent.actor() != &b.actor || intent.job() != &b.opening {
                return Err(E::Forbidden.into());
            }
            let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
            if state.slot.is_some()
                || state
                    .stopped
                    .iter()
                    .any(|old| old.session_id == b.session_id || old.scope == b.scope)
            {
                return Err(E::Conflict.into());
            }
            state.slot = Some(Slot {
                binding: b.clone(),
                phase: WatchdogState::Prepared,
                handed: false,
                bytes: Vec::new(),
                writes: 0,
                size: (24, 80),
            });
            Ok(())
        })
    }

    fn start<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        b: &'a SessionBinding,
    ) -> BoxFuture<'a, BoundIo<Self::Io>> {
        Box::pin(async move {
            intent.checkpoint()?;
            self.live(b)?;
            let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
            let slot = FixtureProvider::exact(&mut state, b)?;
            if slot.phase != WatchdogState::Armed {
                return Err(E::Conflict.into());
            }
            slot.phase = WatchdogState::Running;
            Ok(BoundIo {
                binding: b.clone(),
                io: Channel(self),
            })
        })
    }
}

struct Route<'a> {
    provider: &'a FixtureProvider<'a>,
    inner: BorrowedSessionRoute<&'a FixtureProvider<'a>>,
    store: &'a dyn SessionStore,
    policy: &'a LocalPolicy<'a>,
}

impl SessionRoute for Route<'_> {
    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        b: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        self.inner.prepare(intent, b)
    }

    fn launch<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        b: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        self.inner.launch(intent, b)
    }

    fn durable_handoff<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let record = self.store.lookup(b).await?;
            record.validate()?;
            if record.binding != *b || record.state != SessionState::LivePendingAck {
                return Err(E::Conflict.into());
            }
            self.provider.live(b)?;
            let mut state = self.provider.state.lock().map_err(|_| E::Unavailable)?;
            let slot = FixtureProvider::exact(&mut state, b)?;
            if slot.handed || slot.phase != WatchdogState::Running {
                return Err(E::Conflict.into());
            }
            // Preserve the old exact bounded policy path. Live operations use
            // only a checked current grant, never a pre-populated inventory.
            if matches!(b.lifetime, llmd_agent::session::SessionLifetime::Bounded(_)) {
                for op in operations(&b.session_id)? {
                    self.policy.approve_owned_handle(op)?;
                }
            }
            slot.handed = true;
            Ok(())
        })
    }

    fn release_stopped<'a>(
        &'a self,
        b: &'a SessionBinding,
        store: &'a dyn SessionStore,
    ) -> BoxFuture<'a, ()> {
        if !std::ptr::addr_eq(store, self.store) {
            return Box::pin(async { Err(E::Forbidden.into()) });
        }
        SessionRoute::release_stopped(&self.inner, b, self.store)
    }

    fn action<'a>(
        &'a self,
        permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        self.inner.action(permit)
    }
}

/// Local explicitly synthetic acceptance only. The root must be a new
/// disposable private directory, populated by the loopback TLS fixture.
pub fn run(root: &Path, port: u16, ticks: u16) -> Result<u16> {
    run_mode(root, port, ticks, false)
}

/// Fixed synthetic live script; no production clock or endpoint selection.
pub fn run_live(root: &Path, port: u16, ticks: u16) -> Result<u16> {
    run_mode(root, port, ticks, true)
}

enum FixtureClock {
    Real,
    Controlled(AtomicU64),
}

impl Clock for FixtureClock {
    fn now(&self) -> u64 {
        match self {
            Self::Real => WallClock.now(),
            Self::Controlled(now) => now.load(Ordering::SeqCst),
        }
    }
}

impl FixtureClock {
    fn advance(&self, step: u64) -> Result<()> {
        let Self::Controlled(now) = self else {
            return Err(E::Forbidden.into());
        };
        now.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
            old.checked_add(step)
        })
        .map_err(|_| E::Expired)?;
        Ok(())
    }
}

fn run_mode(root: &Path, port: u16, ticks: u16, live: bool) -> Result<u16> {
    let (first_writes, step) = match (live, ticks) {
        (false, 12) => (1_u16, 0),
        (true, 24) => (13, 25_000),
        (true, 1036) => (1025, 350),
        _ => return Err(E::InvalidRequest.into()),
    };
    let expected = first_writes + 10;
    if port == 0 {
        return Err(E::InvalidRequest.into());
    }
    let root = private_root(root)?;
    let ca = read_ca(&root)?;
    let clock = Arc::new(if live {
        FixtureClock::Controlled(AtomicU64::new(1000))
    } else {
        FixtureClock::Real
    });
    let deadline = clock
        .now()
        .checked_add(if live { 1_000_000 } else { 90_000 })
        .ok_or(E::Expired)?;
    // A synthetic stop proof must never enter a prior or production database.
    for name in [
        "session-fixture.sqlite",
        "session-fixture.sqlite-journal",
        "session-fixture.sqlite-wal",
        "session-fixture.sqlite-shm",
    ] {
        match fs::symlink_metadata(root.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(E::Forbidden.into()),
        }
    }
    let store = SqliteStoreV2::open(root.join("session-fixture.sqlite"), agent(), clock.clone())?;
    let transport = HttpsTransport::new_tls_fixture(
        &format!("https://127.0.0.1:{port}"),
        agent(),
        Credentials::new(None, "llmd-test-a")?,
        clock.clone(),
        Limits {
            connect_ms: 1000,
            read_ms: 2000,
            total_ms: 3000,
            heartbeat_attempts: 1,
        },
        &ca,
    )?;
    let control = Control::enabled_for_offline();
    let env = Heartbeats::new(
        actor(),
        agent(),
        id("fixture-boot")?,
        RandomIds.next_id()?,
        id("fixture-policy")?,
        (clock.as_ref(), &store),
        control.clone(),
    )
    .with_fixture_clock(live);
    let ordinary = OrdinaryPolicy::new(
        OrdinaryConfig {
            actor: actor(),
            agent: agent(),
            generation: env.generation.clone(),
            boot: env.boot.clone(),
            broker: env.broker.clone(),
            // Synthetic identities only; no real process or UID switch.
            ordinary_uid: 10001,
            operator_uid: 10002,
            agent_uid: 10003,
            lifetime: if live {
                OrdinaryLifetime::Live {
                    policy_end_at: None,
                }
            } else {
                OrdinaryLifetime::Bounded {
                    expires_at: deadline,
                    max_ttl_ms: 30_000,
                }
            },
        },
        &env,
    )?;
    let input = StatInput {
        root: id("fixture-root")?,
        path: "fixture.txt".into(),
    };
    let stat_dir = root.join("stat");
    // Root requires a dedicated owner and zero group/other access.
    // Create with private modes atomically, rather than chmod after creation.
    DirBuilder::new()
        .mode(0o700)
        .create(&stat_dir)
        .map_err(|_| E::Unavailable)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(stat_dir.join("fixture.txt"))
        .and_then(|mut file| file.write_all(b"fixed fixture abc"))
        .map_err(|_| E::Unavailable)?;
    let module = StatModule(llmd_files::finite_stat::FiniteStat::new(
        input.root.clone(),
        llmd_files::Root::new(
            File::open(&stat_dir).map_err(|_| E::Unavailable)?,
            llmd_files::Limits {
                file_bytes: 1024,
                root_bytes: 4096,
                entries: 8,
            },
        )
        .inspect_err(|error| eprintln!("session fixture stat root refused: {:?}", error.code))?,
    ));
    let stat = FixedStatRoute::new(input.clone(), &module)?;
    let policy = LocalPolicy::new(
        PolicyConfig {
            actor: actor(),
            agent: agent(),
            server_port: port,
            expires_at: deadline,
            max_jobs: if live { 3 } else { 12 },
            operations: vec![
                if live {
                    w::Operation::TerminalOpenLive {
                        profile_id: id("personal-shell")?,
                        rows: 24,
                        cols: 80,
                    }
                } else {
                    w::Operation::TerminalOpen {
                        profile_id: id("personal-shell")?,
                        rows: 24,
                        cols: 80,
                        ttl_ms: 30_000,
                    }
                },
                w::Operation::FilesStat {
                    root: input.root,
                    path: input.path,
                },
            ],
        },
        &agent(),
        port,
        clock.as_ref(),
        &Audit,
        control.clone(),
    )?;
    let policy = if live {
        policy.with_live_sessions(&ordinary)?
    } else {
        policy
    };
    let provider = FixtureProvider {
        env: &env,
        first_writes: usize::from(first_writes),
        state: Mutex::new(State::default()),
    };
    let route = Route {
        provider: &provider,
        inner: BorrowedSessionRoute::new(&provider),
        store: &store,
        policy: &policy,
    };
    let ids = RandomIds;
    let receipts = OpeningReceipts::new(&transport, &store, clock.as_ref(), &ids, actor(), agent());
    let mut scheduler = Scheduler::new(
        Dependencies {
            transport: &transport,
            store: &store,
            policy: &policy,
            clock: clock.as_ref(),
            ids: &ids,
        },
        agent(),
        actor(),
        control,
    )
    .with_fixed_stat(&stat)
    .with_sessions(
        SessionAdmission {
            policy: &ordinary,
            environment: &env,
            store: &store,
            watchdog: &provider,
            receipts: &receipts,
        },
        &route,
    )
    .with_session_heartbeat(&env);
    let supervisor = scheduler.session_supervisor().ok_or(E::Unavailable)?;
    let done = AtomicBool::new(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| E::Unavailable)?;
    let result = std::thread::scope(|scope| {
        let worker = scope.spawn(|| -> Result<()> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| E::Unavailable)?;
            while !done.load(Ordering::Acquire) {
                if let Err(error) = supervisor.check() {
                    let _ = rt.block_on(supervisor.request_stop());
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(())
        });
        let result = runtime.block_on(async {
            let mut count = 0;
            let end = tokio::time::Instant::now()
                + Duration::from_secs(if first_writes > 13 { 600 } else { 65 });
            for _ in 0..ticks {
                match tokio::time::timeout_at(end, scheduler.tick()).await {
                    Ok(Ok(Tick::Completed)) => count += 1,
                    Ok(Ok(Tick::Idle)) if count == expected => break,
                    Ok(Ok(Tick::Idle)) => return Err(E::UnknownOutcome.into()),
                    Ok(Err(e)) => {
                        eprintln!("session fixture tick {} refused: {:?}", count + 1, e.code);
                        return Err(e);
                    }
                    Err(_) => return Err(E::UnknownOutcome.into()),
                }
                if live
                    && ((2..=first_writes + 1).contains(&count) || count == first_writes + 6)
                {
                    clock.advance(step)?;
                }
                if !live && count == 1 {
                    // Opening lease is 10s; follow-up uses independent 30s TTL.
                    tokio::time::sleep(Duration::from_millis(10_100)).await;
                }
            }
            if count != expected || !store.claim_ready(actor(), agent()).await? {
                return Err(E::UnknownOutcome.into());
            }
            let stopped = {
                let state = provider.state.lock().map_err(|_| E::Unavailable)?;
                if state.effects != usize::from(first_writes) + 5
                    || state.slot.is_some()
                    || state.stopped.len() != 2
                {
                    return Err(E::UnknownOutcome.into());
                }
                state.stopped.clone()
            };
            for binding in stopped {
                let record = store.lookup(&binding).await?;
                record.validate()?;
                if record.binding != binding || record.state != SessionState::StoppedVerified {
                    return Err(E::UnknownOutcome.into());
                }
            }
            if !store.pending_mutations(1).await?.is_empty()
                || !store.recover(&agent()).await?.is_empty()
            {
                return Err(E::UnknownOutcome.into());
            }
            if live {
                let cap = store.capacity()?;
                let bytes = fs::metadata(root.join("session-fixture.sqlite"))
                    .map_err(|_| E::Unavailable)?
                    .len();
                if cap.jobs_used != i64::from(expected)
                    || cap.outbox_used < i64::from(expected) * 4
                    || u64::from(first_writes) * step <= 300_000
                {
                    return Err(E::UnknownOutcome.into());
                }
                println!(
                    "live fixture: first_writes={first_writes} elapsed_ms={} jobs={} outbox={} sqlite_bytes={bytes}",
                    u64::from(first_writes) * step,
                    cap.jobs_used,
                    cap.outbox_used
                );
            }
            Ok(count)
        });
        done.store(true, Ordering::Release);
        let worker_result = worker.join().map_err(|_| E::UnknownOutcome)?;
        if result.is_err() || worker_result.is_err() {
            let _ = runtime.block_on(scheduler.shutdown_sessions());
        }
        // Preserve the scheduler error, not a secondary disable observation
        // from the supervisor during cleanup.
        let count = result?;
        worker_result?;
        Ok(count)
    });
    result
}
