//! Local process lifecycle supervisor; no remote dispatch or ambient launcher.
#![forbid(unsafe_code)]

use llmd_agent::{BoxFuture, Clock, ContainmentState, ExecutionContext, ProcessContainment};
use llmd_protocol::{AgentId, ErrorCode, JobId, RequestId, Result, Timestamp};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

#[cfg(all(target_os = "linux", feature = "cgroup-v2"))]
pub mod cgroup;

const MAX_RECORDS: usize = 32;
const MAX_RUNTIME_MS: u64 = 300_000;
const MAX_MEMORY: u64 = 512 * 1024 * 1024;
const MAX_TASKS: u32 = 128;

/// Fixed local launch profiles; no wire deserialization or arbitrary executable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Terminal,
    Browser,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub memory_bytes: u64,
    pub tasks: u32,
    /// Aggregate CPU budget in milliseconds per second.
    pub cpu_millis_per_second: u32,
    pub runtime_ms: u64,
}

impl Limits {
    fn validate(self) -> Result<()> {
        if !(1..=MAX_MEMORY).contains(&self.memory_bytes)
            || !(1..=MAX_TASKS).contains(&self.tasks)
            || !(1..=1000).contains(&self.cpu_millis_per_second)
            || !(1..=MAX_RUNTIME_MS).contains(&self.runtime_ms)
        {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Spec {
    profile: Profile,
    limits: Limits,
}

impl Spec {
    pub fn new(profile: Profile, limits: Limits) -> Result<Self> {
        limits.validate()?;
        Ok(Self { profile, limits })
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }
}

/// Trusted local correlation metadata, not an authorization credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub agent: AgentId,
    pub job: JobId,
    pub request: RequestId,
}

impl Owner {
    pub fn from_context(context: &ExecutionContext<'_>) -> Self {
        Self {
            agent: context.agent_id().clone(),
            job: context.job_id().clone(),
            request: context.request_id().clone(),
        }
    }
}

/// Possession grants access only to this supervisor's exact record. Neither
/// serializable nor constructible from a PID, job ID or request argument.
#[derive(Clone)]
pub struct Handle {
    id: u64,
    token: Arc<()>,
    owner: Owner,
}

impl Handle {
    pub fn owner(&self) -> &Owner {
        &self.owner
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Populated,
    /// Entire exclusive scope empty, insertion sealed, root child reaped
    /// (or never launched). Not a PID or process-group observation.
    EmptySealed,
    Unknown,
}

/// Trusted adapter boundary. All methods must have bounded execution time.
/// No child may execute before kernel containment and limits are applied.
/// A scope must prevent migration out and foreign insertion throughout its
/// lifetime. An independent monotonic watchdog must enforce launch budget
/// even if the supervisor is not polled or crashes. Failure to attest any
/// prerequisite means prepare/launch must deny. Never retry launch.
pub trait Scope: Send {
    fn launch(&mut self, budget: Duration) -> Result<()>;
    fn observe(&mut self) -> Result<Observation>;
    /// Seal external insertion and attempt whole-scope termination.
    /// Must be safe to retry, including after ambiguous launch.
    fn kill(&mut self) -> Result<()>;
    /// Only called after EmptySealed; success means owned resources released.
    /// Failure must be retryable, preserving proof/identity and never reusing
    /// or targeting a replacement scope.
    fn cleanup(&mut self) -> Result<()>;
}

pub trait Backend: Send + Sync {
    type Scope: Scope;

    /// Allocate exclusive empty scope and enforce limits before launch.
    /// Error guarantees no launch and no retained owned resources.
    fn prepare(&self, owner: &Owner, spec: &Spec) -> Result<Self::Scope>;
}

/// Default backend is deliberately unavailable. No PID/process-group fallback.
#[derive(Default)]
pub struct Denied;

pub struct NeverScope;

impl Scope for NeverScope {
    fn launch(&mut self, _: Duration) -> Result<()> {
        Err(ErrorCode::Unavailable.into())
    }

    fn observe(&mut self) -> Result<Observation> {
        Ok(Observation::Unknown)
    }

    fn kill(&mut self) -> Result<()> {
        Err(ErrorCode::Unavailable.into())
    }

    fn cleanup(&mut self) -> Result<()> {
        Err(ErrorCode::Unavailable.into())
    }
}

impl Backend for Denied {
    type Scope = NeverScope;

    fn prepare(&self, _: &Owner, _: &Spec) -> Result<Self::Scope> {
        Err(ErrorCode::Unavailable.into())
    }
}

struct Entry<S> {
    handle: Handle,
    scope: S,
    deadline: Timestamp,
    started: Instant,
    runtime: Duration,
    stopping: bool,
    empty_proven: bool,
    stopped: bool,
}

struct Registry<S> {
    next: u64,
    entries: BTreeMap<u64, Entry<S>>,
}

/// One active scope in protocol v0.1; stopped records are bounded separately.
/// No automatic launch retry. Unknown records occupy the active slot.
pub struct Supervisor<B: Backend, C: Clock> {
    backend: B,
    clock: C,
    registry: Mutex<Registry<B::Scope>>,
}

impl<B: Backend, C: Clock> Supervisor<B, C> {
    pub fn new(backend: B, clock: C) -> Self {
        Self {
            backend,
            clock,
            registry: Mutex::new(Registry {
                next: 1,
                entries: BTreeMap::new(),
            }),
        }
    }

    fn registry(&self) -> Result<MutexGuard<'_, Registry<B::Scope>>> {
        self.registry
            .lock()
            .map_err(|_| ErrorCode::UnknownOutcome.into())
    }

    fn entry<'a>(
        registry: &'a mut Registry<B::Scope>,
        handle: &Handle,
    ) -> Result<&'a mut Entry<B::Scope>> {
        let entry = registry
            .entries
            .get_mut(&handle.id)
            .ok_or(ErrorCode::Forbidden)?;
        if !Arc::ptr_eq(&entry.handle.token, &handle.token) || entry.handle.owner != handle.owner {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(entry)
    }

    fn refresh(entry: &mut Entry<B::Scope>, now: Timestamp, stop: bool) -> ContainmentState {
        if entry.stopped {
            return ContainmentState::Stopped;
        }
        entry.stopping |= stop || now >= entry.deadline || entry.started.elapsed() >= entry.runtime;
        if !entry.empty_proven {
            if entry.stopping {
                // Even a successful kill is not proof. A failed kill may race
                // normal exit; only a subsequent sealed-empty observation counts.
                let _ = entry.scope.kill();
            }
            match entry.scope.observe() {
                Ok(Observation::EmptySealed) => entry.empty_proven = true,
                Ok(Observation::Populated) if !entry.stopping => return ContainmentState::Running,
                _ => return ContainmentState::Unknown,
            }
        }
        if entry.scope.cleanup().is_ok() {
            entry.stopped = true;
            ContainmentState::Stopped
        } else {
            ContainmentState::Unknown
        }
    }

    fn start_inner(&self, context: &ExecutionContext<'_>, spec: Spec) -> Result<Handle> {
        context.checkpoint()?;
        spec.limits.validate()?;
        let owner = Owner::from_context(context);
        let mut registry = self.registry()?;
        if registry
            .entries
            .values()
            .any(|e| e.handle.owner.agent == owner.agent && e.handle.owner.job == owner.job)
        {
            return Err(ErrorCode::Conflict.into());
        }
        if registry.entries.len() >= MAX_RECORDS || registry.entries.values().any(|e| !e.stopped) {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        context.checkpoint()?;
        let now = self.clock.now();
        let remaining = context
            .deadline()
            .checked_sub(now)
            .filter(|v| *v > 0)
            .ok_or(ErrorCode::Expired)?;
        let runtime_ms = remaining.min(spec.limits.runtime_ms);
        let deadline = now.checked_add(runtime_ms).ok_or(ErrorCode::Expired)?;
        let started = Instant::now();
        let runtime = Duration::from_millis(runtime_ms);
        let id = registry.next;
        registry.next = id.checked_add(1).ok_or(ErrorCode::QuotaExceeded)?;
        let handle = Handle {
            id,
            token: Arc::new(()),
            owner,
        };
        let scope = self.backend.prepare(&handle.owner, &spec)?;
        let entry = registry.entries.entry(id).or_insert(Entry {
            handle: handle.clone(),
            scope,
            deadline,
            started,
            runtime,
            stopping: false,
            empty_proven: false,
            stopped: false,
        });

        // Preparation can take time. Recheck both the shared checkpoint and
        // the wall/monotonic budget before any effect.
        let now = self.clock.now();
        let remaining = Duration::from_millis(deadline.saturating_sub(now))
            .min(runtime.saturating_sub(started.elapsed()));
        let checkpoint = context.checkpoint().and_then(|()| {
            if remaining.is_zero() {
                Err(ErrorCode::Expired.into())
            } else {
                Ok(())
            }
        });
        if let Err(error) = checkpoint {
            return if Self::refresh(entry, now, true) == ContainmentState::Stopped {
                Err(error)
            } else {
                Err(ErrorCode::UnknownOutcome.into())
            };
        }
        if entry.scope.launch(remaining).is_err() {
            // May have launched before error: retain record for owner recovery.
            // Even a verified stop cannot establish that no effects occurred.
            Self::refresh(entry, self.clock.now(), true);
            return Err(ErrorCode::UnknownOutcome.into());
        }
        if context.checkpoint().is_err()
            || self.clock.now() >= deadline
            || started.elapsed() >= runtime
        {
            Self::refresh(entry, self.clock.now(), true);
            return Err(ErrorCode::UnknownOutcome.into());
        }
        Ok(handle)
    }

    /// Local orchestrator recovery after ambiguous start; not a wire operation.
    /// The owner must already have been authorized and matched to durable intent.
    pub fn recover_handle(&self, owner: &Owner) -> Result<Option<Handle>> {
        Ok(self
            .registry()?
            .entries
            .values()
            .find(|entry| &entry.handle.owner == owner)
            .map(|entry| entry.handle.clone()))
    }

    pub fn check_owner(&self, handle: &Handle, owner: &Owner) -> Result<()> {
        let mut registry = self.registry()?;
        let entry = Self::entry(&mut registry, handle)?;
        if &entry.handle.owner != owner {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(())
    }

    /// Called periodically by the trusted scheduler; independent backend
    /// watchdog is still mandatory. No new launch is performed here.
    pub fn sweep(&self) -> Result<Vec<(Handle, ContainmentState)>> {
        let mut registry = self.registry()?;
        Ok(registry
            .entries
            .values_mut()
            .map(|entry| {
                let state = Self::refresh(entry, self.clock.now(), false);
                (entry.handle.clone(), state)
            })
            .collect())
    }

    /// Shutdown/disable hook; callers must repeat or escalate Unknown, and
    /// must separately disable admission in their shared Control.
    pub fn stop_all(&self) -> Result<Vec<(Handle, ContainmentState)>> {
        let mut registry = self.registry()?;
        Ok(registry
            .entries
            .values_mut()
            .map(|entry| {
                let state = Self::refresh(entry, self.clock.now(), true);
                (entry.handle.clone(), state)
            })
            .collect())
    }

    /// Forget only a verified and cleaned record after durable completion.
    /// Durable dedup/fencing is the responsibility of D00/D03.
    pub fn forget(&self, handle: &Handle) -> Result<()> {
        let mut registry = self.registry()?;
        if !Self::entry(&mut registry, handle)?.stopped {
            return Err(ErrorCode::Conflict.into());
        }
        registry.entries.remove(&handle.id);
        Ok(())
    }
}

impl<B: Backend, C: Clock> ProcessContainment for Supervisor<B, C> {
    type Handle = Handle;
    type Spec = Spec;

    fn start<'a>(&'a self, context: &'a ExecutionContext<'a>, spec: Spec) -> BoxFuture<'a, Handle> {
        Box::pin(async move { self.start_inner(context, spec) })
    }

    fn state<'a>(&'a self, handle: &'a Handle) -> BoxFuture<'a, ContainmentState> {
        Box::pin(async move {
            let mut registry = self.registry()?;
            Ok(Self::refresh(
                Self::entry(&mut registry, handle)?,
                self.clock.now(),
                false,
            ))
        })
    }

    fn stop<'a>(&'a self, handle: &'a Handle) -> BoxFuture<'a, ContainmentState> {
        Box::pin(async move {
            let mut registry = self.registry()?;
            Ok(Self::refresh(
                Self::entry(&mut registry, handle)?,
                self.clock.now(),
                true,
            ))
        })
    }
}

pub mod v2;

#[cfg(target_os = "linux")]
pub mod broker;

/// Explicit personal-VM trust profile; never selected by the fixture broker.
#[cfg(target_os = "linux")]
pub mod personal_vm;

pub mod admin;

/// Independent terminal-session provider seam; no finite-job fallback.
pub mod session;

/// Inert independent session IPC candidate; no finite fallback.
#[cfg(target_os = "linux")]
pub mod session_ipc;
