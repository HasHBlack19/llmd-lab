//! v0.2 local containment bridge. No ambient launch or process-group fallback.
use crate::{Limits, Observation, Scope};
use llmd_agent::{
    v2::{AuthorizedIntent, ContainmentV2, PreparedScope},
    BoxFuture, Clock,
};
use llmd_protocol::{
    v2::{self as w, Operation, ScopeIdentity, StopState, Wire},
    ErrorCode, RequestId, Result,
};
use std::{
    fs::File,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// A locally resolved profile, never an executable, path, argv or environment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Profile {
    Terminal { id: RequestId, rows: u16, cols: u16 },
    Browser,
    Process { id: RequestId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Spec {
    profile: Profile,
    limits: Limits,
}

impl Spec {
    pub fn new(profile: Profile, limits: Limits) -> Result<Self> {
        limits.validate()?;
        if let Profile::Terminal { rows, cols, .. } = &profile {
            if !(1..=500).contains(rows) || !(1..=500).contains(cols) {
                return Err(ErrorCode::InvalidRequest.into());
            }
        }
        Ok(Self { profile, limits })
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    fn matches(&self, operation: &Operation) -> bool {
        match (&self.profile, operation) {
            (
                Profile::Terminal { id, rows, cols },
                Operation::TerminalOpen {
                    profile_id,
                    rows: r,
                    cols: c,
                    ttl_ms,
                },
            ) => id == profile_id && rows == r && cols == c && self.limits.runtime_ms <= *ttl_ms,
            (Profile::Browser, Operation::BrowserBatch(batch)) => {
                self.limits.runtime_ms <= u64::from(batch.timeout_ms)
            }
            (Profile::Process { id }, Operation::ProcessStart { profile_id, limits }) => {
                id == profile_id
                    && self.limits.memory_bytes <= limits.memory_bytes
                    && self.limits.tasks <= limits.tasks
                    && self.limits.cpu_millis_per_second <= limits.cpu_millis_per_second
                    && self.limits.runtime_ms <= limits.runtime_ms
            }
            _ => false,
        }
    }
}

/// Move-only local descriptors. No child-side or privileged descriptors.
/// Provider must set CLOEXEC, nonblocking and verify endpoints before delivery.
pub enum OwnedIo {
    Terminal {
        master: File,
    },
    Pipes {
        stdin: File,
        stdout: File,
        stderr: File,
    },
}

impl OwnedIo {
    fn matches(&self, profile: &Profile) -> bool {
        matches!(
            (self, profile),
            (Self::Terminal { .. }, Profile::Terminal { .. })
                | (
                    Self::Pipes { .. },
                    Profile::Browser | Profile::Process { .. }
                )
        )
    }
}

/// Trusted runtime extension to D06's scope lifecycle. The kernel provider,
/// not this bridge, must attest all isolation and independent watchdog gates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitObservation {
    Exited(u32),
    Signalled(u32),
    Unknown,
}

pub trait RuntimeScope: Scope {
    fn take_io(&mut self) -> Result<OwnedIo>;

    /// Exit status is separate from verified whole-scope stop.
    fn exit_observation(&mut self) -> Result<ExitObservation> {
        Ok(ExitObservation::Unknown)
    }
}

pub trait Runtime: Send + Sync {
    type Scope: RuntimeScope;

    /// Prepare a sealed, empty, exclusive scope; no child has run. Allocate a
    /// durable, never-reused generation and bind it to actor + entire job.
    /// Configure dedicated UID, migration denial, quotas including disk,
    /// scrubbed descriptors/env and independent watchdog. Strict fixture runtimes
    /// require filesystem/egress isolation. An explicitly selected personal-VM
    /// runtime instead requires a separately verified VM boundary and VM egress
    /// policy; it does not attest per-job filesystem/network isolation.
    /// On error: no effects and no retained resources, or quarantine internally.
    /// Launch must enforce the supplied absolute deadline AND monotonic budget.
    fn prepare(
        &self,
        actor: &RequestId,
        job: &w::LeasedJob,
        spec: &Spec,
        deadline: u64,
    ) -> Result<(RequestId, Self::Scope)>;

    /// Recover exact durable generation only; missing or unverifiable proof is
    /// Unknown, not StoppedVerified. No creation/launch on recovery.
    fn recover_stop(&self, identity: &ScopeIdentity) -> Result<StopState>;
}

#[derive(Default)]
pub struct Denied;

impl RuntimeScope for crate::NeverScope {
    fn take_io(&mut self) -> Result<OwnedIo> {
        Err(ErrorCode::Unavailable.into())
    }
}

impl Runtime for Denied {
    type Scope = crate::NeverScope;

    fn prepare(
        &self,
        _: &RequestId,
        _: &w::LeasedJob,
        _: &Spec,
        _: u64,
    ) -> Result<(RequestId, Self::Scope)> {
        Err(ErrorCode::Unavailable.into())
    }

    fn recover_stop(&self, _: &ScopeIdentity) -> Result<StopState> {
        Ok(StopState::Unknown)
    }
}

#[derive(Clone)]
pub struct Handle {
    identity: ScopeIdentity,
    token: Arc<()>,
}

impl Handle {
    pub fn identity(&self) -> &ScopeIdentity {
        &self.identity
    }
}

struct Record<S> {
    handle: Handle,
    actor: RequestId,
    job: w::LeasedJob,
    spec: Spec,
    scope: S,
    deadline: u64,
    prepared: Instant,
    budget: Duration,
    attempted: bool,
    started: bool,
    stopping: bool,
    empty: bool,
    stopped: bool,
    io_taken: bool,
}

impl<S: RuntimeScope> Record<S> {
    fn remaining(&self, now: u64) -> Duration {
        Duration::from_millis(self.deadline.saturating_sub(now))
            .min(self.budget.saturating_sub(self.prepared.elapsed()))
    }

    fn refresh(&mut self, now: u64, stop: bool) -> StopState {
        if self.stopped {
            return StopState::StoppedVerified;
        }
        self.stopping |= stop || self.remaining(now).is_zero();
        if !self.attempted && !self.stopping {
            // Prepared is not running, nor is it a terminal stop proof.
            return StopState::Unknown;
        }
        if !self.empty {
            if self.stopping {
                let _ = self.scope.kill();
            }
            match self.scope.observe() {
                Ok(Observation::EmptySealed) => self.empty = true,
                Ok(Observation::Populated) if self.started && !self.stopping => {
                    return StopState::Running;
                }
                Ok(Observation::Populated) if self.stopping => return StopState::Stopping,
                _ => return StopState::Unknown,
            }
        }
        self.stopping = true;
        if self.scope.cleanup().is_ok() {
            self.stopped = true;
            StopState::StoppedVerified
        } else {
            StopState::Unknown
        }
    }
}

const MAX_RECORDS: usize = 32;

/// Serializes bounded synchronous provider calls. Use a dedicated blocking
/// worker; never hold a record lock across an await. Unknown retains admission.
pub struct Provider<R: Runtime, C: Clock> {
    runtime: R,
    clock: C,
    records: Mutex<Vec<Record<R::Scope>>>,
}

impl<R: Runtime, C: Clock> Provider<R, C> {
    pub fn new(runtime: R, clock: C) -> Self {
        Self {
            runtime,
            clock,
            records: Mutex::new(Vec::new()),
        }
    }

    fn records(&self) -> Result<MutexGuard<'_, Vec<Record<R::Scope>>>> {
        self.records
            .lock()
            .map_err(|_| ErrorCode::UnknownOutcome.into())
    }

    fn record<'a>(
        records: &'a mut [Record<R::Scope>],
        handle: &Handle,
    ) -> Result<&'a mut Record<R::Scope>> {
        records
            .iter_mut()
            .find(|r| {
                r.handle.identity == handle.identity && Arc::ptr_eq(&r.handle.token, &handle.token)
            })
            .ok_or_else(|| ErrorCode::Forbidden.into())
    }

    /// Local status for the exact opaque handle; never implies stop proof.
    pub fn exit_observation(&self, handle: &Handle) -> Result<ExitObservation> {
        let mut records = self.records()?;
        Self::record(&mut records, handle)?.scope.exit_observation()
    }

    /// Only after durable completion. No retirement of uncertain scopes.
    pub fn forget(&self, handle: &Handle) -> Result<()> {
        let mut records = self.records()?;
        if !Self::record(&mut records, handle)?.stopped {
            return Err(ErrorCode::Conflict.into());
        }
        records.retain(|r| !Arc::ptr_eq(&r.handle.token, &handle.token));
        Ok(())
    }
}

impl<R: Runtime, C: Clock> ContainmentV2 for Provider<R, C> {
    type Spec = Spec;
    type Handle = Handle;
    type OwnedIo = OwnedIo;

    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        spec: Spec,
    ) -> BoxFuture<'a, PreparedScope<Handle>> {
        Box::pin(async move {
            intent.checkpoint()?;
            if !spec.matches(&intent.job().request.operation) {
                return Err(ErrorCode::Forbidden.into());
            }
            let mut records = self.records()?;
            if records
                .iter()
                .any(|r| !r.stopped || r.job.request.job_id == intent.job().request.job_id)
                || records.len() >= MAX_RECORDS
            {
                return Err(ErrorCode::Conflict.into());
            }
            intent.checkpoint()?;
            let now = self.clock.now();
            let runtime = intent
                .deadline()
                .saturating_sub(now)
                .min(spec.limits.runtime_ms);
            if runtime == 0 {
                return Err(ErrorCode::Expired.into());
            }
            let deadline = now.checked_add(runtime).ok_or(ErrorCode::Expired)?;
            let prepared = Instant::now();
            let (generation, scope) =
                self.runtime
                    .prepare(intent.actor(), intent.job(), &spec, deadline)?;
            let identity = ScopeIdentity {
                agent_id: intent.job().request.agent_id.clone(),
                job_id: intent.job().request.job_id.clone(),
                lease_id: intent.job().lease.lease_id.clone(),
                fencing_token: intent.job().lease.fencing_token,
                generation,
            };
            let handle = Handle {
                identity: identity.clone(),
                token: Arc::new(()),
            };
            records.push(Record {
                handle: handle.clone(),
                actor: intent.actor().clone(),
                job: intent.job().clone(),
                spec,
                scope,
                deadline,
                prepared,
                budget: Duration::from_millis(runtime),
                attempted: false,
                started: false,
                stopping: false,
                empty: false,
                stopped: false,
                io_taken: false,
            });
            // Return identity even if cancelled during prepare: caller must
            // durably record it and stop; start independently rechecks intent.
            Ok(PreparedScope { identity, handle })
        })
    }

    fn start<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        handle: &'a Handle,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut records = self.records()?;
            let record = Self::record(&mut records, handle)?;
            if &record.actor != intent.actor()
                || &record.job != intent.job()
                || record.attempted
                || record.stopping
                || record.stopped
            {
                return Err(ErrorCode::Conflict.into());
            }
            intent.checkpoint()?;
            let remaining = record.remaining(self.clock.now());
            if remaining.is_zero() {
                record.refresh(self.clock.now(), true);
                return Err(ErrorCode::Expired.into());
            }
            record.attempted = true;
            if record.scope.launch(remaining).is_err() {
                record.refresh(self.clock.now(), true);
                return Err(ErrorCode::UnknownOutcome.into());
            }
            record.started = true;
            if intent.checkpoint().is_err() || record.remaining(self.clock.now()).is_zero() {
                record.refresh(self.clock.now(), true);
                return Err(ErrorCode::UnknownOutcome.into());
            }
            Ok(())
        })
    }

    fn take_io<'a>(&'a self, handle: &'a Handle) -> BoxFuture<'a, OwnedIo> {
        Box::pin(async move {
            let mut records = self.records()?;
            let record = Self::record(&mut records, handle)?;
            if !record.started || record.io_taken || record.stopping || record.stopped {
                return Err(ErrorCode::Conflict.into());
            }
            if record.remaining(self.clock.now()).is_zero() {
                record.refresh(self.clock.now(), true);
                return Err(ErrorCode::Expired.into());
            }
            record.io_taken = true;
            match record.scope.take_io() {
                Ok(io) if io.matches(record.spec.profile()) => Ok(io),
                _ => {
                    record.refresh(self.clock.now(), true);
                    Err(ErrorCode::UnknownOutcome.into())
                }
            }
        })
    }

    fn state<'a>(&'a self, handle: &'a Handle) -> BoxFuture<'a, StopState> {
        Box::pin(async move {
            let mut records = self.records()?;
            Ok(Self::record(&mut records, handle)?.refresh(self.clock.now(), false))
        })
    }

    fn stop<'a>(&'a self, handle: &'a Handle) -> BoxFuture<'a, StopState> {
        Box::pin(async move {
            let mut records = self.records()?;
            Ok(Self::record(&mut records, handle)?.refresh(self.clock.now(), true))
        })
    }

    fn recover_stop(&self, identity: ScopeIdentity) -> BoxFuture<'_, StopState> {
        Box::pin(async move {
            identity.validate()?;
            let mut records = self.records()?;
            if let Some(record) = records.iter_mut().find(|r| r.handle.identity == identity) {
                return Ok(record.refresh(self.clock.now(), true));
            }
            self.runtime.recover_stop(&identity)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            memory_bytes: 4096,
            tasks: 2,
            cpu_millis_per_second: 100,
            runtime_ms: 100,
        }
    }

    #[test]
    fn browser_cannot_be_used_for_ping_or_exceed_batch_budget() {
        let spec = Spec::new(Profile::Browser, limits()).unwrap();
        assert!(!spec.matches(&Operation::Ping));
        let mut batch = w::BrowserBatch {
            timeout_ms: 99,
            actions: Vec::new(),
        };
        assert!(!spec.matches(&Operation::BrowserBatch(batch.clone())));
        batch.timeout_ms = 100;
        assert!(spec.matches(&Operation::BrowserBatch(batch)));
    }

    #[test]
    fn invalid_limits_fail_closed() {
        let mut bad = limits();
        bad.tasks = 0;
        assert!(Spec::new(Profile::Browser, bad).is_err());
        bad = limits();
        bad.runtime_ms = 300_001;
        assert!(Spec::new(Profile::Browser, bad).is_err());
    }

    struct FakeScope {
        observation: Observation,
        cleanup_ok: bool,
        kills: usize,
        cleanups: usize,
    }

    impl Scope for FakeScope {
        fn launch(&mut self, _: Duration) -> Result<()> {
            Ok(())
        }

        fn observe(&mut self) -> Result<Observation> {
            Ok(self.observation)
        }

        fn kill(&mut self) -> Result<()> {
            self.kills += 1;
            Ok(())
        }

        fn cleanup(&mut self) -> Result<()> {
            self.cleanups += 1;
            if self.cleanup_ok {
                Ok(())
            } else {
                Err(ErrorCode::Unavailable.into())
            }
        }
    }

    impl RuntimeScope for FakeScope {
        fn take_io(&mut self) -> Result<OwnedIo> {
            Err(ErrorCode::Unavailable.into())
        }
    }

    fn record() -> Record<FakeScope> {
        use llmd_protocol::{AgentId, JobId, LeaseId};

        let agent_id = AgentId::new("agent").unwrap();
        let job_id = JobId::new("job").unwrap();
        let lease_id = LeaseId::new("lease").unwrap();
        Record {
            handle: Handle {
                identity: ScopeIdentity {
                    agent_id: agent_id.clone(),
                    job_id: job_id.clone(),
                    lease_id: lease_id.clone(),
                    fencing_token: 1,
                    generation: RequestId::new("generation").unwrap(),
                },
                token: Arc::new(()),
            },
            actor: RequestId::new("actor").unwrap(),
            job: w::LeasedJob {
                request: w::Request {
                    protocol_version: w::VERSION,
                    request_id: RequestId::new("request").unwrap(),
                    agent_id,
                    job_id,
                    deadline: 1000,
                    operation: Operation::Ping,
                },
                lease: w::Lease {
                    lease_id,
                    fencing_token: 1,
                    expires_at: 1000,
                },
            },
            spec: Spec::new(Profile::Browser, limits()).unwrap(),
            scope: FakeScope {
                observation: Observation::Populated,
                cleanup_ok: false,
                kills: 0,
                cleanups: 0,
            },
            deadline: 1000,
            prepared: Instant::now(),
            budget: Duration::from_secs(60),
            attempted: true,
            started: true,
            stopping: false,
            empty: false,
            stopped: false,
            io_taken: false,
        }
    }

    #[test]
    fn stop_requires_empty_reaped_and_cleanup() {
        let mut r = record();
        assert_eq!(r.refresh(1, false), StopState::Running);
        assert_eq!(r.refresh(1, true), StopState::Stopping);
        assert_eq!(r.scope.kills, 1);
        assert_eq!(r.scope.cleanups, 0);
        r.scope.observation = Observation::Unknown;
        assert_eq!(r.refresh(1, false), StopState::Unknown);
        r.scope.observation = Observation::EmptySealed;
        assert_eq!(r.refresh(1, false), StopState::Unknown);
        r.scope.cleanup_ok = true;
        assert_eq!(r.refresh(1, false), StopState::StoppedVerified);
        assert_eq!(r.scope.cleanups, 2);
        assert_eq!(r.refresh(1, true), StopState::StoppedVerified);
        assert_eq!(r.scope.cleanups, 2);
    }

    #[test]
    fn expiration_is_sticky_even_if_wall_clock_moves_back() {
        let mut r = record();
        assert_eq!(r.refresh(1000, false), StopState::Stopping);
        assert_eq!(r.refresh(1, false), StopState::Stopping);
        assert_eq!(r.scope.kills, 2);
    }

    #[test]
    fn prepared_does_not_report_running_or_stopped() {
        let mut r = record();
        r.attempted = false;
        r.started = false;
        r.scope.observation = Observation::EmptySealed;
        assert_eq!(r.refresh(1, false), StopState::Unknown);
        assert_eq!(r.scope.cleanups, 0);
        r.scope.cleanup_ok = true;
        assert_eq!(r.refresh(1, true), StopState::StoppedVerified);
    }
}
