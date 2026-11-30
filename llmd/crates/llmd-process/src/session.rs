//! Session-specific provider seam. No finite-job or process-group fallback.
use crate::v2::{OwnedIo, Profile, Spec};
use llmd_agent::{
    session::{
        SessionBinding, SessionGrant, SessionIdentifiers, SessionObservation, SessionStopEvidence,
        SessionWatchdog, WatchdogObservation, WatchdogState,
    },
    v2::AuthorizedIntent,
    BoxFuture,
};
use llmd_protocol::{v2::Operation, ErrorCode, Result};

fn ordinary(intent: &AuthorizedIntent<'_>) -> Result<()> {
    intent.checkpoint()?;
    match &intent.job().request.operation {
        Operation::TerminalOpen { profile_id, .. }
        | Operation::TerminalOpenLive { profile_id, .. }
            if profile_id.as_str() == "personal-shell" =>
        {
            Ok(())
        }
        _ => Err(ErrorCode::Forbidden.into()),
    }
}

fn opening(binding: &SessionBinding, intent: &AuthorizedIntent<'_>) -> Result<()> {
    ordinary(intent)?;
    binding.validate()?;
    if &binding.actor != intent.actor() || &binding.opening != intent.job() {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok(())
}

/// Trusted external broker boundary. The backend, not the agent, owns the
/// durable unique allocation, sealed scope, start marker and independent stop.
/// All calls must be bounded and must serialize against the independent guard.
/// Prepare must not execute anything; start must consume the marker once even
/// on lost response. Recovery must never allocate or launch.
pub trait IndependentBroker: Send + Sync {
    fn allocate(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers>;
    fn prepare<'a>(
        &'a self,
        binding: &'a SessionBinding,
        spec: &'a Spec,
    ) -> BoxFuture<'a, WatchdogObservation>;
    fn arm<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation>;
    fn observe<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation>;
    /// Returns only owned nonblocking CLOEXEC terminal I/O; not authority
    /// to write before the opening receipt is accepted by SessionGrant.
    fn start<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, OwnedIo>;
    fn stop<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence>;
    fn recover_stop<'a>(
        &'a self,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, SessionStopEvidence>;
}

/// Explicit trusted dependency injection, not a production backend selector.
pub struct SessionProvider<B> {
    broker: B,
}

impl<B: IndependentBroker> SessionProvider<B> {
    pub fn explicit(broker: B) -> Self {
        Self { broker }
    }

    pub async fn prepare(
        &self,
        grant: &mut SessionGrant<'_>,
        intent: &AuthorizedIntent<'_>,
        spec: &Spec,
    ) -> Result<()> {
        let result = async {
            let binding = grant.binding();
            opening(binding, intent)?;
            match (spec.profile(), &binding.opening.request.operation) {
                (
                    Profile::Terminal { id, rows, cols },
                    Operation::TerminalOpen {
                        profile_id,
                        rows: r,
                        cols: c,
                        ttl_ms,
                    },
                ) if id == profile_id
                    && rows == r
                    && cols == c
                    && spec.limits().runtime_ms == *ttl_ms => {}
                (
                    Profile::Terminal { id, rows, cols },
                    Operation::TerminalOpenLive {
                        profile_id,
                        rows: r,
                        cols: c,
                    },
                ) if id == profile_id
                    && rows == r
                    && cols == c
                    && binding
                        .lifetime
                        .limit(
                            binding
                                .opening
                                .request
                                .deadline
                                .min(binding.opening.lease.expires_at),
                        )
                        .checked_sub(binding.issued_wall_ms)
                        == Some(spec.limits().runtime_ms) => {}
                _ => return Err(ErrorCode::Forbidden.into()),
            }
            let observed = self.broker.prepare(binding, spec).await?;
            exact(binding, observed, WatchdogState::Prepared)?;
            grant.prepared(intent).await
        }
        .await;
        if result.is_err() {
            let _ = grant.stop().await;
        }
        result
    }

    /// Shared grant persists the attempt before the broker may launch.
    /// A repeated call cannot reset the broker's own one-shot marker.
    pub async fn launch(
        &self,
        grant: &mut SessionGrant<'_>,
        intent: &AuthorizedIntent<'_>,
    ) -> Result<OwnedIo> {
        let result = async {
            opening(grant.binding(), intent)?;
            grant.begin_start(intent).await?;
            grant.check_start(intent).await?;
            let io = self.broker.start(grant.binding()).await?;
            let observed = self.broker.observe(grant.binding()).await?;
            exact(grant.binding(), observed, WatchdogState::Running)?;
            intent.checkpoint()?;
            if !matches!(&io, OwnedIo::Terminal { .. }) {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            Ok(io)
        }
        .await;
        if result.is_err() {
            let _ = grant.stop().await;
        }
        result
    }
}

fn exact(
    binding: &SessionBinding,
    observation: WatchdogObservation,
    state: WatchdogState,
) -> Result<WatchdogObservation> {
    if &observation.binding != binding || observation.state != state {
        return Err(ErrorCode::UnknownOutcome.into());
    }
    Ok(observation)
}

impl<B: IndependentBroker> SessionWatchdog for SessionProvider<B> {
    fn allocate(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
        ordinary(intent)?;
        let ids = self.broker.allocate(intent)?;
        ids.scope.validate_job(intent.job())?;
        Ok(ids)
    }

    fn arm<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            binding.validate()?;
            exact(
                binding,
                self.broker.arm(binding).await?,
                WatchdogState::Armed,
            )
        })
    }

    fn observe<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            binding.validate()?;
            let observation = self.broker.observe(binding).await?;
            if &observation.binding != binding {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            Ok(observation)
        })
    }

    fn stop<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async move {
            binding.validate()?;
            let evidence = self.broker.stop(binding).await?;
            evidence.validate_for(binding)?;
            Ok(evidence)
        })
    }

    fn recover_stop<'a>(
        &'a self,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async move {
            binding.validate()?;
            let evidence = self.broker.recover_stop(binding).await?;
            evidence.validate_for(binding)?;
            Ok(evidence)
        })
    }
}

/// Production remains unavailable until an independent broker is supplied and
/// accepted. The shared ABI's default methods all fail Unavailable.
#[derive(Default)]
pub struct DeniedSession;
impl SessionWatchdog for DeniedSession {}

/// Pure broker-side decision state, usable in an external watchdog loop.
/// Not a timer, durable journal, kernel observation or stop evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardState {
    Prepared,
    Armed,
    Starting,
    Running,
    StopRequired,
}

pub struct WatchdogGuard {
    binding: SessionBinding,
    last: SessionObservation,
    state: GuardState,
}

impl WatchdogGuard {
    pub fn prepared(binding: SessionBinding, observation: SessionObservation) -> Result<Self> {
        binding.check_observation(&observation, &observation)?;
        Ok(Self {
            binding,
            last: observation,
            state: GuardState::Prepared,
        })
    }

    pub fn state(&self) -> GuardState {
        self.state
    }

    /// Called by the independent owner with its own trusted observation and
    /// current policy result. Missing samples or policy failures mean stop.
    /// Once stop is required, fresh samples cannot resurrect the session.
    pub fn tick(&mut self, observation: Option<SessionObservation>, policy_current: bool) -> bool {
        if self.state == GuardState::StopRequired {
            return false;
        }
        if let Some(current) = observation {
            if policy_current && self.binding.check_observation(&self.last, &current).is_ok() {
                self.last = current;
                return true;
            }
        }
        self.state = GuardState::StopRequired;
        false
    }

    fn transition(
        &mut self,
        binding: &SessionBinding,
        from: GuardState,
        to: GuardState,
    ) -> Result<()> {
        if &self.binding != binding || self.state != from {
            return Err(ErrorCode::Conflict.into());
        }
        self.state = to;
        Ok(())
    }

    /// The owner must install the independent watchdog before this transition.
    pub fn arm(&mut self, binding: &SessionBinding) -> Result<()> {
        self.transition(binding, GuardState::Prepared, GuardState::Armed)
    }

    /// Call only after a fresh tick and durable start attempt, before child
    /// instructions. The old opening lease still constrains this transition.
    pub fn begin_start(&mut self, binding: &SessionBinding, opening_deadline: u64) -> Result<()> {
        if self.last.wall_ms >= opening_deadline
            || self.last.wall_ms >= self.binding.opening.lease.expires_at
            || self.last.wall_ms >= self.binding.opening.request.deadline
        {
            self.state = GuardState::StopRequired;
            return Err(ErrorCode::Expired.into());
        }
        self.transition(binding, GuardState::Armed, GuardState::Starting)
    }

    pub fn running(&mut self, binding: &SessionBinding) -> Result<()> {
        self.transition(binding, GuardState::Starting, GuardState::Running)
    }

    pub fn require_stop(&mut self, binding: &SessionBinding) -> Result<()> {
        if &self.binding != binding {
            return Err(ErrorCode::Conflict.into());
        }
        self.state = GuardState::StopRequired;
        Ok(())
    }
}
