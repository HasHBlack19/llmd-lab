//! Additive local session ABI. Metadata is not authority; trusted DI is the boundary.
use crate::{v2::AuthorizedIntent, BoxFuture};
use llmd_protocol::{v2 as w, ErrorCode, RequestId, Result};
use w::Wire;

pub const MAX_SESSION_TTL_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    Reserved,
    Prepared,
    Starting,
    LivePendingAck,
    Live,
    Stopping,
    StoppedVerified,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeOwner {
    OpeningJob,
    Session,
}

/// Immutable paired wall and monotonic end; neither clock can extend authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionEnd {
    pub wall_ms: u64,
    pub monotonic_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionLifetime {
    Bounded(SessionEnd),
    Live { policy_end: Option<SessionEnd> },
}

impl SessionLifetime {
    pub fn end(self) -> Option<SessionEnd> {
        match self {
            Self::Bounded(end) => Some(end),
            Self::Live { policy_end } => policy_end,
        }
    }

    pub fn limit(self, finite: u64) -> u64 {
        self.end().map_or(finite, |end| finite.min(end.wall_ms))
    }

    pub fn wall_expired(self, now: u64) -> bool {
        self.end().is_some_and(|end| now >= end.wall_ms)
    }
}

/// Local durable metadata, never an execution capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionBinding {
    pub actor: RequestId,
    pub session_id: RequestId,
    pub opening: w::LeasedJob,
    pub scope: w::ScopeIdentity,
    pub boot: RequestId,
    pub broker: RequestId,
    pub policy_generation: RequestId,
    pub issued_wall_ms: u64,
    pub issued_monotonic_ms: u64,
    pub lifetime: SessionLifetime,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionObservation {
    pub boot: RequestId,
    pub broker: RequestId,
    pub wall_ms: u64,
    pub monotonic_ms: u64,
    pub heartbeat_age_ms: Option<u64>,
    pub accepting: bool,
    pub clock_certain: bool,
}

impl SessionBinding {
    pub fn validate(&self) -> Result<()> {
        self.scope.validate_job(&self.opening)?;
        match (&self.opening.request.operation, self.lifetime) {
            (w::Operation::TerminalOpen { ttl_ms, .. }, SessionLifetime::Bounded(end))
                if (1..=MAX_SESSION_TTL_MS).contains(ttl_ms)
                    && self.issued_wall_ms.checked_add(*ttl_ms) == Some(end.wall_ms)
                    && self.issued_monotonic_ms.checked_add(*ttl_ms) == Some(end.monotonic_ms) => {}
            (w::Operation::TerminalOpenLive { .. }, SessionLifetime::Live { .. }) => {}
            _ => return Err(ErrorCode::InvalidRequest.into()),
        }
        if let Some(end) = self.lifetime.end() {
            if end.wall_ms > w::MAX_SAFE
                || end.monotonic_ms > w::MAX_SAFE
                || end.wall_ms <= self.issued_wall_ms
                || end.monotonic_ms <= self.issued_monotonic_ms
                || end.wall_ms - self.issued_wall_ms != end.monotonic_ms - self.issued_monotonic_ms
            {
                return Err(ErrorCode::InvalidRequest.into());
            }
        }
        self.opening.request.validate_at(self.issued_wall_ms)?;
        self.opening.lease.validate_at(self.issued_wall_ms)
    }

    /// Pure guard, not proof of authentication or an armed watchdog.
    pub fn check_observation(
        &self,
        previous: &SessionObservation,
        current: &SessionObservation,
    ) -> Result<()> {
        self.validate()?;
        if current.boot != self.boot
            || current.broker != self.broker
            || previous.boot != self.boot
            || previous.broker != self.broker
        {
            return Err(ErrorCode::Forbidden.into());
        }
        if !current.clock_certain
            || !previous.clock_certain
            || current.wall_ms < previous.wall_ms
            || current.monotonic_ms < previous.monotonic_ms
            || current.wall_ms < self.issued_wall_ms
            || current.monotonic_ms < self.issued_monotonic_ms
        {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        if self.lifetime.end().is_some_and(|end| {
            current.wall_ms >= end.wall_ms || current.monotonic_ms >= end.monotonic_ms
        }) {
            return Err(ErrorCode::Expired.into());
        }
        if !current
            .heartbeat_age_ms
            .is_some_and(|age| w::heartbeat_fresh(age, current.accepting))
        {
            return Err(ErrorCode::Unavailable.into());
        }
        Ok(())
    }

    pub fn check_followup(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<()> {
        job.validate()?;
        if actor != &self.actor
            || job.request.agent_id != self.opening.request.agent_id
            || job.request.job_id == self.opening.request.job_id
        {
            return Err(ErrorCode::Forbidden.into());
        }
        let id = match &job.request.operation {
            w::Operation::TerminalWrite { session_id, .. }
            | w::Operation::TerminalRead { session_id, .. }
            | w::Operation::TerminalResize { session_id, .. }
            | w::Operation::TerminalClose { session_id } => session_id,
            _ => return Err(ErrorCode::Forbidden.into()),
        };
        if id != &self.session_id {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(())
    }

    /// The only exception to the ordinary stopped-before-complete barrier.
    pub fn check_completion(&self, envelope: &w::DeviceRequest<w::Mutation>) -> Result<()> {
        self.validate()?;
        envelope.validate()?;
        if envelope.agent_id != self.opening.request.agent_id {
            return Err(ErrorCode::Conflict.into());
        }
        let w::Mutation::Complete(completion) = &envelope.payload else {
            return Err(ErrorCode::Conflict.into());
        };
        completion.validate_for(&self.opening)?;
        if envelope.deadline > self.opening.lease.expires_at
            || completion.timestamp >= envelope.deadline
            || completion.timestamp < self.issued_wall_ms
            || self.lifetime.wall_expired(completion.timestamp)
            || completion.timestamp >= self.opening.lease.expires_at
            || completion.timestamp >= self.opening.request.deadline
        {
            return Err(ErrorCode::Expired.into());
        }
        if completion.body == w::CompletionBody::Succeeded(self.opened_result()) {
            Ok(())
        } else {
            Err(ErrorCode::Conflict.into())
        }
    }

    pub fn opened_result(&self) -> w::OperationResult {
        match self.lifetime {
            SessionLifetime::Bounded(end) => w::OperationResult::TerminalOpened {
                session_id: self.session_id.clone(),
                expires_at: end.wall_ms,
            },
            SessionLifetime::Live { policy_end } => w::OperationResult::TerminalOpenedLive {
                session_id: self.session_id.clone(),
                policy_end_at: policy_end.map(|end| end.wall_ms),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionRecord {
    pub binding: SessionBinding,
    pub state: SessionState,
    /// Exactly one owner, including during quarantine; no reassignment by later jobs.
    pub owner: ScopeOwner,
    pub completion: Option<w::DeviceRequest<w::Mutation>>,
}

impl SessionRecord {
    pub fn validate(&self) -> Result<()> {
        use SessionState as S;
        self.binding.validate()?;
        if matches!(self.state, S::Reserved | S::Prepared | S::Starting)
            && self.owner != ScopeOwner::OpeningJob
            || matches!(self.state, S::LivePendingAck | S::Live)
                && self.owner != ScopeOwner::Session
        {
            return Err(ErrorCode::Conflict.into());
        }
        match (&self.completion, self.owner) {
            (Some(envelope), ScopeOwner::Session) => self.binding.check_completion(envelope),
            (None, ScopeOwner::OpeningJob) => Ok(()),
            _ => Err(ErrorCode::Conflict.into()),
        }
    }

    /// Pure transition classifier; storage must do CAS, capacity and proof checks atomically.
    pub fn next_owner(&self, next: SessionState) -> Result<ScopeOwner> {
        use SessionState as S;
        self.validate()?;
        match (self.state, next) {
            (S::Reserved, S::Prepared)
            | (S::Prepared, S::Starting)
            | (S::LivePendingAck, S::Live)
            | (S::Stopping, S::StoppedVerified)
            | (S::Unknown, S::Stopping) => Ok(self.owner),
            (S::Starting, S::LivePendingAck) => Ok(ScopeOwner::Session),
            (
                S::Reserved | S::Prepared | S::Starting | S::LivePendingAck | S::Live,
                S::Stopping,
            )
            | (
                S::Reserved | S::Prepared | S::Starting | S::LivePendingAck | S::Live | S::Stopping,
                S::Unknown,
            ) => Ok(self.owner),
            _ => Err(ErrorCode::Conflict.into()),
        }
    }

    pub fn check_ack(&self, receipt: &w::Receipt) -> Result<()> {
        self.validate()?;
        if self.state != SessionState::LivePendingAck {
            return Err(ErrorCode::Conflict.into());
        }
        let completion = self.completion.as_ref().ok_or(ErrorCode::Conflict)?;
        receipt.validate_original(completion)?;
        if !matches!(&receipt.reply.payload, w::MutationReply::Complete(ack) if ack.accepted) {
            return Err(ErrorCode::Conflict.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionPolicyApproval {
    pub generation: RequestId,
    pub lifetime: LifetimeApproval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifetimeApproval {
    Bounded { max_ttl_ms: u64 },
    Live { policy_end_at: Option<u64> },
}

/// Trusted local policy must approve the exact ordinary nonroot profile, not just kind.
pub trait SessionPolicy: Send + Sync {
    fn supports_live(&self) -> bool {
        false
    }

    fn approve_open(&self, _intent: &AuthorizedIntent<'_>) -> Result<SessionPolicyApproval> {
        Err(ErrorCode::Unavailable.into())
    }
    fn current(&self, _binding: &SessionBinding) -> Result<()> {
        Err(ErrorCode::Unavailable.into())
    }
}

/// Trusted clock/boot and authenticated heartbeat observer; uncertainty is a stop trigger.
pub trait SessionEnvironment: Send + Sync {
    fn observe(&self) -> Result<SessionObservation> {
        Err(ErrorCode::Unavailable.into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionIdentifiers {
    pub session_id: RequestId,
    pub scope: w::ScopeIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchdogState {
    Prepared,
    Armed,
    Running,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchdogObservation {
    pub binding: SessionBinding,
    pub state: WatchdogState,
}

/// Evidence from the trusted containment adapter, never from wire/EOF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionStopEvidence {
    pub binding: SessionBinding,
    pub sealed_empty: bool,
    pub root_reaped: bool,
    pub cleanup_observed: bool,
}

impl SessionStopEvidence {
    pub fn validate_for(&self, binding: &SessionBinding) -> Result<()> {
        if &self.binding != binding
            || !self.sealed_empty
            || !self.root_reaped
            || !self.cleanup_observed
        {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        Ok(())
    }
}

fn unavailable<T: Send + 'static>() -> BoxFuture<'static, T> {
    Box::pin(async { Err(ErrorCode::Unavailable.into()) })
}

/// Trusted D12 seam. Allocate inert identifiers before reservation, never start a child here.
/// Independent watchdog must survive scheduler/job expiry and agent failure.
pub trait SessionWatchdog: Send + Sync {
    fn allocate(&self, _intent: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
        Err(ErrorCode::Unavailable.into())
    }
    fn arm<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        unavailable()
    }
    fn observe<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        unavailable()
    }
    fn stop<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        unavailable()
    }
    /// Independent exact-scope recovery, including previous boot; never resurrect.
    fn recover_stop<'a>(
        &'a self,
        _binding: &'a SessionBinding,
    ) -> BoxFuture<'a, SessionStopEvidence> {
        unavailable()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttemptDecision {
    Fresh,
    Replay(w::OperationResult),
    Unknown,
}

/// D16: every method is a fail-closed transaction boundary. No legacy fallback.
pub trait SessionStore: Send + Sync {
    /// Consume the exact fresh remote intent and reserve session/cleanup capacity.
    fn reserve<'a>(
        &'a self,
        _intent: &'a AuthorizedIntent<'_>,
        _binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        unavailable()
    }
    fn lookup<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, SessionRecord> {
        unavailable()
    }
    fn prepared<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        unavailable()
    }
    /// Persist exact attempted marker before launch, with armed watchdog.
    fn begin_start<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        unavailable()
    }
    /// Atomic CAS STARTING -> LIVE_PENDING_ACK, job -> session owner,
    /// immutable exact completion/outbox; never used for a finite job.
    fn transfer<'a>(
        &'a self,
        _intent: &'a AuthorizedIntent<'_>,
        _binding: &'a SessionBinding,
        _completion: w::DeviceRequest<w::Mutation>,
    ) -> BoxFuture<'a, ()> {
        unavailable()
    }
    /// Atomically persist receipt and transition to LIVE; exact historical receipt allowed.
    fn acknowledge<'a>(
        &'a self,
        _binding: &'a SessionBinding,
        _receipt: w::Receipt,
    ) -> BoxFuture<'a, ()> {
        unavailable()
    }
    /// Consume exact new job intent, persist attempt before effect. Write identity
    /// is (session, write_id, decoded bytes); unknown/partial never returns Fresh.
    fn begin_operation<'a>(
        &'a self,
        _binding: &'a SessionBinding,
        _intent: &'a AuthorizedIntent<'_>,
    ) -> BoxFuture<'a, AttemptDecision> {
        unavailable()
    }
    fn finish_operation<'a>(
        &'a self,
        _binding: &'a SessionBinding,
        _job: &'a w::LeasedJob,
        _outcome: w::OperationResult,
    ) -> BoxFuture<'a, ()> {
        unavailable()
    }
    fn begin_stop<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        unavailable()
    }
    fn record_stop(&self, _evidence: SessionStopEvidence) -> BoxFuture<'_, ()> {
        unavailable()
    }
    fn quarantine<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        unavailable()
    }
    /// Include reserved/unknown scopes, even across boot; no eviction or resurrection.
    fn recover<'a>(
        &'a self,
        _agent: &'a llmd_protocol::AgentId,
    ) -> BoxFuture<'a, Vec<SessionRecord>> {
        unavailable()
    }
}

/// Trusted transport adapter: direct correlated ACK or authenticated historical lookup only.
/// Must bind actor/agent/exact immutable envelope; never resend TerminalOpen.
pub trait SessionReceiptSource: Send + Sync {
    fn receipt<'a>(
        &'a self,
        _binding: &'a SessionBinding,
        _completion: &'a w::DeviceRequest<w::Mutation>,
    ) -> BoxFuture<'a, Option<w::Receipt>> {
        unavailable()
    }
}

/// Trusted process-local composition, never selected from wire.
pub struct SessionAdmission<'a> {
    pub policy: &'a dyn SessionPolicy,
    pub environment: &'a dyn SessionEnvironment,
    pub store: &'a dyn SessionStore,
    pub watchdog: &'a dyn SessionWatchdog,
    pub receipts: &'a dyn SessionReceiptSource,
}

/// Nonforgeable, noncloneable context for one exact scheduler policy decision.
/// Does not permit effects: the live grant and durable operation permit do that.
pub struct LiveFollowup {
    binding: SessionBinding,
    job: w::LeasedJob,
}

impl LiveFollowup {
    pub fn binding(&self) -> &SessionBinding {
        &self.binding
    }

    pub fn job(&self) -> &w::LeasedJob {
        &self.job
    }
}

/// Noncloneable, nonserializable authority; no public constructor or recovery mint.
pub struct SessionGrant<'a> {
    binding: SessionBinding,
    last: SessionObservation,
    invalidated: bool,
    policy: &'a dyn SessionPolicy,
    environment: &'a dyn SessionEnvironment,
    store: &'a dyn SessionStore,
    watchdog: &'a dyn SessionWatchdog,
    receipts: &'a dyn SessionReceiptSource,
}

impl<'a> SessionAdmission<'a> {
    pub async fn reserve(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionGrant<'a>> {
        if !intent.is_live_claim() {
            return Err(ErrorCode::Forbidden.into());
        }
        intent.checkpoint()?;
        let approved = self.policy.approve_open(intent)?;
        let now = self.environment.observe()?;
        if now.wall_ms >= intent.deadline() {
            return Err(ErrorCode::Expired.into());
        }
        let paired = |wall_ms: u64| -> Result<SessionEnd> {
            let delta = wall_ms.checked_sub(now.wall_ms).ok_or(ErrorCode::Expired)?;
            Ok(SessionEnd {
                wall_ms,
                monotonic_ms: now
                    .monotonic_ms
                    .checked_add(delta)
                    .ok_or(ErrorCode::Expired)?,
            })
        };
        let lifetime = match (&intent.job().request.operation, approved.lifetime) {
            (
                w::Operation::TerminalOpen { ttl_ms, .. },
                LifetimeApproval::Bounded { max_ttl_ms },
            ) if *ttl_ms <= max_ttl_ms && (1..=MAX_SESSION_TTL_MS).contains(ttl_ms) => {
                SessionLifetime::Bounded(paired(
                    now.wall_ms.checked_add(*ttl_ms).ok_or(ErrorCode::Expired)?,
                )?)
            }
            (w::Operation::TerminalOpenLive { .. }, LifetimeApproval::Live { policy_end_at })
                if self.policy.supports_live() =>
            {
                SessionLifetime::Live {
                    policy_end: policy_end_at.map(paired).transpose()?,
                }
            }
            _ => return Err(ErrorCode::Forbidden.into()),
        };
        let ids = self.watchdog.allocate(intent)?;
        let binding = SessionBinding {
            actor: intent.actor().clone(),
            session_id: ids.session_id,
            opening: intent.job().clone(),
            scope: ids.scope,
            boot: now.boot.clone(),
            broker: now.broker.clone(),
            policy_generation: approved.generation,
            issued_wall_ms: now.wall_ms,
            issued_monotonic_ms: now.monotonic_ms,
            lifetime,
        };
        binding.check_observation(&now, &now)?;
        self.policy.current(&binding)?;
        intent.checkpoint()?;
        self.store.reserve(intent, &binding).await?;
        let mut grant = SessionGrant {
            binding,
            last: now,
            invalidated: false,
            policy: self.policy,
            environment: self.environment,
            store: self.store,
            watchdog: self.watchdog,
            receipts: self.receipts,
        };
        if let Err(error) = grant.check_open(intent) {
            let _ = grant.stop().await;
            return Err(error);
        }
        if let Err(error) = grant.record(SessionState::Reserved).await {
            let _ = grant.stop().await;
            return Err(error);
        }
        Ok(grant)
    }
}

impl<'a> SessionGrant<'a> {
    pub fn binding(&self) -> &SessionBinding {
        &self.binding
    }

    fn checkpoint(&mut self) -> Result<()> {
        if self.invalidated {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        let checked = (|| {
            let now = self.environment.observe()?;
            self.binding.check_observation(&self.last, &now)?;
            self.policy.current(&self.binding)?;
            self.last = now;
            Ok(())
        })();
        if checked.is_err() {
            self.invalidated = true;
        }
        checked
    }

    fn check_open(&mut self, intent: &AuthorizedIntent<'_>) -> Result<()> {
        intent.checkpoint()?;
        if !intent.is_live_claim()
            || intent.actor() != &self.binding.actor
            || intent.job() != &self.binding.opening
        {
            return Err(ErrorCode::Forbidden.into());
        }
        self.checkpoint()?;
        let end = self.binding.lifetime.limit(intent.deadline());
        let delta = end
            .checked_sub(self.binding.issued_wall_ms)
            .ok_or(ErrorCode::Expired)?;
        let mono_end = self
            .binding
            .issued_monotonic_ms
            .checked_add(delta)
            .ok_or(ErrorCode::Expired)?;
        if self.last.wall_ms >= end || self.last.monotonic_ms >= mono_end {
            return Err(ErrorCode::Expired.into());
        }
        Ok(())
    }

    async fn record(&self, expected: SessionState) -> Result<SessionRecord> {
        let record = self.store.lookup(&self.binding).await?;
        record.validate()?;
        if record.binding != self.binding || record.state != expected {
            return Err(ErrorCode::Conflict.into());
        }
        Ok(record)
    }

    fn check_watchdog(&self, observed: &WatchdogObservation, state: WatchdogState) -> Result<()> {
        if observed.binding != self.binding || observed.state != state {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        Ok(())
    }

    /// Called only after trusted provider has prepared the exact empty reserved scope.
    pub async fn prepared(&mut self, intent: &AuthorizedIntent<'_>) -> Result<()> {
        self.check_open(intent)?;
        self.record(SessionState::Reserved).await?;
        let observed = self.watchdog.observe(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Prepared)?;
        self.check_open(intent)?;
        self.store.prepared(&self.binding).await
    }

    /// Arm independent watchdog before persisting the start attempt.
    /// Success permits only the exact trusted provider launch, after check_start.
    pub async fn begin_start(&mut self, intent: &AuthorizedIntent<'_>) -> Result<()> {
        self.check_open(intent)?;
        self.record(SessionState::Prepared).await?;
        self.check_open(intent)?;
        let observed = self.watchdog.arm(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Armed)?;
        self.check_open(intent)?;
        self.store.begin_start(&self.binding).await
    }

    pub async fn check_start(&mut self, intent: &AuthorizedIntent<'_>) -> Result<()> {
        self.check_open(intent)?;
        self.record(SessionState::Starting).await?;
        let observed = self.watchdog.observe(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Armed)?;
        self.check_open(intent)
    }

    pub async fn handoff(
        &mut self,
        intent: &AuthorizedIntent<'_>,
        completion: w::DeviceRequest<w::Mutation>,
    ) -> Result<()> {
        let result = self.handoff_inner(intent, completion).await;
        if result.is_err() {
            let _ = self.stop().await;
        }
        result
    }

    async fn handoff_inner(
        &mut self,
        intent: &AuthorizedIntent<'_>,
        completion: w::DeviceRequest<w::Mutation>,
    ) -> Result<()> {
        self.check_open(intent)?;
        self.binding.check_completion(&completion)?;
        self.record(SessionState::Starting).await?;
        let observed = self.watchdog.observe(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Running)?;
        self.check_open(intent)?;
        if self.last.wall_ms >= completion.deadline {
            return Err(ErrorCode::Expired.into());
        }
        self.store.transfer(intent, &self.binding, completion).await
    }

    /// Does not consult the expired opening intent; exact receipt + live scope only.
    pub async fn activate(&mut self) -> Result<()> {
        let result = self.activate_inner().await;
        if result.is_err() {
            let _ = self.stop().await;
        }
        result
    }

    async fn activate_inner(&mut self) -> Result<()> {
        self.checkpoint()?;
        let record = self.record(SessionState::LivePendingAck).await?;
        let completion = record.completion.as_ref().ok_or(ErrorCode::Conflict)?;
        let receipt = self
            .receipts
            .receipt(&self.binding, completion)
            .await?
            .ok_or(ErrorCode::UnknownOutcome)?;
        record.check_ack(&receipt)?;
        let observed = self.watchdog.observe(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Running)?;
        self.checkpoint()?;
        self.store.acknowledge(&self.binding, receipt).await
    }

    /// Called by the serialized scheduler before consuming the current claim.
    /// Never minted from a wire session ID, a recovered record or a pending ACK.
    pub(crate) async fn live_followup(
        &mut self,
        actor: &RequestId,
        job: &w::LeasedJob,
    ) -> Result<LiveFollowup> {
        if !matches!(self.binding.lifetime, SessionLifetime::Live { .. }) {
            return Err(ErrorCode::Forbidden.into());
        }
        self.binding.check_followup(actor, job)?;
        self.checkpoint()?;
        self.record(SessionState::Live).await?;
        let observed = self.watchdog.observe(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Running)?;
        self.checkpoint()?;
        job.request.validate_at(self.last.wall_ms)?;
        job.lease.validate_at(self.last.wall_ms)?;
        Ok(LiveFollowup {
            binding: self.binding.clone(),
            job: job.clone(),
        })
    }

    async fn check_live(&mut self, intent: &AuthorizedIntent<'_>) -> Result<()> {
        if !intent.is_live_claim() {
            return Err(ErrorCode::Forbidden.into());
        }
        intent.checkpoint()?;
        self.binding.check_followup(intent.actor(), intent.job())?;
        self.checkpoint()?;
        self.record(SessionState::Live).await?;
        let observed = self.watchdog.observe(&self.binding).await?;
        self.check_watchdog(&observed, WatchdogState::Running)?;
        self.checkpoint()?;
        if self.last.wall_ms >= intent.deadline() {
            return Err(ErrorCode::Expired.into());
        }
        intent.checkpoint()
    }

    /// Fresh is the only effectful result; a replay never yields a permit.
    pub async fn begin_operation<'g, 'i>(
        &'g mut self,
        intent: &'g AuthorizedIntent<'i>,
    ) -> Result<Followup<'g, 'a, 'i>> {
        self.check_live(intent).await?;
        match self.store.begin_operation(&self.binding, intent).await? {
            AttemptDecision::Fresh => {
                if let Err(error) = self.check_live(intent).await {
                    let _ = self.stop().await;
                    return Err(error);
                }
                Ok(Followup::Fresh(OperationPermit {
                    grant: self,
                    intent,
                    effect_started: false,
                }))
            }
            AttemptDecision::Replay(result) => {
                if check_effect_result(&intent.job().request.operation, &result).is_err() {
                    let _ = self.stop().await;
                    return Err(ErrorCode::UnknownOutcome.into());
                }
                Ok(Followup::Replay(result))
            }
            AttemptDecision::Unknown => {
                let _ = self.stop().await;
                Ok(Followup::Unknown)
            }
        }
    }

    /// Cleanup is independent of job, policy, link or expiry. Failure remains unknown.
    pub async fn stop(&mut self) -> Result<()> {
        self.invalidated = true;
        let marked = self.store.begin_stop(&self.binding).await;
        let stopped = self.watchdog.stop(&self.binding).await;
        if let Ok(evidence) = stopped {
            if evidence.validate_for(&self.binding).is_ok()
                && marked.is_ok()
                && self.store.record_stop(evidence).await.is_ok()
            {
                return Ok(());
            }
        }
        let _ = self.store.quarantine(&self.binding).await;
        Err(ErrorCode::UnknownOutcome.into())
    }
}

/// Reject partial write success: the attempted bytes may have had an effect.
fn check_effect_result(operation: &w::Operation, result: &w::OperationResult) -> Result<()> {
    result.validate_for(operation)?;
    if let (
        w::Operation::TerminalWrite { data, .. },
        w::OperationResult::TerminalWritten { bytes, .. },
    ) = (operation, result)
    {
        if usize::from(*bytes) != data.byte_len()? {
            return Err(ErrorCode::UnknownOutcome.into());
        }
    }
    Ok(())
}

pub enum Followup<'g, 'a, 'i> {
    Fresh(OperationPermit<'g, 'a, 'i>),
    Replay(w::OperationResult),
    Unknown,
}

/// Short-lived permit borrows the unique session grant and current live intent.
/// Trusted runtime serializes provider actions against stop/expiry.
pub struct OperationPermit<'g, 'a, 'i> {
    grant: &'g mut SessionGrant<'a>,
    intent: &'g AuthorizedIntent<'i>,
    effect_started: bool,
}

impl OperationPermit<'_, '_, '_> {
    pub fn binding(&self) -> &SessionBinding {
        self.grant.binding()
    }

    pub fn job(&self) -> &w::LeasedJob {
        self.intent.job()
    }

    pub fn deadline(&self) -> u64 {
        self.grant.binding.lifetime.limit(self.intent.deadline())
    }

    pub async fn checkpoint(&mut self) -> Result<()> {
        self.grant.check_live(self.intent).await
    }

    /// Spend this permit at most once before a mediated provider effect.
    /// A cancelled future cannot reset the attempt; cleanup remains independent.
    pub async fn begin_mediated_effect(&mut self) -> Result<()> {
        if self.effect_started {
            self.grant.invalidated = true;
            return Err(ErrorCode::UnknownOutcome.into());
        }
        self.effect_started = true;
        self.checkpoint().await
    }

    /// Close requires separate verified stop transaction; never infer stop from result.
    pub async fn finish(self, result: w::OperationResult) -> Result<()> {
        if check_effect_result(&self.intent.job().request.operation, &result).is_err() {
            return self.ambiguous().await;
        }
        if matches!(
            &self.intent.job().request.operation,
            w::Operation::TerminalClose { .. }
        ) {
            return Err(ErrorCode::Conflict.into());
        }
        self.grant
            .store
            .finish_operation(&self.grant.binding, self.intent.job(), result)
            .await
    }

    pub async fn close(self) -> Result<()> {
        if !matches!(
            &self.intent.job().request.operation,
            w::Operation::TerminalClose { .. }
        ) {
            return Err(ErrorCode::Forbidden.into());
        }
        self.grant.stop().await?;
        let result = w::OperationResult::TerminalClosed {
            session_id: self.grant.binding.session_id.clone(),
            state: w::StopState::StoppedVerified,
        };
        self.grant
            .store
            .finish_operation(&self.grant.binding, self.intent.job(), result)
            .await
    }

    /// Any ambiguous write/resize or cancellation: no retry, scoped stop.
    pub async fn ambiguous(self) -> Result<()> {
        let _ = self.grant.store.quarantine(&self.grant.binding).await;
        let _ = self.grant.stop().await;
        Err(ErrorCode::UnknownOutcome.into())
    }
}
