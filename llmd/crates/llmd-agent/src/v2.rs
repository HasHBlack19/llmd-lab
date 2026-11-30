//! v0.2 shared local trust seams. No effectful executor or authentication provider.
use crate::{session::LiveFollowup, BoxFuture, Clock};
use llmd_protocol::{v2 as w, AgentId, ErrorCode, RequestId, Result};
use llmd_security::{Cancellation, Control};
use w::{DeviceRequest as Req, DeviceResponse as Resp, Wire};

pub trait TransportV2: Send + Sync {
    fn heartbeat_v2(&self, r: Req<w::Heartbeat>) -> BoxFuture<'_, Resp<w::HeartbeatAck>>;
    fn claim_v2(&self, r: Req<w::Claim>) -> BoxFuture<'_, Resp<w::Claimed>>;
    fn events_v2(&self, r: Req<w::JobEvent>) -> BoxFuture<'_, Resp<w::Ack>>;
    fn complete_v2(&self, r: Req<w::Completion>) -> BoxFuture<'_, Resp<w::Ack>>;
    fn renew_v2(&self, r: Req<w::Renew>) -> BoxFuture<'_, Resp<w::RenewGrant>>;
    fn receipt_v2(&self, r: Req<w::ReceiptQuery>) -> BoxFuture<'_, Resp<w::ReceiptLookup>>;
    fn reconcile_v2(&self, r: Req<w::Reconcile>) -> BoxFuture<'_, Resp<w::ReconcileAck>>;
}
/// Trusted D14 local policy. Implementations authenticate actor and bind
/// policy/profile/root/session grant to exact job, lease and operation.
pub trait LocalPolicyV2: Send + Sync {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant>;

    /// Only the scheduler's checked current live grant can supply this context.
    /// The policy decision is not an execution permit.
    fn authorize_live(&self, _context: &LiveFollowup) -> Result<PolicyGrant> {
        Err(ErrorCode::Forbidden.into())
    }
}
/// Trusted process-local grant, not a wire credential or execution capability.
pub struct PolicyGrant {
    pub actor: RequestId,
    pub job: w::LeasedJob,
    pub expires_at: u64,
}
impl PolicyGrant {
    pub fn validate_for(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<u64> {
        if &self.actor != actor || &self.job != job || self.expires_at > w::MAX_SAFE {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(self.expires_at)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentDecisionV2 {
    Recorded,
    Replay,
    Unknown,
}
/// D16 owns durable state. Only Recorded can grant a fresh intent;
/// recovery_ready must require independent containment reconciliation.
pub trait DurableStoreV2: Send + Sync {
    fn recovery_ready(&self, agent: &AgentId) -> BoxFuture<'_, bool>;
    /// Remote admission must have a current-boot, actor-bound claim reservation.
    /// The default is deliberately unavailable to legacy fixture stores.
    fn claim_ready(&self, _actor: RequestId, _agent: AgentId) -> BoxFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }
    /// Atomically mark the exact persisted mutation before any transport call.
    /// True means first attempt; false means lookup only, never a second send.
    fn begin_attempt(&self, _actor: RequestId, _request: Req<w::Mutation>) -> BoxFuture<'_, bool> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    /// Direct correlated claim reply, not a historical receipt lookup.
    /// Retain the receipt and reserve the exact lease atomically.
    fn acknowledge_live_claim(&self, _actor: RequestId, _receipt: w::Receipt) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
    /// Check a live claim reservation for this exact actor and leased job.
    /// record_intent must atomically consume it, not rely on this check alone.
    fn recovery_ready_for(&self, _actor: RequestId, _job: w::LeasedJob) -> BoxFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }
    fn record_intent(&self, actor: RequestId, job: w::LeasedJob)
        -> BoxFuture<'_, IntentDecisionV2>;
    /// Atomically persist the exact envelope and associated state transition.
    fn persist_mutation(&self, request: Req<w::Mutation>) -> BoxFuture<'_, ()>;
    /// Persist prepared scope identity before the provider may start effects.
    fn record_scope(&self, scope: w::ScopeIdentity) -> BoxFuture<'_, ()>;
    fn pending_mutations(&self, limit: u16) -> BoxFuture<'_, Vec<Req<w::Mutation>>>;
    fn acknowledge_receipt(&self, receipt: w::Receipt) -> BoxFuture<'_, ()>;
    fn commit_renewal(
        &self,
        request: Req<w::Renew>,
        grant: Resp<w::RenewGrant>,
    ) -> BoxFuture<'_, ()>;
    fn recover_incomplete(&self, agent: AgentId) -> BoxFuture<'_, Vec<RecoveryRecordV2>>;
}
pub struct RecoveryRecordV2 {
    pub actor: RequestId,
    pub job: w::LeasedJob,
    pub scope: Option<w::ScopeIdentity>,
}
/// Non-serializable, non-cloneable admission capability. Trusted DI is an
/// explicit process-local trust boundary; never construct providers from wire.
pub struct AuthorizedIntent<'a> {
    actor: RequestId,
    job: w::LeasedJob,
    deadline: u64,
    claimed: bool,
    live: Option<LiveFollowup>,
    policy: &'a dyn LocalPolicyV2,
    clock: &'a dyn Clock,
    control: &'a Control,
    cancellation: &'a Cancellation,
}
impl AuthorizedIntent<'_> {
    pub(crate) fn is_live_claim(&self) -> bool {
        self.claimed
    }

    pub fn actor(&self) -> &RequestId {
        &self.actor
    }
    pub fn job(&self) -> &w::LeasedJob {
        &self.job
    }
    pub fn deadline(&self) -> u64 {
        self.deadline
    }
    pub fn validate_artifact_grant(&self, grant: &w::ArtifactGrant) -> Result<()> {
        self.checkpoint()?;
        grant.validate()?;
        if grant.actor_id != self.actor
            || grant.agent_id != self.job.request.agent_id
            || grant.job_id != self.job.request.job_id
            || grant.lease != self.job.lease
        {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(())
    }
    pub fn checkpoint(&self) -> Result<()> {
        self.control.check()?;
        self.cancellation.check()?;
        let now = self.clock.now();
        if now >= self.deadline {
            return Err(ErrorCode::Expired.into());
        }
        self.job.request.validate_at(now)?;
        self.job.lease.validate_at(now)?;
        let grant = match &self.live {
            Some(context) => self.policy.authorize_live(context)?,
            None => self.policy.authorize(&self.actor, &self.job)?,
        };
        let policy_deadline = grant.validate_for(&self.actor, &self.job)?;
        if now >= policy_deadline {
            return Err(ErrorCode::Expired.into());
        }
        Ok(())
    }
}
/// D13 provides a single serialized scheduler and authenticated actor; this
/// seam checks recovery, policy and fresh durable intent. No runtime enabled.
pub struct Admission<'a> {
    pub agent: &'a AgentId,
    pub policy: &'a dyn LocalPolicyV2,
    pub store: &'a dyn DurableStoreV2,
    pub clock: &'a dyn Clock,
    pub control: &'a Control,
    pub cancellation: &'a Cancellation,
}
impl<'a> Admission<'a> {
    pub async fn authorize(
        &self,
        actor: RequestId,
        job: w::LeasedJob,
    ) -> Result<AuthorizedIntent<'a>> {
        self.authorize_inner(actor, job, false, None).await
    }

    /// Remote scheduler entry point; requires a live, exact claim reservation.
    pub async fn authorize_claim(
        &self,
        actor: RequestId,
        job: w::LeasedJob,
    ) -> Result<AuthorizedIntent<'a>> {
        self.authorize_inner(actor, job, true, None).await
    }

    pub(crate) async fn authorize_live_claim(
        &self,
        context: LiveFollowup,
    ) -> Result<AuthorizedIntent<'a>> {
        self.authorize_inner(
            context.binding().actor.clone(),
            context.job().clone(),
            true,
            Some(context),
        )
        .await
    }

    async fn authorize_inner(
        &self,
        actor: RequestId,
        job: w::LeasedJob,
        claimed: bool,
        live: Option<LiveFollowup>,
    ) -> Result<AuthorizedIntent<'a>> {
        self.control.check()?;
        self.cancellation.check()?;
        job.validate()?;
        if &job.request.agent_id != self.agent {
            return Err(ErrorCode::Forbidden.into());
        }
        let ready = if claimed {
            self.store
                .recovery_ready_for(actor.clone(), job.clone())
                .await?
        } else {
            self.store.recovery_ready(self.agent).await?
        };
        if !ready {
            return Err(ErrorCode::Unavailable.into());
        }
        let now = self.clock.now();
        job.request.validate_at(now)?;
        job.lease.validate_at(now)?;
        let grant = match &live {
            Some(context) => self.policy.authorize_live(context)?,
            None => self.policy.authorize(&actor, &job)?,
        };
        let deadline = job
            .request
            .deadline
            .min(job.lease.expires_at)
            .min(grant.validate_for(&actor, &job)?);
        if now >= deadline {
            return Err(ErrorCode::Expired.into());
        }
        if self.store.record_intent(actor.clone(), job.clone()).await? != IntentDecisionV2::Recorded
        {
            return Err(ErrorCode::Conflict.into());
        }
        let intent = AuthorizedIntent {
            actor,
            job,
            deadline,
            claimed,
            live,
            policy: self.policy,
            clock: self.clock,
            control: self.control,
            cancellation: self.cancellation,
        };
        intent.checkpoint()?;
        Ok(intent)
    }
}
/// D12 scope capability is local, never a wire PID/descriptor. Cleanup does
/// not require a live intent checkpoint, but must be scoped to its owner.
pub trait ContainmentV2: Send + Sync {
    type Spec: Send;
    type Handle: Send + Sync;
    type OwnedIo: Send;
    /// Prepare a sealed empty scope only; no child instructions may execute.
    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        spec: Self::Spec,
    ) -> BoxFuture<'a, PreparedScope<Self::Handle>>;
    /// Caller must have durably recorded the prepared identity first.
    fn start<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        handle: &'a Self::Handle,
    ) -> BoxFuture<'a, ()>;
    fn take_io<'a>(&'a self, handle: &'a Self::Handle) -> BoxFuture<'a, Self::OwnedIo>;
    fn state<'a>(&'a self, handle: &'a Self::Handle) -> BoxFuture<'a, w::StopState>;
    fn stop<'a>(&'a self, handle: &'a Self::Handle) -> BoxFuture<'a, w::StopState>;
    fn recover_stop(&self, scope: w::ScopeIdentity) -> BoxFuture<'_, w::StopState>;
}
pub struct PreparedScope<H> {
    pub identity: w::ScopeIdentity,
    pub handle: H,
}
pub trait OutputSinkV2: Send + Sync {
    fn emit(&self, chunk: w::OutputChunk) -> BoxFuture<'_, ()>;
}
pub trait ModuleV2: Send + Sync {
    type Input: Send;
    type Output: Send;
    fn execute<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        input: Self::Input,
        output: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, Self::Output>;
}
/// D16 implements bounded staging and verified durable receipt; no inline
/// binary wire DTO and no untrusted path or descriptor.
pub trait ArtifactStoreV2: Send + Sync {
    type Staged: Send;
    fn stage<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        grant: w::ArtifactGrant,
        source: Box<dyn std::io::Read + Send>,
    ) -> BoxFuture<'a, Self::Staged>;
    fn publish<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        staged: Self::Staged,
    ) -> BoxFuture<'a, w::ArtifactReceipt>;
}
/// D14 authenticates separately from device bearer; D13 supplies status and
/// stop request. Receipt is not containment proof.
pub trait OperatorV2: Send + Sync {
    fn status(&self, actor: RequestId, agent: AgentId) -> BoxFuture<'_, w::OperatorStatus>;
    fn request(&self, request: w::OperatorRequest) -> BoxFuture<'_, w::OperatorReceipt>;
}
