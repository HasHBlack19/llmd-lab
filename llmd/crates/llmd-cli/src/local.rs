//! Process-local trust boundary. Never construct policy or grants from a job.
use llmd_agent::{
    session::{LiveFollowup, SessionLifetime, SessionPolicy},
    v2::{LocalPolicyV2, OperatorV2, PolicyGrant},
    BoxFuture, Clock,
};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, RequestId, Result};
use llmd_security::Control;
use serde::Deserialize;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use w::Wire;

pub mod protected;
pub use protected::{ProtectedDir, Secret};

/// Local, explicit exact-operation grants. All arguments, including root,
/// profile, session and artifact identifiers, must match the approved value.
/// No wildcard or untrusted identity resolution.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub actor: RequestId,
    pub agent: AgentId,
    pub server_port: u16,
    pub expires_at: u64,
    pub max_jobs: u16,
    pub operations: Vec<w::Operation>,
}

fn terminal_handle_operation(op: &w::Operation) -> bool {
    matches!(
        op,
        w::Operation::TerminalWrite { .. }
            | w::Operation::TerminalRead { .. }
            | w::Operation::TerminalResize { .. }
            | w::Operation::TerminalClose { .. }
    )
}

fn handle_operation(op: &w::Operation) -> bool {
    terminal_handle_operation(op)
        || matches!(
            op,
            w::Operation::ProcessStatus { .. } | w::Operation::ProcessStop { .. }
        )
}

impl PolicyConfig {
    /// Config bytes must come from a trusted local source, never a remote DTO.
    /// Persistent config cannot reintroduce boot-local handles.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value = w::strict_json(bytes)?;
        let config: Self = serde_json::from_value(value).map_err(|_| E::InvalidRequest)?;
        config.validate()?;
        if config.operations.iter().any(handle_operation) {
            return Err(E::Forbidden.into());
        }
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.server_port == 0
            || self.expires_at == 0
            || self.expires_at > w::MAX_SAFE
            || !(1..=32).contains(&self.max_jobs)
            || self.operations.len() > 32
        {
            return Err(E::InvalidRequest.into());
        }
        for (i, op) in self.operations.iter().enumerate() {
            op.validate()?;
            if self.operations[..i].contains(op) {
                return Err(E::InvalidRequest.into());
            }
        }
        Ok(())
    }
}

/// Metadata-only, bounded decision record. No payload, token, raw output,
/// path, selector, text, or upstream error. Sink failure denies authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Job(w::OperationKind),
    Status,
    Disable,
    Stop,
}

pub struct DecisionEvent<'a> {
    pub actor: &'a RequestId,
    pub agent: &'a AgentId,
    pub at: u64,
    pub decision: Decision,
    pub rejection: Option<E>,
}

pub trait DecisionAudit: Send + Sync {
    fn record(&self, event: DecisionEvent<'_>) -> Result<()>;
}

struct State {
    operations: Vec<w::Operation>,
    seen: Vec<w::LeasedJob>,
    ordered_confirmed: Option<usize>,
    revoked: bool,
}

pub struct LocalPolicy<'a> {
    actor: RequestId,
    agent: AgentId,
    expires_at: u64,
    max_jobs: usize,
    live: Option<&'a dyn SessionPolicy>,
    state: Mutex<State>,
    clock: &'a dyn Clock,
    audit: &'a dyn DecisionAudit,
    control: Control,
}

impl<'a> LocalPolicy<'a> {
    /// Trusted composition supplies the verified transport's fixed agent and
    /// literal loopback TLS port separately. No bearer grants local authority.
    /// The caller must actually validate TLS and own this configuration.
    pub fn new(
        config: PolicyConfig,
        verified_agent: &AgentId,
        verified_server_port: u16,
        clock: &'a dyn Clock,
        audit: &'a dyn DecisionAudit,
        control: Control,
    ) -> Result<Self> {
        config.validate()?;
        if &config.agent != verified_agent || config.server_port != verified_server_port {
            return Err(E::Forbidden.into());
        }
        if config.operations.iter().any(handle_operation) {
            return Err(E::Forbidden.into());
        }
        Ok(Self {
            actor: config.actor,
            agent: config.agent,
            expires_at: config.expires_at,
            max_jobs: usize::from(config.max_jobs),
            live: None,
            state: Mutex::new(State {
                operations: config.operations,
                seen: Vec::new(),
                ordered_confirmed: None,
                revoked: false,
            }),
            clock,
            audit,
            control,
        })
    }

    /// Hosted policy derives authority only from the protected real marker.
    /// The caller must construct the exact WebPKI Site transport first.
    pub(crate) fn new_site(
        acceptance: &crate::personal_runtime::SiteAcceptance,
        verified_agent: &AgentId,
        operation: w::Operation,
        clock: &'a dyn Clock,
        audit: &'a dyn DecisionAudit,
        control: Control,
    ) -> Result<Self> {
        acceptance.current()?;
        let c = &acceptance.marker;
        let actor = RequestId::new(c.actor.as_str())?;
        let agent = AgentId::new(c.agent.as_str())?;
        operation.validate()?;
        if &agent != verified_agent
            || c.expires_at > w::MAX_SAFE
            || clock.now() >= c.expires_at
            || !matches!(&operation, w::Operation::TerminalOpen {
                profile_id, rows: 24, cols: 80, ttl_ms: 30_000
            } if profile_id.as_str() == "personal-shell")
        {
            return Err(E::Forbidden.into());
        }
        Self {
            actor,
            agent,
            expires_at: c.expires_at,
            max_jobs: 5,
            live: None,
            state: Mutex::new(State {
                operations: vec![operation],
                seen: Vec::new(),
                ordered_confirmed: None,
                revoked: false,
            }),
            clock,
            audit,
            control,
        }
        .with_ordered_acceptance()
    }

    /// Trusted one-session acceptance only. The scheduler must positively
    /// complete each tick before the next exact operation may be authorized.
    pub(crate) fn with_ordered_acceptance(mut self) -> Result<Self> {
        let state = self.state.get_mut().map_err(|_| E::Unavailable)?;
        if self.max_jobs != 5
            || self.live.is_some()
            || state.operations.len() != 1
            || !matches!(state.operations[0], w::Operation::TerminalOpen { .. })
            || !state.seen.is_empty()
        {
            return Err(E::Forbidden.into());
        }
        state.ordered_confirmed = Some(0);
        Ok(self)
    }

    /// Called only after a successful, correlated Scheduler tick. An idle
    /// poll, queued identifier, or uncertain outcome never advances admission.
    pub(crate) fn confirm_ordered_completion(&self, count: usize) -> Result<()> {
        self.control.check()?;
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        let previous = state.ordered_confirmed.ok_or(E::Forbidden)?;
        if state.revoked
            || self.clock.now() >= self.expires_at
            || count != previous + 1
            || count != state.seen.len()
            || count > self.max_jobs
        {
            return Err(E::Conflict.into());
        }
        state.ordered_confirmed = Some(count);
        Ok(())
    }

    /// Explicit trusted composition only. The JSON parser never installs this
    /// authority and the finite operation inventory stays unchanged.
    pub(crate) fn with_live_sessions(mut self, policy: &'a dyn SessionPolicy) -> Result<Self> {
        if !policy.supports_live() {
            return Err(E::Forbidden.into());
        }
        self.live = Some(policy);
        Ok(self)
    }

    /// The scheduler takes its local actor from this trusted binding, not JSON.
    pub fn actor(&self) -> &RequestId {
        &self.actor
    }

    /// Trusted runtime only: approve an exact follow-up after independently
    /// checking the handle's actor, agent and current boot generation.
    /// Never expose this method to model/tool arguments or persist these rules.
    pub fn approve_owned_handle(&self, op: w::Operation) -> Result<()> {
        op.validate()?;
        self.control.check()?;
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        if state.revoked
            || self.clock.now() >= self.expires_at
            || !handle_operation(&op)
            || (self.live.is_some() && terminal_handle_operation(&op))
        {
            return Err(E::Forbidden.into());
        }
        if state.operations.contains(&op) {
            return Err(E::Conflict.into());
        }
        if state.operations.len() >= 32 {
            return Err(E::QuotaExceeded.into());
        }
        state.operations.push(op);
        Ok(())
    }

    /// Revocation is monotonic for this policy instance. Cleanup through an
    /// already-owned containment handle is independent of admission.
    pub fn revoke(&self) {
        self.control.disable();
        if let Ok(mut state) = self.state.lock() {
            state.revoked = true;
        }
    }

    fn decide_live(&self, context: &LiveFollowup, now: u64) -> Result<PolicyGrant> {
        self.control.check()?;
        let policy = self.live.ok_or(E::Forbidden)?;
        let binding = context.binding();
        let job = context.job();
        if !matches!(binding.lifetime, SessionLifetime::Live { .. })
            || binding.actor != self.actor
            || binding.opening.request.agent_id != self.agent
            || !policy.supports_live()
        {
            return Err(E::Forbidden.into());
        }
        binding.validate()?;
        binding.check_followup(&self.actor, job)?;
        {
            let state = self.state.lock().map_err(|_| E::Unavailable)?;
            if state.revoked
                || !state
                    .operations
                    .contains(&binding.opening.request.operation)
            {
                return Err(E::Forbidden.into());
            }
        }
        // Ordinary policy checks exact generation, boot, broker and dual-clock
        // freshness, revocation and immutable optional policy end.
        policy.current(binding)?;
        job.request.validate_at(now)?;
        job.lease.validate_at(now)?;
        let expires_at = binding
            .lifetime
            .limit(job.request.deadline.min(job.lease.expires_at));
        if now >= expires_at {
            return Err(E::Expired.into());
        }
        // No in-memory history: the scheduler's current-boot claim/intent
        // transaction and SessionStore attempt journal retain exact replay evidence.
        Ok(PolicyGrant {
            actor: self.actor.clone(),
            job: job.clone(),
            expires_at,
        })
    }

    fn decide(&self, actor: &RequestId, job: &w::LeasedJob, now: u64) -> Result<PolicyGrant> {
        self.control.check()?;
        if actor != &self.actor || job.request.agent_id != self.agent {
            return Err(E::Forbidden.into());
        }
        job.validate()?;
        job.request.validate_at(now)?;
        job.lease.validate_at(now)?;
        if now >= self.expires_at {
            return Err(E::Expired.into());
        }
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        if state.revoked
            || !state.operations.contains(&job.request.operation)
            || (matches!(job.request.operation, w::Operation::TerminalOpenLive { .. })
                && self.live.is_none())
            || (self.live.is_some() && terminal_handle_operation(&job.request.operation))
        {
            return Err(E::Forbidden.into());
        }
        if let Some(confirmed) = state.ordered_confirmed {
            if state.operations.get(confirmed) != Some(&job.request.operation)
                || state.seen.len() < confirmed
                || state.seen.len() > confirmed + 1
                || (state.seen.len() == confirmed + 1 && state.seen.get(confirmed) != Some(job))
                || state.seen[..confirmed]
                    .iter()
                    .any(|previous| previous.request.job_id == job.request.job_id)
            {
                return Err(E::Forbidden.into());
            }
        }
        if let Some(previous) = state
            .seen
            .iter()
            .find(|j| j.request.job_id == job.request.job_id)
        {
            if previous != job {
                return Err(E::Conflict.into());
            }
        } else {
            if state.seen.len() >= self.max_jobs {
                return Err(E::QuotaExceeded.into());
            }
            // Conservatively consume on first authorization attempt; checkpoint
            // replay consumes nothing. No refund after uncertain outcomes.
            state.seen.push(job.clone());
        }
        Ok(PolicyGrant {
            actor: actor.clone(),
            job: job.clone(),
            expires_at: self
                .expires_at
                .min(job.request.deadline)
                .min(job.lease.expires_at),
        })
    }
}

impl LocalPolicyV2 for LocalPolicy<'_> {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
        let now = self.clock.now();
        let result = self.decide(actor, job, now);
        self.audit
            .record(DecisionEvent {
                actor: &self.actor,
                agent: &self.agent,
                at: now,
                decision: Decision::Job(job.request.operation.kind()),
                rejection: result.as_ref().err().map(|e| e.code),
            })
            .map_err(|_| E::Unavailable)?;
        self.control.check()?;
        let grant = result?;
        if self.clock.now() >= grant.expires_at {
            return Err(E::Expired.into());
        }
        Ok(grant)
    }

    fn authorize_live(&self, context: &LiveFollowup) -> Result<PolicyGrant> {
        let now = self.clock.now();
        let result = self.decide_live(context, now);
        self.audit
            .record(DecisionEvent {
                actor: &self.actor,
                agent: &self.agent,
                at: now,
                decision: Decision::Job(context.job().request.operation.kind()),
                rejection: result.as_ref().err().map(|e| e.code),
            })
            .map_err(|_| E::Unavailable)?;
        result?;
        // Audit can block. Re-observe the same immutable context and control.
        self.decide_live(context, self.clock.now())
    }
}

/// Separate local operator roles. A status-only UID cannot disable or stop.
/// Root is not accepted as an implicit administrator.
pub struct OperatorGrant {
    pub uid: u32,
    pub actor: RequestId,
    pub agent: AgentId,
    pub expires_at: u64,
    pub may_status: bool,
    pub may_disable: bool,
    pub may_stop: bool,
}

pub struct OperatorSession<'a> {
    grant: &'a OperatorGrant,
    revoked: &'a AtomicBool,
    clock: &'a dyn Clock,
    audit: &'a dyn DecisionAudit,
    backend: &'a dyn OperatorV2,
    _peer: &'a std::os::unix::net::UnixStream,
}

impl<'a> OperatorSession<'a> {
    /// Linux SO_PEERCRED on a connected Unix socket, never a claimed UID.
    /// Accept only a trusted dedicated non-root UID configured locally.
    pub fn authenticate(
        peer: &'a std::os::unix::net::UnixStream,
        grant: &'a OperatorGrant,
        revoked: &'a AtomicBool,
        clock: &'a dyn Clock,
        audit: &'a dyn DecisionAudit,
        backend: &'a dyn OperatorV2,
    ) -> Result<Self> {
        let uid = rustix::net::sockopt::socket_peercred(peer)
            .map_err(|_| E::Unauthorized)?
            .uid
            .as_raw();
        if uid == 0 || uid != grant.uid || revoked.load(Ordering::SeqCst) {
            return Err(E::Unauthorized.into());
        }
        if grant.expires_at > w::MAX_SAFE || clock.now() >= grant.expires_at {
            return Err(E::Expired.into());
        }
        Ok(Self {
            grant,
            revoked,
            clock,
            audit,
            backend,
            _peer: peer,
        })
    }

    fn check(&self, actor: &RequestId, agent: &AgentId, decision: Decision) -> Result<()> {
        let now = self.clock.now();
        let result: Result<()> =
            if self.revoked.load(Ordering::SeqCst) || actor != &self.grant.actor {
                Err(E::Unauthorized.into())
            } else if agent != &self.grant.agent {
                Err(E::Forbidden.into())
            } else if now >= self.grant.expires_at {
                Err(E::Expired.into())
            } else if !match decision {
                Decision::Status => self.grant.may_status,
                Decision::Disable => self.grant.may_disable,
                Decision::Stop => self.grant.may_stop,
                Decision::Job(_) => false,
            } {
                Err(E::Forbidden.into())
            } else {
                Ok(())
            };
        self.audit
            .record(DecisionEvent {
                actor: &self.grant.actor,
                agent: &self.grant.agent,
                at: now,
                decision,
                rejection: result.as_ref().err().map(|e| e.code),
            })
            .map_err(|_| E::Unavailable)?;
        result?;
        if self.revoked.load(Ordering::SeqCst) {
            return Err(E::Unauthorized.into());
        }
        if self.clock.now() >= self.grant.expires_at {
            return Err(E::Expired.into());
        }
        Ok(())
    }

    fn validate_status(&self, status: &w::OperatorStatus) -> Result<()> {
        status.validate()?;
        if status
            .active_job
            .as_ref()
            .is_some_and(|j| j.scope.agent_id != self.grant.agent)
            || status
                .stop_job
                .as_ref()
                .is_some_and(|j| j.agent_id != self.grant.agent)
        {
            return Err(E::Conflict.into());
        }
        Ok(())
    }
}

impl OperatorV2 for OperatorSession<'_> {
    fn status(&self, actor: RequestId, agent: AgentId) -> BoxFuture<'_, w::OperatorStatus> {
        Box::pin(async move {
            self.check(&actor, &agent, Decision::Status)?;
            let status = self.backend.status(actor.clone(), agent.clone()).await?;
            self.check(&actor, &agent, Decision::Status)?;
            self.validate_status(&status)?;
            Ok(status)
        })
    }

    fn request(&self, request: w::OperatorRequest) -> BoxFuture<'_, w::OperatorReceipt> {
        Box::pin(async move {
            request.validate()?;
            let decision = match &request.action {
                w::OperatorAction::Disable => Decision::Disable,
                w::OperatorAction::Stop { .. } => Decision::Stop,
            };
            self.check(&request.actor_id, &request.agent_id, decision)?;
            if self.clock.now() >= request.deadline {
                return Err(E::Expired.into());
            }
            if let w::OperatorAction::Stop {
                job_id,
                lease_id,
                fencing_token,
                generation,
            } = &request.action
            {
                let status = self
                    .backend
                    .status(request.actor_id.clone(), request.agent_id.clone())
                    .await?;
                self.validate_status(&status)?;
                if !status.fresh(self.clock.now()) {
                    return Err(E::Unavailable.into());
                }
                if !status.active_job.as_ref().is_some_and(|job| {
                    &job.scope.job_id == job_id
                        && &job.scope.lease_id == lease_id
                        && job.scope.fencing_token == *fencing_token
                        && &job.scope.generation == generation
                }) {
                    return Err(E::Conflict.into());
                }
            }
            self.check(&request.actor_id, &request.agent_id, decision)?;
            if self.clock.now() >= request.deadline {
                return Err(E::Expired.into());
            }
            // Backend must independently compare-and-set the exact stop scope
            // at the mutation boundary and durably dedup request IDs.
            let receipt = self
                .backend
                .request(request.clone())
                .await
                .map_err(|_| E::UnknownOutcome)?;
            receipt
                .validate_for(&request)
                .map_err(|_| E::UnknownOutcome)?;
            // A receipt confirms request acceptance only, never verified stop.
            Ok(receipt)
        })
    }
}

#[cfg(test)]
mod live_policy_tests {
    use super::*;

    struct TestClock;
    impl Clock for TestClock {
        fn now(&self) -> u64 {
            1
        }
    }

    struct Audit;
    impl DecisionAudit for Audit {
        fn record(&self, _: DecisionEvent<'_>) -> Result<()> {
            Ok(())
        }
    }

    // Deliberately cannot approve or observe a session. Only tests the
    // negative enrollment gate, not a live policy or grant.
    struct OptIn;
    impl SessionPolicy for OptIn {
        fn supports_live(&self) -> bool {
            true
        }
    }

    #[test]
    fn live_mode_cannot_enroll_terminal_handles_in_general_policy() {
        let agent = AgentId::new("agent").unwrap();
        let actor = RequestId::new("actor").unwrap();
        let policy = LocalPolicy::new(
            PolicyConfig {
                actor: actor.clone(),
                agent: agent.clone(),
                server_port: 12345,
                expires_at: 50,
                max_jobs: 1,
                operations: vec![w::Operation::Ping],
            },
            &agent,
            12345,
            &TestClock,
            &Audit,
            Control::enabled_for_offline(),
        )
        .unwrap();
        let close = w::Operation::TerminalClose {
            session_id: RequestId::new("session").unwrap(),
        };
        // A legacy exact approval may exist before a trusted mode selection.
        policy.approve_owned_handle(close.clone()).unwrap();
        let policy = policy.with_live_sessions(&OptIn).unwrap();
        let job = w::LeasedJob {
            request: w::Request {
                protocol_version: w::VERSION,
                request_id: RequestId::new("request").unwrap(),
                agent_id: agent,
                job_id: llmd_protocol::JobId::new("job").unwrap(),
                deadline: 30,
                operation: close.clone(),
            },
            lease: w::Lease {
                lease_id: llmd_protocol::LeaseId::new("lease").unwrap(),
                fencing_token: 1,
                expires_at: 20,
            },
        };
        assert!(policy.authorize(&actor, &job).is_err());
        assert!(policy.approve_owned_handle(close).is_err());
        assert!(policy
            .approve_owned_handle(w::Operation::ProcessStatus {
                process_id: RequestId::new("finite").unwrap(),
            })
            .is_ok());
    }
}
