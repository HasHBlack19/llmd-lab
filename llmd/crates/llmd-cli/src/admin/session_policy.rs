//! Ordinary-session policy only. No administrative executor.
use llmd_agent::{
    session::{
        LifetimeApproval, SessionBinding, SessionEnvironment, SessionLifetime, SessionObservation,
        SessionPolicy, SessionPolicyApproval, MAX_SESSION_TTL_MS,
    },
    v2::AuthorizedIntent,
    Clock,
};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, RequestId, Result};
use std::{
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

/// Trusted local configuration, never decoded from a wire job. The provider
/// must independently resolve "personal-shell" to the dedicated nonroot
/// account llmd-session, with UID exactly ordinary_uid.
pub struct OrdinaryConfig {
    pub actor: RequestId,
    pub agent: AgentId,
    pub generation: RequestId,
    pub boot: RequestId,
    pub broker: RequestId,
    pub ordinary_uid: u32,
    pub operator_uid: u32,
    pub agent_uid: u32,
    pub lifetime: OrdinaryLifetime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrdinaryLifetime {
    Bounded { expires_at: u64, max_ttl_ms: u64 },
    Live { policy_end_at: Option<u64> },
}

impl OrdinaryLifetime {
    fn end(self) -> Option<u64> {
        match self {
            Self::Bounded { expires_at, .. } => Some(expires_at),
            Self::Live { policy_end_at } => policy_end_at,
        }
    }

    fn valid(self) -> bool {
        let end_valid = self
            .end()
            .is_none_or(|end| (1..=w::MAX_SAFE).contains(&end));
        end_valid
            && match self {
                Self::Bounded { max_ttl_ms, .. } => (1..=MAX_SESSION_TTL_MS).contains(&max_ttl_ms),
                Self::Live { .. } => true,
            }
    }
}

pub struct OrdinaryPolicy<'a> {
    config: OrdinaryConfig,
    environment: &'a dyn SessionEnvironment,
    last: Mutex<Option<SessionObservation>>,
    denied: AtomicBool,
}

impl<'a> OrdinaryPolicy<'a> {
    pub fn new(config: OrdinaryConfig, environment: &'a dyn SessionEnvironment) -> Result<Self> {
        if config.ordinary_uid == 0
            || config.operator_uid == 0
            || config.agent_uid == 0
            || config.operator_uid == config.agent_uid
            || config.operator_uid == config.ordinary_uid
            || config.agent_uid == config.ordinary_uid
            || !config.lifetime.valid()
        {
            return Err(E::InvalidRequest.into());
        }
        Ok(Self {
            config,
            environment,
            last: Mutex::new(None),
            denied: AtomicBool::new(false),
        })
    }

    fn observe(&self) -> Result<SessionObservation> {
        if self.denied.load(Ordering::SeqCst) {
            return Err(E::Forbidden.into());
        }
        let mut last = self.last.lock().map_err(|_| E::Unavailable)?;
        let result = (|| {
            let now = self.environment.observe()?;
            if now.boot != self.config.boot || now.broker != self.config.broker {
                return Err(E::Forbidden.into());
            }
            if !now.clock_certain
                || last.as_ref().is_some_and(|previous| {
                    now.wall_ms < previous.wall_ms || now.monotonic_ms < previous.monotonic_ms
                })
            {
                return Err(E::UnknownOutcome.into());
            }
            if self
                .config
                .lifetime
                .end()
                .is_some_and(|end| now.wall_ms >= end)
            {
                return Err(E::Expired.into());
            }
            if !now
                .heartbeat_age_ms
                .is_some_and(|age| w::heartbeat_fresh(age, now.accepting))
            {
                return Err(E::Unavailable.into());
            }
            Ok(now)
        })();
        match result {
            Ok(now) if !self.denied.load(Ordering::SeqCst) => {
                *last = Some(now.clone());
                Ok(now)
            }
            Ok(_) => Err(E::Forbidden.into()),
            Err(e) => {
                self.denied.store(true, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    fn check_open(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<LifetimeApproval> {
        if actor != &self.config.actor || job.request.agent_id != self.config.agent {
            return Err(E::Forbidden.into());
        }
        let (profile, approval) = match (&job.request.operation, self.config.lifetime) {
            (
                w::Operation::TerminalOpen {
                    profile_id, ttl_ms, ..
                },
                OrdinaryLifetime::Bounded { max_ttl_ms, .. },
            ) if (1..=max_ttl_ms).contains(ttl_ms) => {
                (profile_id, LifetimeApproval::Bounded { max_ttl_ms })
            }
            (
                w::Operation::TerminalOpenLive { profile_id, .. },
                OrdinaryLifetime::Live { policy_end_at },
            ) => (profile_id, LifetimeApproval::Live { policy_end_at }),
            _ => return Err(E::Forbidden.into()),
        };
        if profile.as_str() != "personal-shell" {
            return Err(E::Forbidden.into());
        }
        Ok(approval)
    }

    fn check_binding_identity(&self, binding: &SessionBinding) -> Result<()> {
        binding.validate()?;
        self.check_open(&binding.actor, &binding.opening)?;
        if binding.policy_generation != self.config.generation
            || binding.boot != self.config.boot
            || binding.broker != self.config.broker
        {
            return Err(E::Forbidden.into());
        }
        match (self.config.lifetime, binding.lifetime) {
            (OrdinaryLifetime::Bounded { expires_at, .. }, SessionLifetime::Bounded(end))
                if end.wall_ms <= expires_at =>
            {
                Ok(())
            }
            (OrdinaryLifetime::Live { policy_end_at }, SessionLifetime::Live { policy_end })
                if policy_end_at == policy_end.map(|end| end.wall_ms) =>
            {
                Ok(())
            }
            _ => Err(E::Forbidden.into()),
        }
    }

    /// Exposed only to trusted composition; no wire-facing grant or UID switch.
    pub fn ordinary_uid(&self) -> u32 {
        self.config.ordinary_uid
    }
}

impl SessionPolicy for OrdinaryPolicy<'_> {
    fn supports_live(&self) -> bool {
        matches!(self.config.lifetime, OrdinaryLifetime::Live { .. })
    }

    fn approve_open(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionPolicyApproval> {
        intent.checkpoint()?;
        let lifetime = self.check_open(intent.actor(), intent.job())?;
        let now = self.observe()?;
        intent.job().request.validate_at(now.wall_ms)?;
        intent.job().lease.validate_at(now.wall_ms)?;
        if now.wall_ms >= intent.deadline() {
            return Err(E::Expired.into());
        }
        if let (
            w::Operation::TerminalOpen { ttl_ms, .. },
            OrdinaryLifetime::Bounded { expires_at, .. },
        ) = (&intent.job().request.operation, self.config.lifetime)
        {
            if now
                .wall_ms
                .checked_add(*ttl_ms)
                .is_none_or(|end| end > expires_at)
            {
                return Err(E::Expired.into());
            }
        }
        Ok(SessionPolicyApproval {
            generation: self.config.generation.clone(),
            lifetime,
        })
    }

    fn current(&self, binding: &SessionBinding) -> Result<()> {
        self.check_binding_identity(binding)?;
        let now = self.observe()?;
        binding.check_observation(&now, &now)
    }
}

/// Trusted backend must compare the entire binding against its independently
/// owned active record atomically, then signal the exact original scope.
/// Ok is request acceptance ONLY, never verified containment stop.
pub trait ScopedSessionStop: Send + Sync {
    fn request_stop(&self, _expected: &SessionBinding) -> Result<()> {
        Err(E::Unavailable.into())
    }
}

/// Local operator endpoint only. Accepted socket comes from protected local
/// provisioning; not from the model. UID is verified by the kernel.
pub struct SessionOperator<'a> {
    policy: &'a OrdinaryPolicy<'a>,
    peer: &'a UnixStream,
    clock: &'a dyn Clock,
    expires_at: u64,
    backend: &'a dyn ScopedSessionStop,
}

impl<'a> SessionOperator<'a> {
    pub fn authenticate(
        policy: &'a OrdinaryPolicy<'a>,
        peer: &'a UnixStream,
        clock: &'a dyn Clock,
        expires_at: u64,
        backend: &'a dyn ScopedSessionStop,
    ) -> Result<Self> {
        let operator = Self {
            policy,
            peer,
            clock,
            expires_at,
            backend,
        };
        operator.check()?;
        Ok(operator)
    }

    fn check(&self) -> Result<()> {
        let uid = rustix::net::sockopt::socket_peercred(self.peer)
            .map_err(|_| E::Unauthorized)?
            .uid
            .as_raw();
        if uid == 0 || uid != self.policy.config.operator_uid {
            return Err(E::Unauthorized.into());
        }
        if self.expires_at > w::MAX_SAFE || self.clock.now() >= self.expires_at {
            return Err(E::Expired.into());
        }
        Ok(())
    }

    /// Deny new admission and current policy checks; not stop evidence.
    pub fn disable(&self) -> Result<()> {
        self.check()?;
        self.policy.denied.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Irreversible revocation of this immutable generation. No re-enable.
    pub fn revoke(&self) -> Result<()> {
        self.disable()
    }

    /// Cleanup is permitted even after policy revocation or session expiry.
    pub fn request_stop(&self, expected: &SessionBinding) -> Result<()> {
        self.check()?;
        self.policy.check_binding_identity(expected)?;
        self.backend.request_stop(expected)
    }
}
