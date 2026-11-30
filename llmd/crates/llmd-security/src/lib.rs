//! Security boundaries and offline policy. Not an OS sandbox or real authenticator.
use llmd_protocol::{AgentId, ErrorCode, OperationKind, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Offline,
    AuthenticatedDevice,
}

/// Only trusted ingress code may establish AuthenticatedDevice identity.
pub struct Authorization<'a> {
    pub origin: Origin,
    pub agent_id: &'a AgentId,
    pub operation: OperationKind,
}

/// Future ingress implementation must verify credentials, channel and scope.
/// Do not derive identity from request JSON or from a model-supplied claim.
pub trait DeviceAuthenticator: Send + Sync {
    fn authenticate(&self, credential: &[u8]) -> Result<AgentId>;
}

pub trait Policy: Send + Sync {
    fn authorize(&self, context: &Authorization<'_>) -> Result<()>;
}

#[derive(Default)]
pub struct DenyAll;

impl Policy for DenyAll {
    fn authorize(&self, _: &Authorization<'_>) -> Result<()> {
        Err(ErrorCode::Forbidden.into())
    }
}

/// Explicitly local test policy, never authorizes a remote device.
pub struct OfflineOnly;

impl Policy for OfflineOnly {
    fn authorize(&self, context: &Authorization<'_>) -> Result<()> {
        if context.origin == Origin::Offline {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden.into())
        }
    }
}

/// Shared, one-way local disable switch. Default is disabled.
#[derive(Clone, Default)]
pub struct Control {
    enabled: Arc<AtomicBool>,
}

impl Control {
    /// Only the trusted local operator/bootstrap can enable a fresh control.
    pub fn enabled_for_offline() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn disable(&self) {
        self.enabled.store(false, Ordering::SeqCst);
    }

    pub fn accepting(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<()> {
        if self.accepting() {
            Ok(())
        } else {
            Err(ErrorCode::Forbidden.into())
        }
    }
}

/// Cooperative per-job cancellation. Does not attest to stopped processes.
#[derive(Clone, Default)]
pub struct Cancellation {
    requested: Arc<AtomicBool>,
}

impl Cancellation {
    pub fn request(&self) {
        self.requested.store(true, Ordering::SeqCst);
    }

    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<()> {
        if self.is_requested() {
            Err(ErrorCode::Cancelled.into())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_default_and_shared_control() {
        assert!(Control::default().check().is_err());
        let control = Control::enabled_for_offline();
        let clone = control.clone();
        assert!(control.check().is_ok());
        clone.disable();
        assert!(control.check().is_err());
    }

    #[test]
    fn cancellation_is_shared() {
        let token = Cancellation::default();
        token.clone().request();
        assert_eq!(token.check().unwrap_err().code, ErrorCode::Cancelled);
    }

    #[test]
    fn policies_deny_remote() {
        let agent_id = AgentId::new("a").unwrap();
        let mut ctx = Authorization {
            origin: Origin::AuthenticatedDevice,
            agent_id: &agent_id,
            operation: OperationKind::Ping,
        };
        assert!(OfflineOnly.authorize(&ctx).is_err());
        ctx.origin = Origin::Offline;
        assert!(DenyAll.authorize(&ctx).is_err());
        assert!(OfflineOnly.authorize(&ctx).is_ok());
    }
}
