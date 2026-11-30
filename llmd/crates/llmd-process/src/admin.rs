//! Separate local integration proposal. No root process launch implementation.
//! D14 owns durable authorization and trusted operator identity.
use llmd_protocol::{ErrorCode, Result};

/// Exact immutable envelope is produced and consumed by D14's protected ledger.
/// No model assertion, shell bytes, or caller-constructed grant is authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminMode {
    OneOperation,
    SessionOpen,
    SessionInput,
}

/// Opaque canonical request bytes plus exact ledger bindings. The executor
/// interface is intentionally not connected to the normal process provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminInvocation<'a> {
    pub mode: AdminMode,
    pub canonical_request: &'a [u8],
    pub request_digest: [u8; 32],
    pub approval_id: &'a str,
    pub actor: &'a str,
    pub guest: &'a str,
    pub device: &'a str,
    pub job: &'a str,
    pub lease: &'a str,
    pub fence: u64,
    pub generation: u64,
    pub deadline_ms: u64,
    pub requested_duration_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminObservation {
    MockAccepted,
    Unknown,
}

/// Proposed broker-facing seam, not authorization. Any future real
/// implementation must independently authenticate D14 and atomically consume
/// the exact durable approval before effects. No retry after unknown.
pub trait AdminExecutor {
    fn submit(&mut self, request: &AdminInvocation<'_>) -> Result<AdminObservation>;
    fn revoke_admission(&mut self, generation: u64) -> Result<AdminObservation>;
}

/// The only non-test implementation. No configuration enables root execution.
#[derive(Default)]
pub struct DisabledAdmin;

impl AdminExecutor for DisabledAdmin {
    fn submit(&mut self, _: &AdminInvocation<'_>) -> Result<AdminObservation> {
        Err(ErrorCode::Forbidden.into())
    }

    fn revoke_admission(&mut self, _: u64) -> Result<AdminObservation> {
        Err(ErrorCode::Unavailable.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mock<'a> {
        expected: AdminInvocation<'a>,
        consumed: bool,
        revoked: bool,
    }

    impl AdminExecutor for Mock<'_> {
        fn submit(&mut self, request: &AdminInvocation<'_>) -> Result<AdminObservation> {
            if self.revoked || self.consumed || request != &self.expected {
                return Err(ErrorCode::Forbidden.into());
            }
            self.consumed = true;
            Ok(AdminObservation::MockAccepted)
        }

        fn revoke_admission(&mut self, generation: u64) -> Result<AdminObservation> {
            if generation != self.expected.generation {
                return Err(ErrorCode::Forbidden.into());
            }
            self.revoked = true;
            Ok(AdminObservation::Unknown)
        }
    }

    #[test]
    fn disabled_always_denies_and_mock_binds_exact_bytes() {
        for mode in [
            AdminMode::OneOperation,
            AdminMode::SessionOpen,
            AdminMode::SessionInput,
        ] {
            let request = AdminInvocation {
                mode,
                canonical_request: b"fixture",
                request_digest: [1; 32],
                approval_id: "approval",
                actor: "actor",
                guest: "guest",
                device: "device",
                job: "job",
                lease: "lease",
                fence: 1,
                generation: 7,
                deadline_ms: 1000,
                requested_duration_ms: 100,
            };
            assert!(DisabledAdmin.submit(&request).is_err());
            let mut mock = Mock {
                expected: request,
                consumed: false,
                revoked: false,
            };
            assert!(mock
                .submit(&AdminInvocation {
                    canonical_request: b"changed",
                    ..request
                })
                .is_err());
            assert!(mock.revoke_admission(8).is_err());
            assert_eq!(
                mock.submit(&request).unwrap(),
                AdminObservation::MockAccepted
            );
            assert!(mock.submit(&request).is_err());
            assert_eq!(mock.revoke_admission(7).unwrap(), AdminObservation::Unknown);
            assert!(mock.submit(&request).is_err());
        }
    }
}
