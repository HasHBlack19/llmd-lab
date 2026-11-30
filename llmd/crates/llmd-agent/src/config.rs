use llmd_protocol::{decode, AgentId, ErrorCode, OperationKind, Result, MAX_ECHO_BYTES};
use serde::{Deserialize, Serialize};

/// No secrets, network endpoints or executable paths in the stage-01 config.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub agent_id: AgentId,
    pub allowed_operations: Vec<OperationKind>,
    pub max_echo_bytes: usize,
    pub max_active_jobs: u16,
    pub poll_interval_ms: u64,
    pub http_timeout_ms: u64,
}

impl Config {
    /// Safe baseline with an empty allowlist.
    pub fn new(agent_id: AgentId) -> Self {
        Self {
            agent_id,
            allowed_operations: vec![],
            max_echo_bytes: MAX_ECHO_BYTES,
            max_active_jobs: 1,
            poll_interval_ms: 1000,
            http_timeout_ms: 5000,
        }
    }

    /// Explicit synthetic smoke configuration, not enrollment.
    pub fn offline_demo(agent_id: AgentId) -> Self {
        let mut config = Self::new(agent_id);
        config.allowed_operations = vec![
            OperationKind::Ping,
            OperationKind::Echo,
            OperationKind::SystemStatus,
        ];
        config
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let config: Self = decode(bytes)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_echo_bytes > MAX_ECHO_BYTES
            || self.max_active_jobs != 1
            || !(250..=60_000).contains(&self.poll_interval_ms)
            || !(100..=30_000).contains(&self.http_timeout_ms)
            || self.allowed_operations.len() > 3
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        for (i, op) in self.allowed_operations.iter().enumerate() {
            if self.allowed_operations[..i].contains(op) {
                return Err(ErrorCode::InvalidRequest.into());
            }
        }
        Ok(())
    }
}
