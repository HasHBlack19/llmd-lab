//! Bounded, typed wire contract. No I/O except in-memory JSON encoding.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{fmt, io};

pub const MAX_JSON_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024;
pub const MAX_ECHO_BYTES: usize = 4096;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_BATCH: usize = 1;

/// Stable machine-readable error. Never include raw inputs or credentials.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    UnsupportedVersion,
    Unauthorized,
    Forbidden,
    Conflict,
    Expired,
    QuotaExceeded,
    Unavailable,
    Internal,
    UnknownOutcome,
    Cancelled,
    TimedOut,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolError {
    pub code: ErrorCode,
}

impl From<ErrorCode> for ProtocolError {
    fn from(code: ErrorCode) -> Self {
        Self { code }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.code)
    }
}

impl std::error::Error for ProtocolError {}

pub type Result<T> = std::result::Result<T, ProtocolError>;

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

macro_rules! identifier {
    ($name:ident) => {
        #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self> {
                Self::try_from(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = ProtocolError;

            fn try_from(value: String) -> Result<Self> {
                if valid_id(&value) {
                    Ok(Self(value))
                } else {
                    Err(ErrorCode::InvalidRequest.into())
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

identifier!(RequestId);
identifier!(AgentId);
identifier!(JobId);
identifier!(LeaseId);

/// UTC Unix epoch milliseconds, not a duration.
pub type Timestamp = u64;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

pub const VERSION: Version = Version { major: 0, minor: 1 };

impl Version {
    pub fn validate(self) -> Result<()> {
        if self == VERSION {
            Ok(())
        } else {
            Err(ErrorCode::UnsupportedVersion.into())
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Ping,
    Echo,
    #[serde(rename = "system.status")]
    SystemStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    Ping,
    Echo {
        text: String,
    },
    #[serde(rename = "system.status")]
    SystemStatus,
}

impl Operation {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::Ping => OperationKind::Ping,
            Self::Echo { .. } => OperationKind::Echo,
            Self::SystemStatus => OperationKind::SystemStatus,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Self::Echo { text } = self {
            if text.len() > MAX_ECHO_BYTES {
                return Err(ErrorCode::QuotaExceeded.into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol_version: Version,
    pub request_id: RequestId,
    pub agent_id: AgentId,
    pub job_id: JobId,
    pub deadline: Timestamp,
    pub operation: Operation,
}

impl Request {
    pub fn validate(&self, now: Timestamp) -> Result<()> {
        self.protocol_version.validate()?;
        if now >= self.deadline {
            return Err(ErrorCode::Expired.into());
        }
        self.operation.validate()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum OperationResult {
    Pong,
    Echo {
        text: String,
    },
    #[serde(rename = "system.status")]
    SystemStatus {
        accepting: bool,
        active_job_limit: u16,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Outcome {
    Success(OperationResult),
    Error(ProtocolError),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub protocol_version: Version,
    pub request_id: RequestId,
    pub agent_id: AgentId,
    pub job_id: JobId,
    pub outcome: Outcome,
}

/// Transport-level metadata is distinct from job execution metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRequest<T> {
    pub protocol_version: Version,
    pub request_id: RequestId,
    pub agent_id: AgentId,
    pub deadline: Timestamp,
    pub payload: T,
}

impl<T> DeviceRequest<T> {
    pub fn validate_header(&self, now: Timestamp) -> Result<()> {
        self.protocol_version.validate()?;
        if now >= self.deadline {
            return Err(ErrorCode::Expired.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceResponse<T> {
    pub protocol_version: Version,
    pub request_id: RequestId,
    pub agent_id: AgentId,
    pub payload: T,
}

impl<T> DeviceResponse<T> {
    pub fn validate_for<U>(&self, request: &DeviceRequest<U>) -> Result<()> {
        self.protocol_version.validate()?;
        if self.request_id != request.request_id || self.agent_id != request.agent_id {
            return Err(ErrorCode::Conflict.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    pub capabilities: Vec<OperationKind>,
    pub accepting: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatAck {
    pub server_time: Timestamp,
    pub cancel_jobs: Vec<JobId>,
}

impl Heartbeat {
    pub fn validate(&self) -> Result<()> {
        if self.capabilities.len() > 3 {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        for (i, capability) in self.capabilities.iter().enumerate() {
            if self.capabilities[..i].contains(capability) {
                return Err(ErrorCode::InvalidRequest.into());
            }
        }
        Ok(())
    }
}

impl HeartbeatAck {
    pub fn validate(&self) -> Result<()> {
        if self.cancel_jobs.len() > MAX_BATCH {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub limit: u16,
}

impl Claim {
    pub fn validate(&self) -> Result<()> {
        if self.limit == 0 || usize::from(self.limit) > MAX_BATCH {
            Err(ErrorCode::QuotaExceeded.into())
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub lease_id: LeaseId,
    pub fencing_token: u64,
    pub expires_at: Timestamp,
}

impl Lease {
    pub fn validate_shape(&self) -> Result<()> {
        if self.fencing_token == 0 {
            return Err(ErrorCode::InvalidRequest.into());
        }
        Ok(())
    }

    pub fn validate(&self, now: Timestamp) -> Result<()> {
        self.validate_shape()?;
        if now >= self.expires_at {
            return Err(ErrorCode::Expired.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeasedJob {
    pub request: Request,
    pub lease: Lease,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claimed {
    pub jobs: Vec<LeasedJob>,
}

impl Claimed {
    pub fn validate(&self, agent: &AgentId, claim: &Claim, now: Timestamp) -> Result<()> {
        claim.validate()?;
        if self.jobs.len() > usize::from(claim.limit) {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        for job in &self.jobs {
            if &job.request.agent_id != agent {
                return Err(ErrorCode::Forbidden.into());
            }
            job.request.validate(now)?;
            job.lease.validate(now)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Leased,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
    UnknownOutcome,
}

impl JobState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::Failed
                | Self::Cancelled
                | Self::TimedOut
                | Self::UnknownOutcome
        )
    }

    /// Conservative transition graph, not a durable state machine.
    pub fn can_transition_to(self, next: Self) -> bool {
        use JobState::*;
        matches!(
            (self, next),
            (Queued, Leased | Cancelled | TimedOut)
                | (
                    Leased,
                    Running | Failed | Cancelled | TimedOut | UnknownOutcome
                )
                | (
                    Running,
                    Succeeded | Failed | Cancelled | TimedOut | UnknownOutcome
                )
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutputChunk {
    pub seq: u64,
    pub stream: Stream,
    pub text: String,
    pub truncated: bool,
}

impl OutputChunk {
    pub fn validate(&self) -> Result<()> {
        if self.text.len() > MAX_OUTPUT_BYTES {
            Err(ErrorCode::QuotaExceeded.into())
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EventBody {
    State(JobState),
    Output(OutputChunk),
    CancelObserved,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobEvent {
    pub job_id: JobId,
    pub lease: Lease,
    pub seq: u64,
    pub timestamp: Timestamp,
    pub body: EventBody,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CompletionBody {
    Succeeded(OperationResult),
    Failed(ProtocolError),
    Cancelled,
    TimedOut,
    UnknownOutcome,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Completion {
    pub job_id: JobId,
    pub lease: Lease,
    pub timestamp: Timestamp,
    pub body: CompletionBody,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub accepted: bool,
}

impl OperationResult {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Echo { text } if text.len() > MAX_ECHO_BYTES => {
                Err(ErrorCode::QuotaExceeded.into())
            }
            Self::SystemStatus {
                active_job_limit, ..
            } if *active_job_limit != 1 => Err(ErrorCode::InvalidRequest.into()),
            _ => Ok(()),
        }
    }
}

impl Response {
    pub fn validate_for(&self, request: &Request) -> Result<()> {
        self.protocol_version.validate()?;
        if self.request_id != request.request_id
            || self.agent_id != request.agent_id
            || self.job_id != request.job_id
        {
            return Err(ErrorCode::Conflict.into());
        }
        if let Outcome::Success(value) = &self.outcome {
            value.validate()?;
            let matches = matches!(
                (&request.operation, value),
                (Operation::Ping, OperationResult::Pong)
                    | (Operation::Echo { .. }, OperationResult::Echo { .. })
                    | (
                        Operation::SystemStatus,
                        OperationResult::SystemStatus { .. }
                    )
            );
            if !matches {
                return Err(ErrorCode::Conflict.into());
            }
        }
        Ok(())
    }
}

impl JobEvent {
    /// Shape only: expiry/fencing/order need durable job state, not client timestamps.
    pub fn validate_shape(&self) -> Result<()> {
        self.lease.validate_shape()?;
        if let EventBody::Output(chunk) = &self.body {
            chunk.validate()?;
        }
        Ok(())
    }
}

impl Completion {
    /// Late completions are classified by the store; do not infer execution from expiry.
    pub fn validate_shape(&self) -> Result<()> {
        self.lease.validate_shape()?;
        if let CompletionBody::Succeeded(value) = &self.body {
            value.validate()?;
        }
        Ok(())
    }
}

/// Reject oversized bytes before parsing. Call per-message semantic validators too.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(ErrorCode::QuotaExceeded.into());
    }
    serde_json::from_slice(bytes).map_err(|_| ErrorCode::InvalidRequest.into())
}

struct BoundedWriter {
    bytes: Vec<u8>,
    exceeded: bool,
}

impl io::Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_JSON_BYTES - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::other("JSON limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Stop serialization at the hard byte cap, without exposing serializer errors.
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(if writer.exceeded {
            ErrorCode::QuotaExceeded.into()
        } else {
            ErrorCode::Internal.into()
        });
    }
    Ok(writer.bytes)
}

pub mod v2;
