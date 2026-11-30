//! Offline agent core. No shell, network, filesystem access or persistence.
mod config;
mod contracts;

pub use config::Config;
pub use contracts::{
    BoxFuture, Clock, ContainmentState, DeliveryPayload, ExecutionContext, IntentDecision,
    JobStore, Module, OutputSink, PendingDelivery, ProcessContainment, RecoveryRecord, Transport,
    MAX_DELIVERY_BATCH,
};

use llmd_protocol::{
    AgentId, ErrorCode, JobId, Operation, OperationKind, OperationResult, Outcome, ProtocolError,
    Request, RequestId, Response, Result, Timestamp, VERSION,
};
use llmd_security::{Authorization, Cancellation, Control, Origin, Policy};

/// Structured metadata only; never store operation arguments or outputs here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    pub timestamp: Timestamp,
    pub request_id: RequestId,
    pub job_id: JobId,
    pub agent_id: AgentId,
    pub operation: OperationKind,
    pub phase: AuditPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditPhase {
    Attempt,
    Succeeded,
    Rejected(ErrorCode),
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent) -> Result<()>;
}

pub struct Agent<C, P, A> {
    config: Config,
    clock: C,
    policy: P,
    audit: A,
    control: Control,
}

impl<C: Clock, P: Policy, A: AuditSink> Agent<C, P, A> {
    pub fn new(config: Config, clock: C, policy: P, audit: A, control: Control) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            clock,
            policy,
            audit,
            control,
        })
    }

    pub fn control(&self) -> Control {
        self.control.clone()
    }

    /// Local, synthetic dispatch only. A network adapter must never call this
    /// to bypass device authentication, durable dedup or lease validation.
    pub fn dispatch_offline(&mut self, request: &Request, cancellation: &Cancellation) -> Response {
        let mut outcome = self
            .record(request, AuditPhase::Attempt)
            .and_then(|()| self.execute(request, cancellation));
        let phase = match &outcome {
            Ok(_) => AuditPhase::Succeeded,
            Err(error) => AuditPhase::Rejected(error.code),
        };
        if self.record(request, phase).is_err() {
            outcome = Err(ErrorCode::Unavailable.into());
        }
        Response {
            protocol_version: VERSION,
            request_id: request.request_id.clone(),
            agent_id: self.config.agent_id.clone(),
            job_id: request.job_id.clone(),
            outcome: match outcome {
                Ok(value) => Outcome::Success(value),
                Err(error) => Outcome::Error(error),
            },
        }
    }

    fn record(&self, request: &Request, phase: AuditPhase) -> Result<()> {
        self.audit
            .record(&AuditEvent {
                timestamp: self.clock.now(),
                request_id: request.request_id.clone(),
                job_id: request.job_id.clone(),
                agent_id: self.config.agent_id.clone(),
                operation: request.operation.kind(),
                phase,
            })
            .map_err(|_| ProtocolError::from(ErrorCode::Unavailable))
    }

    fn execute(&self, request: &Request, cancellation: &Cancellation) -> Result<OperationResult> {
        let context = ExecutionContext::new(request, &self.clock, &self.control, cancellation);
        context.checkpoint()?;
        request.validate(self.clock.now())?;
        if request.agent_id != self.config.agent_id {
            return Err(ErrorCode::Forbidden.into());
        }
        let operation = request.operation.kind();
        if !self.config.allowed_operations.contains(&operation) {
            return Err(ErrorCode::Forbidden.into());
        }
        self.policy.authorize(&Authorization {
            origin: Origin::Offline,
            agent_id: &self.config.agent_id,
            operation,
        })?;
        context.checkpoint()?;
        match &request.operation {
            Operation::Ping => Ok(OperationResult::Pong),
            Operation::Echo { text } => {
                if text.len() > self.config.max_echo_bytes {
                    return Err(ErrorCode::QuotaExceeded.into());
                }
                Ok(OperationResult::Echo { text: text.clone() })
            }
            Operation::SystemStatus => Ok(OperationResult::SystemStatus {
                accepting: self.control.accepting(),
                active_job_limit: self.config.max_active_jobs,
            }),
        }
    }
}

pub mod v2;

pub mod scheduler;

pub mod session;
