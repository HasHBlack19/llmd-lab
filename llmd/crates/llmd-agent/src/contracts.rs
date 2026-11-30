//! Contracts for future modules. No transport or side-effectful executor here.
use llmd_protocol::{
    Ack, AgentId, Claim, Claimed, Completion, CompletionBody, DeviceRequest, DeviceResponse,
    ErrorCode, Heartbeat, HeartbeatAck, JobEvent, JobId, JobState, LeasedJob, OutputChunk, Request,
    RequestId, Result, Timestamp,
};
use llmd_security::{Cancellation, Control};
use std::{future::Future, pin::Pin};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Trusted clock supplies UTC Unix epoch milliseconds.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// Transport only delivers typed messages; it cannot grant execution authority.
/// Implementations enforce byte caps, timeouts, authentication and correlation.
/// No automatic retries of ambiguous side effects.
pub trait Transport: Send + Sync {
    fn heartbeat(
        &self,
        request: DeviceRequest<Heartbeat>,
    ) -> BoxFuture<'_, DeviceResponse<HeartbeatAck>>;
    fn claim(&self, request: DeviceRequest<Claim>) -> BoxFuture<'_, DeviceResponse<Claimed>>;
    fn events(&self, request: DeviceRequest<JobEvent>) -> BoxFuture<'_, DeviceResponse<Ack>>;
    fn complete(&self, request: DeviceRequest<Completion>) -> BoxFuture<'_, DeviceResponse<Ack>>;
}

/// Context created by the trusted orchestration layer, never decoded from wire.
pub struct ExecutionContext<'a> {
    request: &'a Request,
    clock: &'a dyn Clock,
    control: &'a Control,
    cancellation: &'a Cancellation,
}

impl<'a> ExecutionContext<'a> {
    pub(crate) fn new(
        request: &'a Request,
        clock: &'a dyn Clock,
        control: &'a Control,
        cancellation: &'a Cancellation,
    ) -> Self {
        Self {
            request,
            clock,
            control,
            cancellation,
        }
    }

    /// Synthetic context for adapter unit tests. Not proof of authorization.
    /// Never expose this constructor to remote callers or use it as an ingress gate.
    pub fn for_offline_fixture(
        request: &'a Request,
        clock: &'a dyn Clock,
        control: &'a Control,
        cancellation: &'a Cancellation,
    ) -> Self {
        Self::new(request, clock, control, cancellation)
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request.request_id
    }

    pub fn job_id(&self) -> &JobId {
        &self.request.job_id
    }

    pub fn agent_id(&self) -> &AgentId {
        &self.request.agent_id
    }

    pub fn deadline(&self) -> Timestamp {
        self.request.deadline
    }

    pub fn checkpoint(&self) -> Result<()> {
        self.control.check()?;
        self.cancellation.check()?;
        if self.clock.now() >= self.deadline() {
            return Err(ErrorCode::Expired.into());
        }
        Ok(())
    }
}

/// Job-scoped bounded output channel. Implementations validate chunk shape,
/// enforce monotonic cursors, quota and backpressure; never log raw output.
/// Success means the chunk was accepted by the local sink, not remote delivery.
pub trait OutputSink: Send + Sync {
    fn emit(&self, chunk: OutputChunk) -> BoxFuture<'_, ()>;
}

/// Typed module-specific input/output; no dynamic operation-string dispatch.
/// Integration must authorize, persist intent and recheck policy before effects.
/// Modules must enforce their own resource limits and containment.
pub trait Module: Send + Sync {
    type Input: Send;
    type Output: Send;

    fn execute<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        input: Self::Input,
        output: &'a dyn OutputSink,
    ) -> BoxFuture<'a, Self::Output>;
}

/// Stage-04 storage boundary. IntentRecorded is the only grant to start once.
/// Any replay/ambiguous record must be reconciled without repeating side effects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntentDecision {
    IntentRecorded,
    AlreadyRecorded,
    AlreadyCompleted(CompletionBody),
    UnknownOutcome,
}

/// A stored event/completion awaiting delivery. Request IDs remain unchanged
/// across retries and restarts; ack only after a correlated positive response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeliveryPayload {
    Event(JobEvent),
    Completion(Completion),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingDelivery {
    pub request_id: RequestId,
    pub payload: DeliveryPayload,
}

/// Local recovery record. Neither an expired lease nor an incomplete intent
/// is proof that execution did not occur.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRecord {
    pub job: LeasedJob,
    pub state: JobState,
}

pub const MAX_DELIVERY_BATCH: u16 = 32;

/// Store methods must be atomic, durable and lease-fenced; no in-memory
/// implementation is provided in stage 01. Mismatched identity/payload -> conflict.
pub trait JobStore: Send + Sync {
    fn record_intent(&self, job: LeasedJob) -> BoxFuture<'_, IntentDecision>;
    fn append_event(&self, event: JobEvent) -> BoxFuture<'_, ()>;
    fn record_completion(&self, completion: Completion) -> BoxFuture<'_, ()>;
    fn state(&self, job_id: JobId) -> BoxFuture<'_, Option<JobState>>;

    /// Return all incomplete local intents (at most MAX_BATCH in v0.1).
    /// Startup must reconcile or fail closed before accepting new work.
    fn recover_incomplete(&self) -> BoxFuture<'_, Vec<RecoveryRecord>>;

    /// Return oldest unacknowledged deliveries, in durable order.
    /// Reject zero or limits greater than MAX_DELIVERY_BATCH.
    fn pending_delivery(&self, limit: u16) -> BoxFuture<'_, Vec<PendingDelivery>>;

    /// Idempotent acknowledgment of a previously recorded delivery.
    fn acknowledge_delivery(&self, request_id: RequestId) -> BoxFuture<'_, ()>;
}

/// Process containment seam for terminal/browser adapters. An opaque handle is
/// local to the supervising implementation, not a wire-level PID.
/// Spec is owned by the local supervisor, not deserialized from untrusted
/// requests. Terminal/browser adapters own their I/O; concrete supervisor
/// spec/handle bindings are integrated by D00 after local contract tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainmentState {
    Running,
    Stopped,
    Unknown,
}

pub trait ProcessContainment: Send + Sync {
    type Handle: Send + Sync;
    type Spec: Send;

    fn start<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        spec: Self::Spec,
    ) -> BoxFuture<'a, Self::Handle>;

    fn state<'a>(&'a self, handle: &'a Self::Handle) -> BoxFuture<'a, ContainmentState>;

    /// Must attempt to stop the complete contained process tree, not just a PID.
    /// Stopped may be returned only after verifying descendants are gone.
    fn stop<'a>(&'a self, handle: &'a Self::Handle) -> BoxFuture<'a, ContainmentState>;
}
