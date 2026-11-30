//! Serialized v0.2 synthetic scheduler. All providers are trusted local DI.
//! No offline dispatch, shell, filesystem or production transport fallback.
use crate::{
    v2::{
        Admission, AuthorizedIntent, DurableStoreV2, LocalPolicyV2, ModuleV2, OutputSinkV2,
        TransportV2,
    },
    BoxFuture, Clock,
};
use llmd_protocol::v2 as w;
use llmd_protocol::{AgentId, ErrorCode as E, JobState, RequestId, Result, Stream};
use llmd_security::{Cancellation, Control};
use std::sync::Mutex;
use w::{DeviceRequest as Req, DeviceResponse as Resp, Wire};

const RPC_MS: u64 = 5_000;
const OUTPUT_CHUNKS: usize = 8;
const OUTPUT_BYTES: usize = 16_384;

/// Trusted generator: IDs must be unique across routes, restarts and actors.
/// Not supplied by a remote job. Persisting a mutation must reject collisions.
pub trait MutationIds: Send + Sync {
    fn next_id(&self) -> Result<RequestId>;
}

pub struct Dependencies<'a> {
    pub transport: &'a dyn TransportV2,
    pub store: &'a dyn DurableStoreV2,
    pub policy: &'a dyn LocalPolicyV2,
    pub clock: &'a dyn Clock,
    pub ids: &'a dyn MutationIds,
}

#[derive(Clone)]
pub struct StopControl {
    control: Control,
    cancellation: Cancellation,
}

impl StopControl {
    /// Irreversible for this scheduler instance. Does not attest to stop.
    pub fn disable(&self) {
        self.control.disable();
        self.cancellation.request();
    }

    pub fn stop_state(&self) -> w::StopState {
        if self.cancellation.is_requested() {
            w::StopState::StopRequested
        } else {
            w::StopState::Unknown
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tick {
    Idle,
    Completed,
}

/// One in-flight claim/job by exclusive mutable borrow. A dropped or failed
/// tick leaves this instance quarantined, including during an awaited RPC.
pub struct Scheduler<'a> {
    deps: Dependencies<'a>,
    agent: AgentId,
    actor: RequestId,
    stop: StopControl,
    quarantined: bool,
    last_contact: Option<u64>,
    stat_route: Option<&'a routing::FixedStatRoute<'a>>,
    sessions: Option<session_runtime::SessionRuntime<'a>>,
    fixed_hosted: bool,
}

impl<'a> Scheduler<'a> {
    pub fn new(deps: Dependencies<'a>, agent: AgentId, actor: RequestId, control: Control) -> Self {
        Self {
            deps,
            agent,
            actor,
            stop: StopControl {
                control,
                cancellation: Cancellation::default(),
            },
            quarantined: false,
            last_contact: None,
            stat_route: None,
            sessions: None,
            fixed_hosted: false,
        }
    }

    /// Explicit trusted local injection; never selected by a remote request.
    /// The finite stat route cannot carry an open process or session.
    pub fn with_fixed_stat(mut self, route: &'a routing::FixedStatRoute<'a>) -> Self {
        self.stat_route = Some(route);
        self
    }

    /// Explicit trusted session composition; no capability is enabled by default.
    pub fn with_sessions(
        mut self,
        admission: crate::session::SessionAdmission<'a>,
        route: &'a dyn session_runtime::SessionRoute,
    ) -> Self {
        self.sessions = Some(session_runtime::SessionRuntime::new(
            admission,
            route,
            self.stop.clone(),
        ));
        self
    }

    /// Trusted local composition for the fixed hosted acceptance profile only.
    /// Not selected by a job, transport response, or caller-supplied capability list.
    pub fn with_fixed_hosted_sessions(
        self,
        admission: crate::session::SessionAdmission<'a>,
        route: &'a dyn session_runtime::SessionRoute,
    ) -> Self {
        let mut scheduler = self.with_sessions(admission, route);
        scheduler.fixed_hosted = true;
        scheduler
    }

    /// Observe only freshly correlated and durably acknowledged heartbeats.
    pub fn with_session_heartbeat(mut self, feed: &'a dyn session_runtime::HeartbeatFeed) -> Self {
        if let Some(runtime) = &mut self.sessions {
            runtime.set_heartbeat_feed(feed);
        }
        self
    }

    /// Explicit cleanup after cancellation or a dropped tick.
    pub async fn shutdown_sessions(&mut self) -> Result<()> {
        if let Some(runtime) = &mut self.sessions {
            self.quarantined = true;
            self.last_contact = None;
            runtime.cleanup(&self.agent).await?;
        }
        Ok(())
    }

    pub fn session_supervisor(&self) -> Option<session_runtime::SessionSupervisor<'a>> {
        self.sessions.as_ref().map(|runtime| runtime.supervisor())
    }

    pub fn stop_control(&self) -> StopControl {
        self.stop.clone()
    }

    pub fn quarantined(&self) -> bool {
        self.quarantined
    }

    /// No fabricated scope or verified stop. Unknown link => unknown status.
    pub fn status(&self) -> w::OperatorStatus {
        let now = self.deps.clock.now();
        let fresh = self
            .last_contact
            .and_then(|at| now.checked_sub(at))
            .is_some_and(|age| age < 15_000);
        let link = if self.quarantined || !fresh || now > w::MAX_SAFE {
            w::Link::Unknown
        } else {
            w::Link::Connected
        };
        w::OperatorStatus {
            observed_at: self.last_contact.unwrap_or(now).min(w::MAX_SAFE),
            link,
            accepting: (link == w::Link::Connected).then(|| self.stop.control.accepting()),
            queued: 0,
            active_job: None,
            stop_state: if link == w::Link::Connected {
                self.stop.stop_state()
            } else {
                w::StopState::Unknown
            },
            stop_job: None,
        }
    }

    fn request<T: Wire>(&self, payload: T, bound: u64) -> Result<Req<T>> {
        let now = self.deps.clock.now();
        let request = Req {
            protocol_version: w::VERSION,
            request_id: self.deps.ids.next_id()?,
            agent_id: self.agent.clone(),
            deadline: now.saturating_add(RPC_MS).min(bound).min(w::MAX_SAFE),
            payload,
        };
        request.validate_at(now)?;
        Ok(request)
    }

    fn check_control(&self) -> Result<()> {
        self.stop.control.check()?;
        self.stop.cancellation.check()
    }

    /// The only mutation delivery path. A positive atomic attempt marker
    /// is required even for heartbeat. Never retry a marked mutation.
    async fn deliver_once(&self, request: Req<w::Mutation>) -> Result<w::MutationReply> {
        self.check_control()?;
        request.validate_at(self.deps.clock.now())?;
        if request.agent_id != self.agent {
            return Err(E::Forbidden.into());
        }
        if matches!(
            &request.payload,
            w::Mutation::Renew(_) | w::Mutation::Reconcile(_)
        ) {
            return Err(E::Forbidden.into());
        }
        w::encode(&request)?;
        if let Some(reply) = match &request.payload {
            w::Mutation::Events(_) => Some(w::MutationReply::Events(w::Ack { accepted: true })),
            w::Mutation::Complete(_) => Some(w::MutationReply::Complete(w::Ack { accepted: true })),
            _ => None,
        } {
            let receipt = receipt_for(&request, reply);
            check_receipt_budget(&receipt)?;
        }
        self.deps.store.persist_mutation(request.clone()).await?;
        self.check_control()?;
        request.validate_at(self.deps.clock.now())?;
        if !self
            .deps
            .store
            .begin_attempt(self.actor.clone(), request.clone())
            .await?
        {
            return Err(E::UnknownOutcome.into());
        }
        // A dropped future or a failure here leaves the attempted record
        // intact. Do not undo the marker or infer that the server saw nothing.
        self.check_control()?;
        request.validate_at(self.deps.clock.now())?;
        macro_rules! exchange {
            ($payload:expr, $method:ident, $variant:ident) => {{
                let typed = Req {
                    protocol_version: request.protocol_version,
                    request_id: request.request_id.clone(),
                    agent_id: request.agent_id.clone(),
                    deadline: request.deadline,
                    payload: $payload.clone(),
                };
                let response = self.deps.transport.$method(typed.clone()).await?;
                response.validate_for(&typed)?;
                w::MutationReply::$variant(response.payload)
            }};
        }
        let reply = match &request.payload {
            w::Mutation::Heartbeat(v) => exchange!(v, heartbeat_v2, Heartbeat),
            w::Mutation::Claim(v) => exchange!(v, claim_v2, Claim),
            w::Mutation::Events(v) => exchange!(v, events_v2, Events),
            w::Mutation::Complete(v) => exchange!(v, complete_v2, Complete),
            _ => return Err(E::Forbidden.into()),
        };
        request.validate_at(self.deps.clock.now())?;
        let receipt = receipt_for(&request, reply.clone());
        receipt.validate_original(&request)?;
        check_receipt_budget(&receipt)?;
        if let w::MutationReply::Claim(claimed) = &reply {
            // Shape/correlation alone is not a valid live lease. Check
            // every claimed job before creating a current-boot reservation.
            claimed.validate_for(&self.agent, self.deps.clock.now())?;
            self.deps
                .store
                .acknowledge_live_claim(self.actor.clone(), receipt)
                .await?;
        } else {
            self.deps.store.acknowledge_receipt(receipt).await?;
        }
        Ok(reply)
    }

    /// Caller drives bounded polling; no hidden background tasks. A fresh
    /// instance may proceed only after the durable recovery barrier clears.
    pub async fn tick(&mut self) -> Result<Tick> {
        if self.quarantined {
            return Err(E::UnknownOutcome.into());
        }
        if let Err(error) = self.check_control() {
            self.shutdown_sessions().await?;
            return Err(error);
        }
        self.quarantined = true;
        self.last_contact = None;
        let started = self.deps.clock.now();
        let mut guard =
            session_runtime::TickGuard::new(self.sessions.as_ref().map(|_| self.stop.clone()));
        let result = self.tick_inner().await;
        if result.is_err() {
            if let Some(runtime) = &mut self.sessions {
                runtime.cleanup(&self.agent).await?;
            }
        } else {
            guard.disarm();
        }
        if result.is_ok() {
            self.quarantined = false;
            self.last_contact = Some(started);
        }
        result
    }

    async fn check_claim_ready(&self) -> Result<()> {
        if !self
            .deps
            .store
            .claim_ready(self.actor.clone(), self.agent.clone())
            .await?
        {
            return Err(E::Unavailable.into());
        }
        self.check_control()
    }

    async fn tick_inner(&mut self) -> Result<Tick> {
        if let Some(runtime) = &mut self.sessions {
            runtime.recover(&self.agent).await?;
            runtime.supervisor().check()?;
        }
        self.check_claim_ready().await?;
        self.check_control()?;
        let started = self.deps.clock.now();
        let mut capabilities = vec![
            w::OperationKind::Ping,
            w::OperationKind::Echo,
            w::OperationKind::SystemStatus,
        ];
        if let Some(runtime) = &self.sessions {
            runtime.capabilities(&mut capabilities);
        }
        if self.stat_route.is_some()
            && !self.sessions.as_ref().is_some_and(|runtime| runtime.live())
        {
            capabilities.push(w::OperationKind::FilesStat);
        }
        if self.fixed_hosted {
            // Fixed-real-v1 accepts only this subset of the existing wire ABI.
            // Preserve grant-dependent Open versus followup selection above.
            capabilities.retain(|kind| {
                matches!(
                    kind,
                    w::OperationKind::Ping
                        | w::OperationKind::SystemStatus
                        | w::OperationKind::TerminalOpen
                        | w::OperationKind::TerminalRead
                        | w::OperationKind::TerminalWrite
                        | w::OperationKind::TerminalResize
                        | w::OperationKind::TerminalClose
                )
            });
        }
        let heartbeat = self.request(
            w::Mutation::Heartbeat(w::Heartbeat {
                capabilities,
                accepting: true,
            }),
            w::MAX_SAFE,
        )?;
        let sample = self
            .sessions
            .as_ref()
            .map(|runtime| runtime.heartbeat_sample())
            .transpose()?
            .flatten();
        let w::MutationReply::Heartbeat(ack) = self.deliver_once(heartbeat.clone()).await? else {
            return Err(E::Conflict.into());
        };
        if !ack.cancel_jobs.is_empty() {
            return Err(E::Cancelled.into());
        }
        if let Some(runtime) = &self.sessions {
            runtime.accept_heartbeat(&self.actor, &heartbeat, &ack, sample)?;
        }
        self.check_claim_ready().await?;
        let elapsed = self
            .deps
            .clock
            .now()
            .checked_sub(started)
            .ok_or(E::Expired)?;
        if !w::heartbeat_fresh(elapsed, true) {
            return Err(E::Expired.into());
        }
        let claim = self.request(
            w::Mutation::Claim(w::Claim { limit: 1 }),
            started.saturating_add(w::HEARTBEAT_FRESH_MS),
        )?;
        let w::MutationReply::Claim(claimed) = self.deliver_once(claim).await? else {
            return Err(E::Conflict.into());
        };
        claimed.validate_for(&self.agent, self.deps.clock.now())?;
        let Some(job) = claimed.jobs.into_iter().next() else {
            return Ok(Tick::Idle);
        };
        // A claimed job is not authority to leave the fixed hosted route.
        if self.fixed_hosted
            && !matches!(
                &job.request.operation,
                w::Operation::TerminalOpen { .. }
                    | w::Operation::TerminalRead { .. }
                    | w::Operation::TerminalWrite { .. }
                    | w::Operation::TerminalResize { .. }
                    | w::Operation::TerminalClose { .. }
            )
        {
            return Err(E::Forbidden.into());
        }
        if let Some(runtime) = &mut self.sessions {
            // Retain unique grant in self even when the tick future is dropped.
            let view = Scheduler {
                deps: Dependencies {
                    transport: self.deps.transport,
                    store: self.deps.store,
                    policy: self.deps.policy,
                    clock: self.deps.clock,
                    ids: self.deps.ids,
                },
                agent: self.agent.clone(),
                actor: self.actor.clone(),
                stop: self.stop.clone(),
                quarantined: self.quarantined,
                last_contact: self.last_contact,
                stat_route: self.stat_route,
                sessions: None,
                fixed_hosted: self.fixed_hosted,
            };
            runtime.execute(&view, job).await?;
        } else {
            self.execute(job).await?;
        }
        Ok(Tick::Completed)
    }

    async fn execute(&self, job: w::LeasedJob) -> Result<()> {
        // Reject unconfigured operations before consuming the live reservation.
        let input = match SyntheticInput::try_from(&job.request.operation) {
            Ok(input) => Some(input),
            Err(e) => {
                if !self
                    .stat_route
                    .is_some_and(|route| route.matches(&job.request.operation))
                {
                    return Err(e);
                }
                None
            }
        };
        let admission = Admission {
            agent: &self.agent,
            policy: self.deps.policy,
            store: self.deps.store,
            clock: self.deps.clock,
            control: &self.stop.control,
            cancellation: &self.stop.cancellation,
        };
        let intent = admission
            .authorize_claim(self.actor.clone(), job.clone())
            .await?;
        let running = self.event(
            &job,
            1,
            w::EventBody::State(JobState::Running),
            intent.deadline(),
        )?;
        self.deliver_once(running).await?;
        let sink = JobOutput::new(&intent);
        intent.checkpoint()?;
        let result = match input {
            Some(input) => SyntheticRouter.execute(&intent, input, &sink).await?,
            None => {
                self.stat_route
                    .ok_or(E::Forbidden)?
                    .execute(&intent, &sink)
                    .await?
            }
        };
        intent.checkpoint()?;
        result.validate_for(&job.request.operation)?;
        let chunks = sink.take()?;
        for (i, chunk) in chunks.into_iter().enumerate() {
            intent.checkpoint()?;
            let event = self.event(
                &job,
                i as u64 + 2,
                w::EventBody::Output(chunk),
                intent.deadline(),
            )?;
            self.deliver_once(event).await?;
        }
        intent.checkpoint()?;
        let completion = w::Completion {
            job_id: job.request.job_id.clone(),
            lease: job.lease.clone(),
            timestamp: self.deps.clock.now(),
            body: w::CompletionBody::Succeeded(result),
        };
        completion.validate_for(&job)?;
        let request = self.request(w::Mutation::Complete(completion), intent.deadline())?;
        self.deliver_once(request).await?;
        Ok(())
    }

    fn event(
        &self,
        job: &w::LeasedJob,
        seq: u64,
        body: w::EventBody,
        deadline: u64,
    ) -> Result<Req<w::Mutation>> {
        self.request(
            w::Mutation::Events(w::JobEvent {
                job_id: job.request.job_id.clone(),
                lease: job.lease.clone(),
                seq,
                timestamp: self.deps.clock.now(),
                body,
            }),
            deadline,
        )
    }
}

fn receipt_for(request: &Req<w::Mutation>, reply: w::MutationReply) -> w::Receipt {
    w::Receipt {
        original: request.clone(),
        reply: Resp {
            protocol_version: request.protocol_version,
            request_id: request.request_id.clone(),
            agent_id: request.agent_id.clone(),
            payload: reply,
        },
    }
}

fn check_receipt_budget(receipt: &w::Receipt) -> Result<()> {
    w::encode(&Resp {
        protocol_version: w::VERSION,
        request_id: RequestId::new("x".repeat(64))?,
        agent_id: receipt.original.agent_id.clone(),
        payload: w::ReceiptLookup::Found(Box::new(receipt.clone())),
    })?;
    Ok(())
}

enum SyntheticInput {
    Ping,
    Echo(String),
    Status,
}

impl TryFrom<&w::Operation> for SyntheticInput {
    type Error = llmd_protocol::ProtocolError;

    fn try_from(op: &w::Operation) -> Result<Self> {
        op.validate()?;
        match op {
            w::Operation::Ping => Ok(Self::Ping),
            w::Operation::Echo { text } => Ok(Self::Echo(text.clone())),
            w::Operation::SystemStatus => Ok(Self::Status),
            _ => Err(E::Forbidden.into()),
        }
    }
}

struct SyntheticRouter;

impl ModuleV2 for SyntheticRouter {
    type Input = SyntheticInput;
    type Output = w::OperationResult;

    fn execute<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        input: Self::Input,
        _: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, Self::Output> {
        Box::pin(async move {
            intent.checkpoint()?;
            let result = match input {
                SyntheticInput::Ping => w::OperationResult::Pong,
                SyntheticInput::Echo(text) => w::OperationResult::Echo { text },
                SyntheticInput::Status => w::OperationResult::SystemStatus {
                    accepting: true,
                    active_job_limit: 1,
                },
            };
            result.validate_for(&intent.job().request.operation)?;
            Ok(result)
        })
    }
}

#[derive(Default)]
struct OutputQueue {
    chunks: Vec<w::OutputChunk>,
    bytes: usize,
    last: [u64; 2],
}

/// A bounded, job-local queue. Receipt-sized delivery occurs before completion.
/// Only synthetic modules use it here; no live process output is admitted.
struct JobOutput<'a> {
    intent: &'a AuthorizedIntent<'a>,
    queue: Mutex<OutputQueue>,
}

impl<'a> JobOutput<'a> {
    fn new(intent: &'a AuthorizedIntent<'a>) -> Self {
        Self {
            intent,
            queue: Mutex::new(OutputQueue::default()),
        }
    }

    fn take(&self) -> Result<Vec<w::OutputChunk>> {
        let mut queue = self.queue.lock().map_err(|_| E::Unavailable)?;
        Ok(std::mem::take(&mut queue.chunks))
    }
}

impl OutputSinkV2 for JobOutput<'_> {
    fn emit(&self, chunk: w::OutputChunk) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.intent.checkpoint()?;
            chunk.validate()?;
            let mut queue = self.queue.lock().map_err(|_| E::Unavailable)?;
            let index = match chunk.stream {
                Stream::Stdout => 0,
                Stream::Stderr => 1,
            };
            if chunk.seq <= queue.last[index] {
                return Err(E::Conflict.into());
            }
            if queue.chunks.len() >= OUTPUT_CHUNKS || chunk.text.len() > OUTPUT_BYTES - queue.bytes
            {
                return Err(E::QuotaExceeded.into());
            }
            queue.last[index] = chunk.seq;
            queue.bytes += chunk.text.len();
            queue.chunks.push(chunk);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;

pub mod daemon;
pub mod routing;
pub mod session_runtime;
