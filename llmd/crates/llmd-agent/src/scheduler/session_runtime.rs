//! Session-aware routing over the frozen local ABI; no provider or runtime activation.
use super::{daemon::MonotonicTimer, Scheduler, StopControl, E};
use crate::{
    session::{
        Followup, OperationPermit, SessionAdmission, SessionBinding, SessionGrant,
        SessionObservation, SessionState,
    },
    v2::{Admission, AuthorizedIntent},
    BoxFuture,
};
use llmd_protocol::{v2 as w, AgentId, JobState, RequestId, Result};
use std::sync::{Arc, Mutex};
use w::Wire;

/// Trusted injection. The provider must serialize exact-scope actions against
/// independent stop, check authority at effect time, and start at most once.
pub trait SessionRoute: Send + Sync {
    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()>;
    fn launch<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()>;
    /// Called only after the durable ownership transfer, before publication.
    /// A real broker must acknowledge HANDOFF; no implicit success.
    fn durable_handoff<'a>(&'a self, _binding: &'a SessionBinding) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    /// Release the exact local route only after durable verified stop.
    fn release_stopped<'a>(
        &'a self,
        _binding: &'a SessionBinding,
        _store: &'a dyn crate::session::SessionStore,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(E::Unavailable.into()) })
    }

    fn action<'a>(
        &'a self,
        permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult>;
}

/// Trusted bounded observer. Reject duplicate IDs; use conservative local
/// monotonic start, never server_time or historical receipt lookup.
pub trait HeartbeatFeed: Send + Sync {
    fn accepted(
        &self,
        actor: &RequestId,
        receipt: &w::Receipt,
        started: &SessionObservation,
        finished: &SessionObservation,
    ) -> Result<()>;
}

#[derive(Clone)]
struct Watched {
    binding: SessionBinding,
    last: SessionObservation,
}

/// Independent local driver: run on a separate execution lane from the
/// scheduler. Synchronous environment/policy observations must be bounded.
/// The broker watchdog remains mandatory, including when this driver dies.
#[derive(Clone)]
pub struct SessionSupervisor<'a> {
    watched: Arc<Mutex<Option<Watched>>>,
    policy: &'a dyn crate::session::SessionPolicy,
    environment: &'a dyn crate::session::SessionEnvironment,
    watchdog: &'a dyn crate::session::SessionWatchdog,
    stop: StopControl,
}

impl SessionSupervisor<'_> {
    pub fn check(&self) -> Result<()> {
        let result = (|| {
            self.stop.control.check()?;
            self.stop.cancellation.check()?;
            let mut slot = self.watched.lock().map_err(|_| E::Unavailable)?;
            if let Some(watched) = slot.as_mut() {
                let now = self.environment.observe()?;
                watched.binding.check_observation(&watched.last, &now)?;
                self.policy.current(&watched.binding)?;
                watched.last = now;
            }
            Ok(())
        })();
        if result.is_err() {
            self.stop.disable();
        }
        result
    }

    /// A stop request is not a durable stop proof. The scheduler or restart
    /// recovery must record exact evidence through SessionStore.
    pub async fn request_stop(&self) -> Result<()> {
        self.stop.disable();
        let binding = self
            .watched
            .lock()
            .map_err(|_| E::Unavailable)?
            .as_ref()
            .map(|watched| watched.binding.clone());
        if let Some(binding) = binding {
            let evidence = self.watchdog.stop(&binding).await?;
            evidence.validate_for(&binding)?;
        }
        Ok(())
    }

    /// Caller must independently schedule this future; do not join it behind
    /// a potentially blocked provider/store/transport call on the same lane.
    pub async fn run(&self, timer: &dyn MonotonicTimer) -> Result<()> {
        let mut last = timer.now_ms();
        loop {
            if let Err(error) = self.check() {
                let _ = self.request_stop().await;
                return Err(error);
            }
            let Some(deadline) = last.checked_add(100) else {
                let _ = self.request_stop().await;
                return Err(E::Expired.into());
            };
            if let Err(error) = timer.sleep_until(deadline).await {
                let _ = self.request_stop().await;
                return Err(error);
            }
            last = timer.now_ms();
            if last < deadline {
                let _ = self.request_stop().await;
                return Err(E::UnknownOutcome.into());
            }
        }
    }

    fn watch(&self, binding: &SessionBinding) -> Result<()> {
        let now = self.environment.observe()?;
        binding.check_observation(&now, &now)?;
        let mut slot = self.watched.lock().map_err(|_| E::Unavailable)?;
        if slot.is_some() {
            return Err(E::Conflict.into());
        }
        *slot = Some(Watched {
            binding: binding.clone(),
            last: now,
        });
        Ok(())
    }

    fn clear(&self) -> Result<()> {
        *self.watched.lock().map_err(|_| E::Unavailable)? = None;
        Ok(())
    }
}

/// Dropping a tick with an injected session route disables admission. The
/// separate supervisor and broker watchdog own stop, not Drop/EOF.
pub(super) struct TickGuard(Option<StopControl>);

impl TickGuard {
    pub(super) fn new(stop: Option<StopControl>) -> Self {
        Self(stop)
    }

    pub(super) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TickGuard {
    fn drop(&mut self) {
        if let Some(stop) = &self.0 {
            stop.disable();
        }
    }
}

pub(super) struct SessionRuntime<'a> {
    admission: SessionAdmission<'a>,
    route: &'a dyn SessionRoute,
    supervisor: SessionSupervisor<'a>,
    grant: Option<SessionGrant<'a>>,
    recovered: bool,
    route_started: bool,
    heartbeat_feed: Option<&'a dyn HeartbeatFeed>,
}

impl<'a> SessionRuntime<'a> {
    pub(super) fn new(
        admission: SessionAdmission<'a>,
        route: &'a dyn SessionRoute,
        stop: StopControl,
    ) -> Self {
        let supervisor = SessionSupervisor {
            watched: Arc::new(Mutex::new(None)),
            policy: admission.policy,
            environment: admission.environment,
            watchdog: admission.watchdog,
            stop,
        };
        Self {
            admission,
            route,
            supervisor,
            grant: None,
            recovered: false,
            route_started: false,
            heartbeat_feed: None,
        }
    }

    pub(super) fn set_heartbeat_feed(&mut self, feed: &'a dyn HeartbeatFeed) {
        self.heartbeat_feed = Some(feed);
    }

    pub(super) fn heartbeat_sample(&self) -> Result<Option<SessionObservation>> {
        self.heartbeat_feed
            .map(|_| self.admission.environment.observe())
            .transpose()
    }

    pub(super) fn accept_heartbeat(
        &self,
        actor: &RequestId,
        request: &w::DeviceRequest<w::Mutation>,
        ack: &w::HeartbeatAck,
        sample: Option<SessionObservation>,
    ) -> Result<()> {
        let Some(feed) = self.heartbeat_feed else {
            return Ok(());
        };
        let started = sample.ok_or(E::Unavailable)?;
        let finished = self.admission.environment.observe()?;
        self.supervisor.stop.control.check()?;
        self.supervisor.stop.cancellation.check()?;
        // A new receipt cannot resurrect a live binding whose prior authority
        // expired while the RPC or durable acknowledgement was outstanding.
        self.supervisor.check()?;
        if !started.accepting
            || !matches!(&request.payload, w::Mutation::Heartbeat(h) if h.accepting)
            || !started.clock_certain
            || !finished.clock_certain
            || started.boot != finished.boot
            || started.broker != finished.broker
            || started
                .wall_ms
                .checked_add(w::HEARTBEAT_FRESH_MS)
                .is_none_or(|end| end > w::MAX_SAFE || finished.wall_ms >= end)
            || started
                .monotonic_ms
                .checked_add(w::HEARTBEAT_FRESH_MS)
                .is_none_or(|end| end > w::MAX_SAFE || finished.monotonic_ms >= end)
            || finished.wall_ms < started.wall_ms
            || !finished.accepting
            || !w::heartbeat_fresh(
                finished
                    .monotonic_ms
                    .checked_sub(started.monotonic_ms)
                    .ok_or(E::Expired)?,
                true,
            )
            || !ack.cancel_jobs.is_empty()
        {
            return Err(E::Unavailable.into());
        }
        let receipt = super::receipt_for(request, w::MutationReply::Heartbeat(ack.clone()));
        receipt.validate_original(request)?;
        feed.accepted(actor, &receipt, &started, &finished)
    }

    pub(super) fn supervisor(&self) -> SessionSupervisor<'a> {
        self.supervisor.clone()
    }

    pub(super) fn live(&self) -> bool {
        self.grant.is_some()
    }

    pub(super) fn capabilities(&self, kinds: &mut Vec<w::OperationKind>) {
        if self.live() {
            kinds.retain(|kind| *kind != w::OperationKind::Echo);
            kinds.extend([
                w::OperationKind::TerminalRead,
                w::OperationKind::TerminalWrite,
                w::OperationKind::TerminalResize,
                w::OperationKind::TerminalClose,
            ]);
        } else {
            kinds.push(w::OperationKind::TerminalOpen);
            if self.admission.policy.supports_live() {
                kinds.push(w::OperationKind::TerminalOpenLive);
            }
        }
    }

    /// Restart never recreates a grant. Recovery precedes the first claim;
    /// the durable claim barrier separately decides whether admission is safe.
    pub(super) async fn recover(&mut self, agent: &AgentId) -> Result<()> {
        if self.recovered {
            return Ok(());
        }
        for record in self.admission.store.recover(agent).await? {
            record.validate()?;
            if &record.binding.opening.request.agent_id != agent {
                return Err(E::Forbidden.into());
            }
            if record.state == SessionState::StoppedVerified {
                continue;
            }
            let binding = record.binding;
            let marked = self.admission.store.begin_stop(&binding).await;
            let stopped = self.admission.watchdog.recover_stop(&binding).await;
            if let Ok(evidence) = stopped {
                if marked.is_ok()
                    && evidence.validate_for(&binding).is_ok()
                    && self.admission.store.record_stop(evidence).await.is_ok()
                {
                    continue;
                }
            }
            let _ = self.admission.store.quarantine(&binding).await;
            return Err(E::UnknownOutcome.into());
        }
        self.recovered = true;
        Ok(())
    }

    pub(super) async fn cleanup(&mut self, agent: &AgentId) -> Result<()> {
        self.supervisor.stop.disable();
        if let Some(grant) = &mut self.grant {
            // ABI calls can already have committed verified stop.
            let binding = grant.binding();
            let verified = self
                .admission
                .store
                .lookup(binding)
                .await
                .is_ok_and(|record| {
                    record.binding == *binding
                        && record.validate().is_ok()
                        && record.state == SessionState::StoppedVerified
                });
            if !verified {
                grant.stop().await?;
            }
            if self.route_started {
                self.route
                    .release_stopped(grant.binding(), self.admission.store)
                    .await?;
                self.route_started = false;
            }
            self.supervisor.clear()?;
            self.grant = None;
        }
        // Reserve may commit before returning a grant.
        self.recovered = false;
        self.recover(agent).await
    }

    pub(super) async fn execute(
        &mut self,
        scheduler: &Scheduler<'_>,
        job: w::LeasedJob,
    ) -> Result<()> {
        self.supervisor.check()?;
        let binding = self.grant.as_ref().map(SessionGrant::binding);
        let terminal = route_allowed(binding, &scheduler.actor, &job)?;
        if !terminal {
            return scheduler.execute(job).await;
        }
        let admission = Admission {
            agent: &scheduler.agent,
            policy: scheduler.deps.policy,
            store: scheduler.deps.store,
            clock: scheduler.deps.clock,
            control: &scheduler.stop.control,
            cancellation: &scheduler.stop.cancellation,
        };
        let intent = match self.grant.as_mut() {
            Some(grant)
                if matches!(
                    grant.binding().lifetime,
                    crate::session::SessionLifetime::Live { .. }
                ) =>
            {
                let context = grant.live_followup(&scheduler.actor, &job).await?;
                admission.authorize_live_claim(context).await?
            }
            _ => {
                admission
                    .authorize_claim(scheduler.actor.clone(), job.clone())
                    .await?
            }
        };
        scheduler
            .deliver_once(scheduler.event(
                &job,
                1,
                w::EventBody::State(JobState::Running),
                intent.deadline(),
            )?)
            .await?;
        if matches!(
            &job.request.operation,
            w::Operation::TerminalOpen { .. } | w::Operation::TerminalOpenLive { .. }
        ) {
            self.open(scheduler, &intent).await
        } else {
            self.followup(scheduler, &intent).await
        }
    }

    async fn open(
        &mut self,
        scheduler: &Scheduler<'_>,
        intent: &AuthorizedIntent<'_>,
    ) -> Result<()> {
        let grant = self.admission.reserve(intent).await?;
        self.grant = Some(grant);
        let grant = self.grant.as_mut().ok_or(E::Conflict)?;
        self.supervisor.watch(grant.binding())?;
        intent.checkpoint()?;
        // Sticky before await: even a lost prepare reply may have a route slot.
        self.route_started = true;
        self.route.prepare(intent, grant.binding()).await?;
        grant.prepared(intent).await?;
        grant.begin_start(intent).await?;
        grant.check_start(intent).await?;
        self.supervisor.check()?;
        intent.checkpoint()?;
        self.route.launch(intent, grant.binding()).await?;
        let outcome = grant.binding().opened_result();
        let request = completion(
            scheduler,
            intent,
            outcome,
            grant.binding().lifetime.limit(intent.deadline()),
        )?;
        super::check_receipt_budget(&super::receipt_for(
            &request,
            w::MutationReply::Complete(w::Ack { accepted: true }),
        ))?;
        grant.handoff(intent, request.clone()).await?;
        self.route.durable_handoff(grant.binding()).await?;
        self.supervisor.check()?;
        intent.checkpoint()?;
        // Transfer already persisted the immutable envelope. Never call the
        // finite-job persist_mutation path or retry an attempted completion.
        send_open_once(scheduler, request).await?;
        self.supervisor.check()?;
        // Frozen ABI exposes receipt lookup via SessionReceiptSource only.
        // Even a direct ACK is reconciled through the exact historical lookup.
        grant.activate().await?;
        self.supervisor.check()
    }

    async fn followup(
        &mut self,
        scheduler: &Scheduler<'_>,
        intent: &AuthorizedIntent<'_>,
    ) -> Result<()> {
        let grant = self.grant.as_mut().ok_or(E::Forbidden)?;
        let bound = grant.binding().lifetime.limit(intent.deadline());
        let closing = matches!(
            &intent.job().request.operation,
            w::Operation::TerminalClose { .. }
        );
        let outcome = match grant.begin_operation(intent).await? {
            Followup::Unknown => return Err(E::UnknownOutcome.into()),
            Followup::Replay(outcome) => outcome,
            Followup::Fresh(mut permit) => {
                permit.checkpoint().await?;
                self.supervisor.check()?;
                if closing {
                    let session_id = permit.binding().session_id.clone();
                    permit.close().await?;
                    self.route
                        .release_stopped(grant.binding(), self.admission.store)
                        .await?;
                    self.route_started = false;
                    self.supervisor.clear()?;
                    w::OperationResult::TerminalClosed {
                        session_id,
                        state: w::StopState::StoppedVerified,
                    }
                } else {
                    let outcome = match self.route.action(&mut permit).await {
                        Ok(outcome) => outcome,
                        Err(_) => return permit.ambiguous().await,
                    };
                    if permit.checkpoint().await.is_err() {
                        return permit.ambiguous().await;
                    }
                    permit.finish(outcome.clone()).await?;
                    outcome
                }
            }
        };
        intent.checkpoint()?;
        if !closing {
            self.supervisor.check()?;
        }
        scheduler
            .deliver_once(completion(scheduler, intent, outcome, bound)?)
            .await?;
        intent.checkpoint()?;
        if closing {
            self.supervisor.clear()?;
            self.grant = None;
        } else {
            self.supervisor.check()?;
        }
        Ok(())
    }
}

impl Drop for SessionRuntime<'_> {
    fn drop(&mut self) {
        if self.grant.is_some() {
            self.supervisor.stop.disable();
        }
    }
}

fn route_allowed(
    binding: Option<&SessionBinding>,
    actor: &RequestId,
    job: &w::LeasedJob,
) -> Result<bool> {
    job.validate()?;
    match (binding, &job.request.operation) {
        (Some(_), w::Operation::Ping | w::Operation::SystemStatus) => Ok(false),
        (Some(binding), _) => {
            binding.check_followup(actor, job)?;
            Ok(true)
        }
        (None, w::Operation::TerminalOpen { .. } | w::Operation::TerminalOpenLive { .. }) => {
            Ok(true)
        }
        (
            None,
            w::Operation::TerminalRead { .. }
            | w::Operation::TerminalWrite { .. }
            | w::Operation::TerminalResize { .. }
            | w::Operation::TerminalClose { .. },
        ) => Err(E::Forbidden.into()),
        (None, _) => Ok(false),
    }
}

fn completion(
    scheduler: &Scheduler<'_>,
    intent: &AuthorizedIntent<'_>,
    outcome: w::OperationResult,
    session_bound: u64,
) -> Result<w::DeviceRequest<w::Mutation>> {
    intent.checkpoint()?;
    let job = intent.job();
    let completed = w::Completion {
        job_id: job.request.job_id.clone(),
        lease: job.lease.clone(),
        timestamp: scheduler.deps.clock.now(),
        body: w::CompletionBody::Succeeded(outcome),
    };
    completed.validate_for(job)?;
    scheduler.request(
        w::Mutation::Complete(completed),
        intent.deadline().min(session_bound),
    )
}

async fn send_open_once(
    scheduler: &Scheduler<'_>,
    request: w::DeviceRequest<w::Mutation>,
) -> Result<()> {
    scheduler.check_control()?;
    request.validate_at(scheduler.deps.clock.now())?;
    let w::Mutation::Complete(payload) = &request.payload else {
        return Err(E::Conflict.into());
    };
    super::check_receipt_budget(&super::receipt_for(
        &request,
        w::MutationReply::Complete(w::Ack { accepted: true }),
    ))?;
    if !scheduler
        .deps
        .store
        .begin_attempt(scheduler.actor.clone(), request.clone())
        .await?
    {
        return Err(E::UnknownOutcome.into());
    }
    scheduler.check_control()?;
    request.validate_at(scheduler.deps.clock.now())?;
    let typed = w::DeviceRequest {
        protocol_version: request.protocol_version,
        request_id: request.request_id,
        agent_id: request.agent_id,
        deadline: request.deadline,
        payload: payload.clone(),
    };
    // Only an actual transport failure after the attempt permits lookup.
    // Preflight, marker, malformed or negative response errors stop.
    let response = match scheduler.deps.transport.complete_v2(typed.clone()).await {
        Ok(response) => response,
        Err(error) if error.code == E::UnknownOutcome => return Ok(()),
        Err(error) => return Err(error),
    };
    response.validate_for(&typed)?;
    if !response.payload.accepted {
        return Err(E::Conflict.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
