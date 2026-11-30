use super::*;
use crate::v2::{IntentDecisionV2, PolicyGrant, RecoveryRecordV2};
use llmd_protocol::{JobId, LeaseId};
use std::{
    future::Future,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::{Context, Poll, Waker},
};

fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly pending"),
    }
}

#[derive(Default)]
struct Fixture {
    now: AtomicU64,
    ids: AtomicU64,
    receipt_cap: AtomicU64,
    denied: AtomicBool,
    lost: AtomicBool,
    unavailable: AtomicBool,
    replay: AtomicBool,
    revoke_on_running: AtomicBool,
    expire_on_running: AtomicBool,
    lose_completion: AtomicBool,
    pend_heartbeat: AtomicBool,
    block_after_heartbeat: AtomicBool,
    refuse_mark: AtomicBool,
    fail_mark: AtomicBool,
    pause_before_mark: AtomicBool,
    pause_after_mark: AtomicBool,
    expire_after_mark: AtomicBool,
    fail_live_ack: AtomicBool,
    pause_after_live_ack: AtomicBool,
    bad_claim_correlation: AtomicBool,
    calls: Mutex<Vec<&'static str>>,
    heartbeat_wire: Mutex<Vec<Vec<u8>>>,
    state: Mutex<StoreState>,
    job: Mutex<Option<w::LeasedJob>>,
}

#[derive(Default)]
struct StoreState {
    pending: Vec<Req<w::Mutation>>,
    attempted: bool,
    sent: bool,
    receipts: Vec<w::Receipt>,
    live: Option<(RequestId, w::LeasedJob)>,
    active: Option<(RequestId, w::LeasedJob)>,
    orphan: bool,
}

fn actor() -> RequestId {
    RequestId::new("trusted-actor").unwrap()
}

fn agent() -> AgentId {
    AgentId::new("agent").unwrap()
}

impl StoreState {
    fn ready(&self) -> bool {
        self.pending.is_empty() && self.live.is_none() && self.active.is_none() && !self.orphan
    }

    fn ack(&mut self, receipt: &w::Receipt) -> Result<()> {
        if !self.attempted || self.pending.first() != Some(&receipt.original) {
            return Err(E::Conflict.into());
        }
        receipt.validate_original(&self.pending[0])?;
        self.receipts.push(receipt.clone());
        self.pending.clear();
        self.attempted = false;
        self.sent = false;
        Ok(())
    }
}

impl Fixture {
    fn log(&self, value: &'static str) {
        self.calls.lock().unwrap().push(value);
    }

    fn pending(&self) -> Vec<Req<w::Mutation>> {
        self.state.lock().unwrap().pending.clone()
    }

    // Every mock transport entry asserts the exact envelope has been marked,
    // and no other send has consumed that marker.
    fn observe_send<T: Wire>(&self, r: &Req<T>, payload: w::Mutation) {
        let mut state = self.state.lock().unwrap();
        let exact = Req {
            protocol_version: r.protocol_version,
            request_id: r.request_id.clone(),
            agent_id: r.agent_id.clone(),
            deadline: r.deadline,
            payload,
        };
        assert_eq!(state.pending.as_slice(), &[exact]);
        assert!(state.attempted);
        assert!(!state.sent);
        state.sent = true;
    }

    fn reply<T: Wire, U: Wire>(&self, r: Req<T>, payload: U) -> Result<Resp<U>> {
        if self.lost.load(Ordering::SeqCst) {
            return Err(E::UnknownOutcome.into());
        }
        Ok(Resp {
            protocol_version: w::VERSION,
            request_id: r.request_id,
            agent_id: r.agent_id,
            payload,
        })
    }

    fn scheduler(&self) -> Scheduler<'_> {
        Scheduler::new(
            Dependencies {
                transport: self,
                store: self,
                policy: self,
                clock: self,
                ids: self,
            },
            AgentId::new("agent").unwrap(),
            RequestId::new("trusted-actor").unwrap(),
            Control::enabled_for_offline(),
        )
    }
}

fn job(operation: w::Operation) -> w::LeasedJob {
    w::LeasedJob {
        request: w::Request {
            protocol_version: w::VERSION,
            request_id: RequestId::new("remote-request").unwrap(),
            agent_id: AgentId::new("agent").unwrap(),
            job_id: JobId::new("job").unwrap(),
            deadline: 10_000,
            operation,
        },
        lease: w::Lease {
            lease_id: LeaseId::new("lease").unwrap(),
            fencing_token: 1,
            expires_at: 9_000,
        },
    }
}

impl Clock for Fixture {
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

impl MutationIds for Fixture {
    fn next_id(&self) -> Result<RequestId> {
        RequestId::new(format!("local-{}", self.ids.fetch_add(1, Ordering::SeqCst)))
    }
}

impl LocalPolicyV2 for Fixture {
    fn authorize(&self, actor: &RequestId, job: &w::LeasedJob) -> Result<PolicyGrant> {
        self.log("policy");
        assert_eq!(actor.as_str(), "trusted-actor");
        if self.denied.load(Ordering::SeqCst) {
            return Err(E::Forbidden.into());
        }
        Ok(PolicyGrant {
            actor: actor.clone(),
            job: job.clone(),
            expires_at: 8_000,
        })
    }
}

impl DurableStoreV2 for Fixture {
    fn recovery_ready(&self, a: &AgentId) -> BoxFuture<'_, bool> {
        let valid = *a == agent();
        Box::pin(async move {
            self.log("global-ready");
            Ok(valid
                && !self.unavailable.load(Ordering::SeqCst)
                && self.state.lock().unwrap().ready())
        })
    }

    fn claim_ready(&self, owner: RequestId, device: AgentId) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.log("claim-ready");
            Ok(owner == actor()
                && device == agent()
                && !self.unavailable.load(Ordering::SeqCst)
                && self.state.lock().unwrap().ready())
        })
    }

    fn begin_attempt(&self, owner: RequestId, r: Req<w::Mutation>) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.log("begin");
            if self.pause_before_mark.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.fail_mark.load(Ordering::SeqCst) {
                return Err(E::Unavailable.into());
            }
            {
                let mut state = self.state.lock().unwrap();
                if owner != actor() || state.pending.first() != Some(&r) {
                    return Err(E::Conflict.into());
                }
                if state.attempted || self.refuse_mark.load(Ordering::SeqCst) {
                    return Ok(false);
                }
                state.attempted = true;
            }
            self.log("marked");
            if self.expire_after_mark.load(Ordering::SeqCst) {
                self.now.store(r.deadline, Ordering::SeqCst);
            }
            std::future::poll_fn(|_| {
                if self.pause_after_mark.load(Ordering::SeqCst) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            Ok(true)
        })
    }

    fn acknowledge_live_claim(&self, owner: RequestId, receipt: w::Receipt) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.log("live-ack");
            if self.fail_live_ack.load(Ordering::SeqCst) {
                return Err(E::Unavailable.into());
            }
            let w::MutationReply::Claim(claimed) = &receipt.reply.payload else {
                return Err(E::Conflict.into());
            };
            claimed.validate_for(&agent(), self.now())?;
            receipt.original.validate_at(self.now())?;
            {
                let mut state = self.state.lock().unwrap();
                if owner != actor() || !state.sent || state.live.is_some() || state.orphan {
                    return Err(E::Conflict.into());
                }
                state.ack(&receipt)?;
                state.live = claimed.jobs.first().map(|job| (owner, job.clone()));
            }
            if self.pause_after_live_ack.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            Ok(())
        })
    }

    fn recovery_ready_for(&self, owner: RequestId, job: w::LeasedJob) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.log("claim-recovery");
            let state = self.state.lock().unwrap();
            Ok(!self.unavailable.load(Ordering::SeqCst)
                && state.live.as_ref() == Some(&(owner, job))
                && state.active.is_none()
                && state.pending.is_empty()
                && !state.orphan)
        })
    }

    fn record_intent(
        &self,
        owner: RequestId,
        job: w::LeasedJob,
    ) -> BoxFuture<'_, IntentDecisionV2> {
        Box::pin(async move {
            self.log("intent");
            let mut state = self.state.lock().unwrap();
            if self.replay.load(Ordering::SeqCst) {
                return Ok(IntentDecisionV2::Replay);
            }
            if state.live.as_ref() != Some(&(owner.clone(), job.clone()))
                || state.active.is_some()
                || !state.pending.is_empty()
                || state.orphan
            {
                return Err(E::Conflict.into());
            }
            job.request.validate_at(self.now())?;
            job.lease.validate_at(self.now())?;
            state.active = state.live.take();
            Ok(IntentDecisionV2::Recorded)
        })
    }

    fn persist_mutation(&self, r: Req<w::Mutation>) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.log("persist");
            let mut state = self.state.lock().unwrap();
            let cap = self.receipt_cap.load(Ordering::SeqCst);
            if cap != 0 && state.receipts.len() as u64 >= cap {
                return Err(E::QuotaExceeded.into());
            }
            if !state.pending.is_empty()
                || state
                    .receipts
                    .iter()
                    .any(|v| v.original.request_id == r.request_id)
            {
                return Err(E::Conflict.into());
            }
            state.pending.push(r);
            Ok(())
        })
    }

    fn record_scope(&self, _: w::ScopeIdentity) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(E::Forbidden.into()) })
    }

    fn pending_mutations(&self, _: u16) -> BoxFuture<'_, Vec<Req<w::Mutation>>> {
        Box::pin(async { Ok(self.pending()) })
    }

    fn acknowledge_receipt(&self, receipt: w::Receipt) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.log("ack");
            let mut state = self.state.lock().unwrap();
            if state.receipts.contains(&receipt) {
                return Ok(());
            }
            state.ack(&receipt)?;
            match &receipt.reply.payload {
                w::MutationReply::Heartbeat(_) => {
                    if self.block_after_heartbeat.load(Ordering::SeqCst) {
                        state.orphan = true;
                    }
                }
                w::MutationReply::Claim(claimed) if !claimed.jobs.is_empty() => {
                    // Historical receipt, not live authorization.
                    state.orphan = true;
                }
                w::MutationReply::Complete(_) => state.active = None,
                _ => {}
            }
            Ok(())
        })
    }

    fn commit_renewal(&self, _: Req<w::Renew>, _: Resp<w::RenewGrant>) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(E::Forbidden.into()) })
    }

    fn recover_incomplete(&self, _: AgentId) -> BoxFuture<'_, Vec<RecoveryRecordV2>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

impl TransportV2 for Fixture {
    fn heartbeat_v2(&self, r: Req<w::Heartbeat>) -> BoxFuture<'_, Resp<w::HeartbeatAck>> {
        Box::pin(async move {
            self.observe_send(&r, w::Mutation::Heartbeat(r.payload.clone()));
            self.log("heartbeat");
            self.heartbeat_wire.lock().unwrap().push(w::encode(&r)?);
            if self.pend_heartbeat.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.reply(
                r,
                w::HeartbeatAck {
                    server_time: self.now(),
                    cancel_jobs: Vec::new(),
                },
            )
        })
    }

    fn claim_v2(&self, r: Req<w::Claim>) -> BoxFuture<'_, Resp<w::Claimed>> {
        Box::pin(async move {
            self.observe_send(&r, w::Mutation::Claim(r.payload.clone()));
            self.log("claim");
            let mut response = self.reply(
                r,
                w::Claimed {
                    jobs: self.job.lock().unwrap().take().into_iter().collect(),
                },
            )?;
            if self.bad_claim_correlation.load(Ordering::SeqCst) {
                response.request_id = RequestId::new("wrong").unwrap();
            }
            Ok(response)
        })
    }

    fn events_v2(&self, r: Req<w::JobEvent>) -> BoxFuture<'_, Resp<w::Ack>> {
        Box::pin(async move {
            self.observe_send(&r, w::Mutation::Events(r.payload.clone()));
            self.log("event");
            assert_eq!(r.payload.body, w::EventBody::State(JobState::Running));
            if self.revoke_on_running.load(Ordering::SeqCst) {
                self.denied.store(true, Ordering::SeqCst);
            }
            if self.expire_on_running.load(Ordering::SeqCst) {
                self.now.store(8_000, Ordering::SeqCst);
            }
            self.reply(r, w::Ack { accepted: true })
        })
    }

    fn complete_v2(&self, r: Req<w::Completion>) -> BoxFuture<'_, Resp<w::Ack>> {
        Box::pin(async move {
            self.observe_send(&r, w::Mutation::Complete(r.payload.clone()));
            self.log("complete");
            if self.lose_completion.load(Ordering::SeqCst) {
                return Err(E::UnknownOutcome.into());
            }
            self.reply(r, w::Ack { accepted: true })
        })
    }

    fn renew_v2(&self, _: Req<w::Renew>) -> BoxFuture<'_, Resp<w::RenewGrant>> {
        Box::pin(async { Err(E::Forbidden.into()) })
    }

    fn receipt_v2(&self, _: Req<w::ReceiptQuery>) -> BoxFuture<'_, Resp<w::ReceiptLookup>> {
        Box::pin(async { Err(E::Forbidden.into()) })
    }

    fn reconcile_v2(&self, _: Req<w::Reconcile>) -> BoxFuture<'_, Resp<w::ReconcileAck>> {
        Box::pin(async { Err(E::Forbidden.into()) })
    }
}

#[test]
fn synthetic_job_order_and_idle() {
    for operation in [
        w::Operation::Ping,
        w::Operation::Echo {
            text: "exact echo".into(),
        },
        w::Operation::SystemStatus,
    ] {
        let f = Fixture::default();
        *f.job.lock().unwrap() = Some(job(operation));
        let mut s = f.scheduler();
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        let calls = f.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            [
                "claim-ready",
                "persist",
                "begin",
                "marked",
                "heartbeat",
                "ack",
                "claim-ready",
                "persist",
                "begin",
                "marked",
                "claim",
                "live-ack",
                "claim-recovery",
                "policy",
                "intent",
                "policy",
                "persist",
                "begin",
                "marked",
                "event",
                "ack",
                "policy",
                "policy",
                "policy",
                "policy",
                "persist",
                "begin",
                "marked",
                "complete",
                "ack",
            ]
        );
        assert!(f.pending().is_empty());
        assert!(f.state.lock().unwrap().ready());
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        s.status().validate().unwrap();
    }
}

#[test]
fn lost_reply_quarantines_and_preserves_original() {
    let f = Fixture::default();
    f.lost.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap_err().code, E::UnknownOutcome);
    let original = f.pending();
    assert_eq!(original.len(), 1);
    f.lost.store(false, Ordering::SeqCst);
    assert!(run(s.tick()).is_err());
    assert_eq!(f.pending(), original);
    assert!(s.quarantined());
    assert_eq!(s.status().link, w::Link::Unknown);
    let mut restarted = f.scheduler();
    assert_eq!(run(restarted.tick()).unwrap_err().code, E::Unavailable);
}

#[test]
fn deny_replay_expiry_and_unsupported_never_dispatch() {
    for case in 0..4 {
        let f = Fixture::default();
        let mut j = job(w::Operation::Ping);
        match case {
            0 => f.denied.store(true, Ordering::SeqCst),
            1 => f.replay.store(true, Ordering::SeqCst),
            2 => j.lease.expires_at = 0,
            _ => {
                j.request.operation = w::Operation::FilesStat {
                    root: RequestId::new("root").unwrap(),
                    path: "fixture".into(),
                };
            }
        }
        *f.job.lock().unwrap() = Some(j);
        let mut s = f.scheduler();
        assert!(run(s.tick()).is_err());
        assert!(s.quarantined());
        let calls = f.calls.lock().unwrap();
        assert!(!calls.contains(&"event"));
        assert!(!calls.contains(&"complete"));
    }
}

#[test]
fn recovery_and_local_disable_fail_closed() {
    let f = Fixture::default();
    f.unavailable.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap_err().code, E::Unavailable);
    assert_eq!(*f.calls.lock().unwrap(), ["claim-ready"]);
    let mut other = f.scheduler();
    let control = other.stop_control();
    control.disable();
    assert_eq!(control.stop_state(), w::StopState::StopRequested);
    assert!(run(other.tick()).is_err());
    assert_eq!(*f.calls.lock().unwrap(), ["claim-ready"]);
}

#[test]
fn bounded_output_and_stream_order() {
    let f = Fixture::default();
    let agent = AgentId::new("agent").unwrap();
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let admission = Admission {
        agent: &agent,
        policy: &f,
        store: &f,
        clock: &f,
        control: &control,
        cancellation: &cancellation,
    };
    let j = job(w::Operation::Ping);
    f.state.lock().unwrap().live = Some((actor(), j.clone()));
    let intent = run(admission.authorize_claim(actor(), j)).unwrap();
    let sink = JobOutput::new(&intent);
    let chunk = |seq| w::OutputChunk {
        seq,
        stream: Stream::Stdout,
        text: "x".repeat(2048),
        truncated: false,
    };
    run(sink.emit(chunk(1))).unwrap();
    assert_eq!(run(sink.emit(chunk(1))).unwrap_err().code, E::Conflict);
    for seq in 2..=8 {
        run(sink.emit(chunk(seq))).unwrap();
    }
    assert_eq!(run(sink.emit(chunk(9))).unwrap_err().code, E::QuotaExceeded);
    cancellation.request();
    assert_eq!(run(sink.emit(chunk(10))).unwrap_err().code, E::Cancelled);
    assert_eq!(sink.take().unwrap().len(), 8);
}

#[test]
fn revoke_after_intent_and_expiry_block_completion() {
    for expired in [false, true] {
        let f = Fixture::default();
        *f.job.lock().unwrap() = Some(job(w::Operation::Ping));
        f.revoke_on_running.store(!expired, Ordering::SeqCst);
        f.expire_on_running.store(expired, Ordering::SeqCst);
        let mut s = f.scheduler();
        assert!(run(s.tick()).is_err());
        let calls = f.calls.lock().unwrap();
        assert!(calls.contains(&"intent"));
        assert!(calls.contains(&"event"));
        assert!(!calls.contains(&"complete"));
        assert!(s.quarantined());
    }
}

#[test]
fn lost_completion_keeps_exact_mutation_and_never_reexecutes() {
    let f = Fixture::default();
    *f.job.lock().unwrap() = Some(job(w::Operation::Ping));
    f.lose_completion.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap_err().code, E::UnknownOutcome);
    let original = f.pending();
    assert_eq!(original.len(), 1);
    assert!(matches!(original[0].payload, w::Mutation::Complete(_)));
    let calls = f.calls.lock().unwrap().clone();
    assert!(run(s.tick()).is_err());
    assert_eq!(*f.calls.lock().unwrap(), calls);
    assert_eq!(f.pending(), original);
}

#[test]
fn dropped_tick_and_stale_status_are_unknown() {
    let f = Fixture::default();
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
    assert_eq!(s.status().link, w::Link::Connected);
    f.now.store(14_999, Ordering::SeqCst);
    assert!(s.status().fresh(f.now()));
    f.now.store(15_000, Ordering::SeqCst);
    assert_eq!(s.status().link, w::Link::Unknown);
    assert_eq!(s.status().accepting, None);
    f.pend_heartbeat.store(true, Ordering::SeqCst);
    let stop = s.stop_control();
    {
        let mut tick = Box::pin(s.tick());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(tick.as_mut().poll(&mut cx).is_pending());
        stop.disable();
        // Dropping the future does not cancel a remote mutation atomically.
    }
    assert!(s.quarantined());
    assert_eq!(s.status().stop_state, w::StopState::Unknown);
    assert_eq!(f.pending().len(), 1);
}

#[test]
fn negative_or_failed_marker_never_sends() {
    for fail in [false, true] {
        let f = Fixture::default();
        f.refuse_mark.store(!fail, Ordering::SeqCst);
        f.fail_mark.store(fail, Ordering::SeqCst);
        let mut s = f.scheduler();
        assert_eq!(
            run(s.tick()).unwrap_err().code,
            if fail {
                E::Unavailable
            } else {
                E::UnknownOutcome
            }
        );
        assert_eq!(
            *f.calls.lock().unwrap(),
            ["claim-ready", "persist", "begin"]
        );
        assert_eq!(f.pending().len(), 1);
        assert!(s.quarantined());
        assert!(run(s.tick()).is_err());
        let mut restarted = f.scheduler();
        assert_eq!(run(restarted.tick()).unwrap_err().code, E::Unavailable);
    }
}

#[test]
fn drop_before_and_after_mark_never_resends() {
    for after in [false, true] {
        let f = Fixture::default();
        f.pause_before_mark.store(!after, Ordering::SeqCst);
        f.pause_after_mark.store(after, Ordering::SeqCst);
        let mut s = f.scheduler();
        {
            let mut tick = Box::pin(s.tick());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(tick.as_mut().poll(&mut cx).is_pending());
            let mut concurrent = f.scheduler();
            assert_eq!(run(concurrent.tick()).unwrap_err().code, E::Unavailable);
        }
        assert!(s.quarantined());
        let original = f.pending();
        assert_eq!(original.len(), 1);
        {
            let state = f.state.lock().unwrap();
            assert_eq!(state.attempted, after);
            assert!(!state.sent);
        }
        assert!(!f.calls.lock().unwrap().contains(&"heartbeat"));
        let mut restarted = f.scheduler();
        assert_eq!(run(restarted.tick()).unwrap_err().code, E::Unavailable);
        assert_eq!(f.pending(), original);
    }
}

#[test]
fn expiry_after_marker_blocks_transport() {
    let f = Fixture::default();
    f.expire_after_mark.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap_err().code, E::Expired);
    let state = f.state.lock().unwrap();
    assert!(state.attempted);
    assert!(!state.sent);
    assert_eq!(state.pending.len(), 1);
    assert!(s.quarantined());
}

#[test]
fn second_claim_barrier_prevents_claim_after_heartbeat() {
    let f = Fixture::default();
    f.block_after_heartbeat.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap_err().code, E::Unavailable);
    assert_eq!(
        *f.calls.lock().unwrap(),
        [
            "claim-ready",
            "persist",
            "begin",
            "marked",
            "heartbeat",
            "ack",
            "claim-ready"
        ]
    );
    assert!(f.state.lock().unwrap().orphan);
}

#[test]
fn invalid_claim_never_creates_live_reservation() {
    for case in 0..5 {
        let f = Fixture::default();
        let mut j = job(w::Operation::Ping);
        match case {
            0 => j.request.agent_id = AgentId::new("other").unwrap(),
            1 => j.lease.expires_at = 0,
            2 => j.request.protocol_version = llmd_protocol::VERSION,
            3 => f.bad_claim_correlation.store(true, Ordering::SeqCst),
            _ => f.fail_live_ack.store(true, Ordering::SeqCst),
        }
        *f.job.lock().unwrap() = Some(j);
        let mut s = f.scheduler();
        assert!(run(s.tick()).is_err());
        let state = f.state.lock().unwrap();
        assert!(state.live.is_none());
        assert!(state.active.is_none());
        assert!(state.attempted);
        assert!(state.sent);
        assert!(matches!(state.pending[0].payload, w::Mutation::Claim(_)));
        let calls = f.calls.lock().unwrap();
        assert!(!calls.contains(&"intent"));
        assert!(!calls.contains(&"event"));
        assert_eq!(calls.contains(&"live-ack"), case == 4);
    }
}

#[test]
fn historical_claim_does_not_grant_intent_and_duplicate_cannot_upgrade() {
    let f = Fixture::default();
    let j = job(w::Operation::Ping);
    let request = f
        .scheduler()
        .request(w::Mutation::Claim(w::Claim { limit: 1 }), w::MAX_SAFE)
        .unwrap();
    run(f.persist_mutation(request.clone())).unwrap();
    assert!(run(f.begin_attempt(actor(), request.clone())).unwrap());
    assert!(!run(f.begin_attempt(actor(), request.clone())).unwrap());
    let mut changed = request.clone();
    changed.deadline -= 1;
    assert!(run(f.begin_attempt(actor(), changed)).is_err());
    let receipt = receipt_for(
        &request,
        w::MutationReply::Claim(w::Claimed {
            jobs: vec![j.clone()],
        }),
    );
    run(f.acknowledge_receipt(receipt.clone())).unwrap();
    run(f.acknowledge_receipt(receipt.clone())).unwrap();
    assert!(run(f.acknowledge_live_claim(actor(), receipt)).is_err());
    assert!(!run(f.recovery_ready_for(actor(), j.clone())).unwrap());
    assert!(run(f.record_intent(actor(), j)).is_err());
    assert!(!run(f.claim_ready(actor(), agent())).unwrap());
    let mut s = f.scheduler();
    assert_eq!(run(s.tick()).unwrap_err().code, E::Unavailable);
    assert!(!f.calls.lock().unwrap().contains(&"heartbeat"));
}

#[test]
fn disable_after_positive_marker_prevents_send() {
    let f = Fixture::default();
    f.pause_after_mark.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    let stop = s.stop_control();
    {
        let mut tick = Box::pin(s.tick());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(tick.as_mut().poll(&mut cx).is_pending());
        stop.disable();
        f.pause_after_mark.store(false, Ordering::SeqCst);
        let Poll::Ready(result) = tick.as_mut().poll(&mut cx) else {
            panic!("fixture should resume");
        };
        assert_eq!(result.unwrap_err().code, E::Forbidden);
    }
    let state = f.state.lock().unwrap();
    assert!(state.attempted);
    assert!(!state.sent);
    assert_eq!(state.pending.len(), 1);
    assert!(s.quarantined());
}

#[test]
fn drop_after_live_ack_retains_exact_reservation() {
    let f = Fixture::default();
    let j = job(w::Operation::Ping);
    *f.job.lock().unwrap() = Some(j.clone());
    f.pause_after_live_ack.store(true, Ordering::SeqCst);
    let mut s = f.scheduler();
    {
        let mut tick = Box::pin(s.tick());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(tick.as_mut().poll(&mut cx).is_pending());
        let mut concurrent = f.scheduler();
        assert_eq!(run(concurrent.tick()).unwrap_err().code, E::Unavailable);
    }
    assert!(s.quarantined());
    {
        let state = f.state.lock().unwrap();
        assert!(state.pending.is_empty());
        assert_eq!(state.live.as_ref(), Some(&(actor(), j.clone())));
        assert!(state.active.is_none());
    }
    let other = RequestId::new("other").unwrap();
    assert!(!run(f.recovery_ready_for(other, j.clone())).unwrap());
    let mut changed = j.clone();
    changed.lease.fencing_token += 1;
    assert!(!run(f.recovery_ready_for(actor(), changed)).unwrap());
    // Model boot invalidation; the actual SQLite reopen test belongs to D16.
    {
        let mut state = f.state.lock().unwrap();
        state.live = None;
        state.orphan = true;
    }
    assert!(!run(f.recovery_ready_for(actor(), j)).unwrap());
    let mut restarted = f.scheduler();
    assert_eq!(run(restarted.tick()).unwrap_err().code, E::Unavailable);
    assert!(!f.calls.lock().unwrap().contains(&"intent"));
}

#[derive(Default)]
struct FakeTimer {
    now: AtomicU64,
    waits: Mutex<Vec<u64>>,
    hold: AtomicBool,
    early: AtomicBool,
}

impl super::daemon::MonotonicTimer for FakeTimer {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn sleep_until(&self, deadline: u64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.waits.lock().unwrap().push(deadline);
            if self.hold.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if !self.early.load(Ordering::SeqCst) {
                self.now.store(deadline, Ordering::SeqCst);
            }
            Ok(())
        })
    }
}

fn cadence() -> super::daemon::Cadence {
    super::daemon::Cadence {
        min_poll_ms: 10,
        max_idle_ms: 40,
        tick_timeout_ms: 100,
    }
}

#[test]
fn daemon_idle_backoff_and_finite_restart() {
    use super::daemon::{Daemon, Exit, Phase};
    use std::num::NonZeroU32;
    let f = Fixture::default();
    let timer = FakeTimer::default();
    let mut daemon = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
    let control = daemon.control();
    assert_eq!(
        run(daemon.run(NonZeroU32::new(5))).unwrap(),
        Exit::TickBudget
    );
    assert_eq!(*timer.waits.lock().unwrap(), [10, 30, 70, 110]);
    let snapshot = control.snapshot();
    assert_eq!(snapshot.phase, Phase::Finished);
    assert_eq!(snapshot.last_tick, Some(Tick::Idle));
    assert_eq!(snapshot.successful_ticks, 5);
    assert!(snapshot.stop_requested);
    assert_eq!(run(daemon.run(None)).unwrap_err().code, E::Conflict);
    assert_eq!(f.state.lock().unwrap().receipts.len(), 10);
    let mut restart = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
    assert_eq!(
        run(restart.run(NonZeroU32::new(1))).unwrap(),
        Exit::TickBudget
    );
    assert_eq!(f.state.lock().unwrap().receipts.len(), 12);
}

#[test]
fn daemon_timeout_and_unknown_do_not_resend() {
    use super::daemon::{Daemon, Phase};
    let f = Fixture::default();
    let timer = FakeTimer::default();
    f.pend_heartbeat.store(true, Ordering::SeqCst);
    let mut daemon = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
    let control = daemon.control();
    assert_eq!(run(daemon.run(None)).unwrap_err().code, E::Expired);
    assert_eq!(control.snapshot().phase, Phase::Unknown);
    assert_eq!(control.snapshot().successful_ticks, 0);
    assert!(control.snapshot().stop_requested);
    let original = f.pending();
    assert_eq!(original.len(), 1);
    let mut restart = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
    assert_eq!(run(restart.run(None)).unwrap_err().code, E::Unavailable);
    assert_eq!(f.pending(), original);
    assert_eq!(
        f.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| **call == "heartbeat")
            .count(),
        1
    );
}

#[test]
fn daemon_shutdown_during_tick_and_drop_keep_unknown() {
    use super::daemon::{Daemon, Phase};
    for shutdown in [false, true] {
        let f = Fixture::default();
        let timer = FakeTimer::default();
        timer.hold.store(true, Ordering::SeqCst);
        f.pend_heartbeat.store(true, Ordering::SeqCst);
        let mut daemon = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
        let control = daemon.control();
        {
            let mut future = Box::pin(daemon.run(None));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
            assert_eq!(control.snapshot().phase, Phase::TickInFlight);
            let mut other = f.scheduler();
            assert_eq!(run(other.tick()).unwrap_err().code, E::Unavailable);
            if shutdown {
                control.shutdown();
                let Poll::Ready(result) = future.as_mut().poll(&mut cx) else {
                    panic!("shutdown must wake driver");
                };
                assert_eq!(result.unwrap_err().code, E::Cancelled);
            }
        }
        assert_eq!(control.snapshot().phase, Phase::Unknown);
        assert!(control.snapshot().stop_requested);
        assert_eq!(f.pending().len(), 1);
        assert!(!f.calls.lock().unwrap().contains(&"claim"));
    }
}

#[test]
fn daemon_idle_shutdown_and_early_timer_fail_closed() {
    use super::daemon::{Daemon, Exit, Phase};
    for early in [false, true] {
        let f = Fixture::default();
        let timer = FakeTimer::default();
        timer.early.store(early, Ordering::SeqCst);
        timer.hold.store(!early, Ordering::SeqCst);
        let mut daemon = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
        let control = daemon.control();
        if early {
            assert_eq!(run(daemon.run(None)).unwrap_err().code, E::Unavailable);
            assert_eq!(control.snapshot().phase, Phase::Unknown);
        } else {
            let mut future = Box::pin(daemon.run(None));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
            assert_eq!(control.snapshot().phase, Phase::Waiting);
            control.shutdown();
            assert!(matches!(
                future.as_mut().poll(&mut cx),
                Poll::Ready(Ok(Exit::Shutdown))
            ));
        }
        assert_eq!(f.state.lock().unwrap().receipts.len(), 2);
    }
}

#[test]
fn daemon_receipt_exhaustion_stops_without_new_send() {
    use super::daemon::{Daemon, Phase};
    let f = Fixture::default();
    let timer = FakeTimer::default();
    f.receipt_cap.store(2, Ordering::SeqCst);
    let mut daemon = Daemon::new(f.scheduler(), &timer, cadence()).unwrap();
    assert_eq!(run(daemon.run(None)).unwrap_err().code, E::QuotaExceeded);
    assert_eq!(daemon.control().snapshot().phase, Phase::Unknown);
    assert_eq!(f.state.lock().unwrap().receipts.len(), 2);
    assert!(f.pending().is_empty());
    assert_eq!(
        f.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| **call == "heartbeat")
            .count(),
        1
    );
}

struct InertRoute;

impl ModuleV2 for InertRoute {
    type Input = ();
    type Output = w::OperationResult;

    fn execute<'a>(
        &'a self,
        _: &'a AuthorizedIntent<'a>,
        _: (),
        _: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, Self::Output> {
        panic!("disabled module must never be invoked")
    }
}

#[test]
fn disabled_typed_route_never_invokes_module() {
    let f = Fixture::default();
    let agent = agent();
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let admission = Admission {
        agent: &agent,
        policy: &f,
        store: &f,
        clock: &f,
        control: &control,
        cancellation: &cancellation,
    };
    let j = job(w::Operation::FilesStat {
        root: RequestId::new("root").unwrap(),
        path: "fixture".into(),
    });
    f.state.lock().unwrap().live = Some((actor(), j.clone()));
    let intent = run(admission.authorize_claim(actor(), j)).unwrap();
    let sink = JobOutput::new(&intent);
    let route = super::routing::DisabledRoute::new(InertRoute, w::OperationKind::FilesStat);
    assert_eq!(
        run(route.execute(&intent, &sink)).unwrap_err().code,
        E::Forbidden
    );
    let wrong = super::routing::DisabledRoute::new(InertRoute, w::OperationKind::Ping);
    assert_eq!(
        run(wrong.execute(&intent, &sink)).unwrap_err().code,
        E::Conflict
    );
    cancellation.request();
    assert_eq!(
        run(route.execute(&intent, &sink)).unwrap_err().code,
        E::Cancelled
    );
}

#[derive(Default)]
struct FixedStatFixture(AtomicU64);

impl ModuleV2 for FixedStatFixture {
    type Input = routing::StatInput;
    type Output = w::OperationResult;

    fn execute<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        input: Self::Input,
        _: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, Self::Output> {
        Box::pin(async move {
            intent.checkpoint()?;
            assert_eq!(intent.actor(), &actor());
            assert_eq!(intent.job().lease.fencing_token, 1);
            assert_eq!(input.root.as_str(), "root");
            assert_eq!(input.path, "fixture");
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(w::OperationResult::FilesStat(w::FileEntry {
                path: input.path,
                directory: false,
                size: 0,
            }))
        })
    }
}

#[test]
fn fixed_stat_route_requires_exact_local_selection_and_admission() {
    let module = FixedStatFixture::default();
    let route = routing::FixedStatRoute::new(
        routing::StatInput {
            root: RequestId::new("root").unwrap(),
            path: "fixture".into(),
        },
        &module,
    )
    .unwrap();
    let op = |path: &str| w::Operation::FilesStat {
        root: RequestId::new("root").unwrap(),
        path: path.into(),
    };
    let f = Fixture::default();
    *f.job.lock().unwrap() = Some(job(op("fixture")));
    let mut scheduler = f.scheduler().with_fixed_stat(&route);
    assert_eq!(run(scheduler.tick()).unwrap(), Tick::Completed);
    assert_eq!(module.0.load(Ordering::SeqCst), 1);
    assert!(f.state.lock().unwrap().ready());

    let f = Fixture::default();
    *f.job.lock().unwrap() = Some(job(op("different")));
    let mut scheduler = f.scheduler().with_fixed_stat(&route);
    assert_eq!(run(scheduler.tick()).unwrap_err().code, E::Forbidden);
    assert_eq!(module.0.load(Ordering::SeqCst), 1);

    let f = Fixture::default();
    *f.job.lock().unwrap() = Some(job(op("fixture")));
    f.revoke_on_running.store(true, Ordering::SeqCst);
    let mut scheduler = f.scheduler().with_fixed_stat(&route);
    assert_eq!(run(scheduler.tick()).unwrap_err().code, E::Forbidden);
    assert_eq!(module.0.load(Ordering::SeqCst), 1);
}

mod session_lifecycle {
    use super::*;
    use crate::scheduler::session_runtime::SessionRoute;
    use crate::session::*;
    use crate::v2::AuthorizedIntent;

    struct Harness<'a> {
        f: &'a Fixture,
        record: Mutex<Option<SessionRecord>>,
        watchdog: Mutex<WatchdogState>,
        actions: AtomicU64,
        stops: AtomicU64,
        fail_action: AtomicBool,
        pause_prepare: AtomicBool,
        missing_receipt: AtomicBool,
        fail_handoff: AtomicBool,
        handoffs: AtomicU64,
        releases: AtomicU64,
    }

    impl<'a> Harness<'a> {
        fn new(f: &'a Fixture) -> Self {
            Self {
                f,
                record: Mutex::new(None),
                watchdog: Mutex::new(WatchdogState::Unknown),
                actions: AtomicU64::new(0),
                stops: AtomicU64::new(0),
                fail_action: AtomicBool::new(false),
                pause_prepare: AtomicBool::new(false),
                missing_receipt: AtomicBool::new(false),
                fail_handoff: AtomicBool::new(false),
                handoffs: AtomicU64::new(0),
                releases: AtomicU64::new(0),
            }
        }

        fn scheduler(&self) -> Scheduler<'_> {
            self.f.scheduler().with_sessions(
                SessionAdmission {
                    policy: self,
                    environment: self,
                    store: self,
                    watchdog: self,
                    receipts: self,
                },
                self,
            )
        }

        fn hosted_scheduler(&self) -> Scheduler<'_> {
            self.f.scheduler().with_fixed_hosted_sessions(
                SessionAdmission {
                    policy: self,
                    environment: self,
                    store: self,
                    watchdog: self,
                    receipts: self,
                },
                self,
            )
        }

        fn transition(&self, binding: &SessionBinding, next: SessionState) -> Result<()> {
            let mut slot = self.record.lock().unwrap();
            let record = slot.as_mut().ok_or(E::Conflict)?;
            if &record.binding != binding {
                return Err(E::Conflict.into());
            }
            record.owner = record.next_owner(next)?;
            record.state = next;
            Ok(())
        }

        fn state(&self) -> SessionState {
            self.record.lock().unwrap().as_ref().unwrap().state
        }

        fn enqueue(&self, name: &str, operation: w::Operation, expiry: u64) {
            let mut j = job(operation);
            j.request.request_id = RequestId::new(name).unwrap();
            j.request.job_id = JobId::new(name).unwrap();
            j.lease.lease_id = LeaseId::new(name).unwrap();
            j.lease.expires_at = expiry;
            *self.f.job.lock().unwrap() = Some(j);
        }

        fn open_job(&self) {
            self.enqueue(
                "open",
                w::Operation::TerminalOpen {
                    profile_id: RequestId::new("ordinary").unwrap(),
                    rows: 24,
                    cols: 80,
                    ttl_ms: 300,
                },
                180,
            );
        }

        fn resize_job(&self) {
            self.enqueue(
                "resize",
                w::Operation::TerminalResize {
                    session_id: RequestId::new("session").unwrap(),
                    rows: 30,
                    cols: 90,
                },
                350,
            );
        }
    }

    impl SessionPolicy for Harness<'_> {
        fn approve_open(&self, _: &AuthorizedIntent<'_>) -> Result<SessionPolicyApproval> {
            Ok(SessionPolicyApproval {
                generation: RequestId::new("policy").unwrap(),
                lifetime: crate::session::LifetimeApproval::Bounded { max_ttl_ms: 300 },
            })
        }

        fn current(&self, _: &SessionBinding) -> Result<()> {
            Ok(())
        }
    }

    impl SessionEnvironment for Harness<'_> {
        fn observe(&self) -> Result<SessionObservation> {
            Ok(SessionObservation {
                boot: RequestId::new("boot").unwrap(),
                broker: RequestId::new("broker").unwrap(),
                wall_ms: self.f.now(),
                monotonic_ms: self.f.now(),
                heartbeat_age_ms: Some(0),
                accepting: true,
                clock_certain: true,
            })
        }
    }

    impl SessionWatchdog for Harness<'_> {
        fn allocate(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
            let j = intent.job();
            Ok(SessionIdentifiers {
                session_id: RequestId::new("session").unwrap(),
                scope: w::ScopeIdentity {
                    agent_id: j.request.agent_id.clone(),
                    job_id: j.request.job_id.clone(),
                    lease_id: j.lease.lease_id.clone(),
                    fencing_token: j.lease.fencing_token,
                    generation: RequestId::new("scope").unwrap(),
                },
            })
        }

        fn arm<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
            Box::pin(async move {
                assert_eq!(*self.watchdog.lock().unwrap(), WatchdogState::Prepared);
                *self.watchdog.lock().unwrap() = WatchdogState::Armed;
                SessionWatchdog::observe(self, b).await
            })
        }

        fn observe<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
            Box::pin(async move {
                Ok(WatchdogObservation {
                    binding: b.clone(),
                    state: *self.watchdog.lock().unwrap(),
                })
            })
        }

        fn stop<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
            Box::pin(async move {
                self.stops.fetch_add(1, Ordering::SeqCst);
                *self.watchdog.lock().unwrap() = WatchdogState::Unknown;
                Ok(SessionStopEvidence {
                    binding: b.clone(),
                    sealed_empty: true,
                    root_reaped: true,
                    cleanup_observed: true,
                })
            })
        }

        fn recover_stop<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
            self.stop(b)
        }
    }

    impl SessionStore for Harness<'_> {
        fn reserve<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            b: &'a SessionBinding,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let mut slot = self.record.lock().unwrap();
                assert!(slot.is_none());
                *slot = Some(SessionRecord {
                    binding: b.clone(),
                    state: SessionState::Reserved,
                    owner: ScopeOwner::OpeningJob,
                    completion: None,
                });
                Ok(())
            })
        }

        fn lookup<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, SessionRecord> {
            Box::pin(async move {
                let record = self.record.lock().unwrap().clone().ok_or(E::Conflict)?;
                assert_eq!(&record.binding, b);
                Ok(record)
            })
        }

        fn prepared<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.transition(b, SessionState::Prepared) })
        }

        fn begin_start<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.transition(b, SessionState::Starting) })
        }

        fn transfer<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            b: &'a SessionBinding,
            completion: Req<w::Mutation>,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                b.check_completion(&completion)?;
                self.transition(b, SessionState::LivePendingAck)?;
                self.record.lock().unwrap().as_mut().unwrap().completion = Some(completion.clone());
                self.f.persist_mutation(completion).await
            })
        }

        fn acknowledge<'a>(
            &'a self,
            b: &'a SessionBinding,
            receipt: w::Receipt,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.lookup(b).await?.check_ack(&receipt)?;
                self.f.acknowledge_receipt(receipt).await?;
                self.transition(b, SessionState::Live)
            })
        }

        fn begin_operation<'a>(
            &'a self,
            b: &'a SessionBinding,
            intent: &'a AuthorizedIntent<'_>,
        ) -> BoxFuture<'a, AttemptDecision> {
            Box::pin(async move {
                b.check_followup(intent.actor(), intent.job())?;
                assert_eq!(self.state(), SessionState::Live);
                Ok(AttemptDecision::Fresh)
            })
        }

        fn finish_operation<'a>(
            &'a self,
            _: &'a SessionBinding,
            j: &'a w::LeasedJob,
            outcome: w::OperationResult,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                outcome.validate_for(&j.request.operation)?;
                Ok(())
            })
        }

        fn begin_stop<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.transition(b, SessionState::Stopping) })
        }

        fn quarantine<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.transition(b, SessionState::Unknown) })
        }

        fn record_stop(&self, evidence: SessionStopEvidence) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                evidence.validate_for(&evidence.binding)?;
                self.transition(&evidence.binding, SessionState::StoppedVerified)
            })
        }

        fn recover<'a>(&'a self, _: &'a AgentId) -> BoxFuture<'a, Vec<SessionRecord>> {
            Box::pin(async move { Ok(self.record.lock().unwrap().clone().into_iter().collect()) })
        }
    }

    impl SessionReceiptSource for Harness<'_> {
        fn receipt<'a>(
            &'a self,
            _: &'a SessionBinding,
            completion: &'a Req<w::Mutation>,
        ) -> BoxFuture<'a, Option<w::Receipt>> {
            Box::pin(async move {
                if self.missing_receipt.load(Ordering::SeqCst) {
                    return Ok(None);
                }
                let state = self.f.state.lock().unwrap();
                assert_eq!(state.pending.first(), Some(completion));
                assert!(state.attempted && state.sent);
                Ok(Some(receipt_for(
                    completion,
                    w::MutationReply::Complete(w::Ack { accepted: true }),
                )))
            })
        }
    }

    impl SessionRoute for Harness<'_> {
        fn durable_handoff<'a>(&'a self, b: &'a SessionBinding) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let record = SessionStore::lookup(self, b).await?;
                assert_eq!(record.state, SessionState::LivePendingAck);
                assert_eq!(record.owner, ScopeOwner::Session);
                assert!(record.completion.is_some());
                self.handoffs.fetch_add(1, Ordering::SeqCst);
                if self.fail_handoff.load(Ordering::SeqCst) {
                    return Err(E::UnknownOutcome.into());
                }
                Ok(())
            })
        }

        fn release_stopped<'a>(
            &'a self,
            b: &'a SessionBinding,
            store: &'a dyn SessionStore,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let record = store.lookup(b).await?;
                assert_eq!(record.binding, *b);
                assert_eq!(record.state, SessionState::StoppedVerified);
                self.releases.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn prepare<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            _: &'a SessionBinding,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                assert_eq!(self.state(), SessionState::Reserved);
                *self.watchdog.lock().unwrap() = WatchdogState::Prepared;
                if self.pause_prepare.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }

        fn launch<'a>(
            &'a self,
            _: &'a AuthorizedIntent<'_>,
            _: &'a SessionBinding,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                assert_eq!(self.state(), SessionState::Starting);
                assert_eq!(*self.watchdog.lock().unwrap(), WatchdogState::Armed);
                *self.watchdog.lock().unwrap() = WatchdogState::Running;
                Ok(())
            })
        }

        fn action<'a>(
            &'a self,
            permit: &'a mut OperationPermit<'_, '_, '_>,
        ) -> BoxFuture<'a, w::OperationResult> {
            Box::pin(async move {
                permit.checkpoint().await?;
                self.actions.fetch_add(1, Ordering::SeqCst);
                if self.fail_action.load(Ordering::SeqCst) {
                    return Err(E::UnknownOutcome.into());
                }
                let w::Operation::TerminalResize {
                    session_id,
                    rows,
                    cols,
                } = &permit.job().request.operation
                else {
                    return Err(E::Forbidden.into());
                };
                Ok(w::OperationResult::TerminalResized {
                    session_id: session_id.clone(),
                    rows: *rows,
                    cols: *cols,
                })
            })
        }
    }

    struct RecordingFeed<'a>(&'a Fixture, Mutex<Vec<RequestId>>);

    impl session_runtime::HeartbeatFeed for RecordingFeed<'_> {
        fn accepted(
            &self,
            _: &RequestId,
            receipt: &w::Receipt,
            started: &SessionObservation,
            finished: &SessionObservation,
        ) -> Result<()> {
            assert!(self.0.state.lock().unwrap().receipts.contains(receipt));
            assert!(started.wall_ms <= finished.wall_ms);
            self.1
                .lock()
                .unwrap()
                .push(receipt.original.request_id.clone());
            Ok(())
        }
    }

    fn heartbeat_kinds(f: &Fixture, index: usize) -> Vec<w::OperationKind> {
        let wire = f.heartbeat_wire.lock().unwrap();
        let heartbeat = w::decode::<Req<w::Heartbeat>>(&wire[index]).unwrap();
        assert!(heartbeat.payload.accepting);
        // The typed request delivered to TransportV2 is the same one durably
        // acknowledged by the scheduler, not a reconstructed capability sample.
        assert!(f.state.lock().unwrap().receipts.iter().any(|receipt| {
            receipt.original.request_id == heartbeat.request_id
                && receipt.original.agent_id == heartbeat.agent_id
                && receipt.original.deadline == heartbeat.deadline
                && receipt.original.payload == w::Mutation::Heartbeat(heartbeat.payload.clone())
        }));
        heartbeat.payload.capabilities
    }

    #[test]
    fn s14_hosted_heartbeat_wire() {
        use w::OperationKind as K;
        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        let h = Harness::new(&f);
        let mut s = h.hosted_scheduler();
        let idle = vec![K::Ping, K::SystemStatus, K::TerminalOpen];
        let active = vec![
            K::Ping,
            K::SystemStatus,
            K::TerminalRead,
            K::TerminalWrite,
            K::TerminalResize,
            K::TerminalClose,
        ];
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        assert_eq!(heartbeat_kinds(&f, 0), idle);
        h.open_job();
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        assert_eq!(h.state(), SessionState::Live);
        assert_eq!(heartbeat_kinds(&f, 1), idle);
        f.now.store(120, Ordering::SeqCst);
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        assert_eq!(heartbeat_kinds(&f, 2), active);
        h.enqueue(
            "close",
            w::Operation::TerminalClose {
                session_id: RequestId::new("session").unwrap(),
            },
            350,
        );
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        assert_eq!(heartbeat_kinds(&f, 3), active);
        assert_eq!(h.state(), SessionState::StoppedVerified);
        assert_eq!(h.stops.load(Ordering::SeqCst), 1);
        assert_eq!(h.releases.load(Ordering::SeqCst), 1);
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        assert_eq!(heartbeat_kinds(&f, 4), idle);
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        assert_eq!(heartbeat_kinds(&f, 5), idle);
        let wire = f.heartbeat_wire.lock().unwrap();
        assert_eq!(wire.len(), 6);
        let mut jsonl = String::new();
        for (index, label) in [
            (0, "before_open"),
            (2, "active"),
            (4, "after_close"),
            (5, "final_idle"),
        ] {
            use std::fmt::Write as _;
            writeln!(
                jsonl,
                "{{\"state\":\"{label}\",\"heartbeat\":{}}}",
                std::str::from_utf8(&wire[index]).unwrap()
            )
            .unwrap();
        }
        if let Some(path) = std::env::var_os("LLMD_S14_HEARTBEATS") {
            std::fs::write(path, jsonl).unwrap();
        }
    }

    #[test]
    fn s14_legacy_heartbeat_modes_unchanged() {
        use w::OperationKind as K;
        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        let mut s = f.scheduler();
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        assert_eq!(heartbeat_kinds(&f, 0), vec![K::Ping, K::Echo, K::SystemStatus]);

        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        let h = Harness::new(&f);
        let mut s = h.scheduler();
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        let idle = vec![K::Ping, K::Echo, K::SystemStatus, K::TerminalOpen];
        assert_eq!(heartbeat_kinds(&f, 0), idle);
        h.open_job();
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        h.enqueue(
            "close",
            w::Operation::TerminalClose {
                session_id: RequestId::new("session").unwrap(),
            },
            350,
        );
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        assert_eq!(
            heartbeat_kinds(&f, 2),
            vec![
                K::Ping,
                K::SystemStatus,
                K::TerminalRead,
                K::TerminalWrite,
                K::TerminalResize,
                K::TerminalClose,
            ]
        );
        assert_eq!(run(s.tick()).unwrap(), Tick::Idle);
        assert_eq!(heartbeat_kinds(&f, 3), idle);
    }

    #[test]
    fn s14_hosted_rejects_nonfixed_claims_before_dispatch() {
        for operation in [
            w::Operation::Ping,
            w::Operation::Echo { text: "echo".into() },
            w::Operation::SystemStatus,
            w::Operation::TerminalOpenLive {
                profile_id: RequestId::new("ordinary").unwrap(),
                rows: 24,
                cols: 80,
            },
        ] {
            let f = Fixture::default();
            f.now.store(100, Ordering::SeqCst);
            let h = Harness::new(&f);
            let mut s = h.hosted_scheduler();
            *f.job.lock().unwrap() = Some(job(operation));
            assert_eq!(run(s.tick()).unwrap_err().code, E::Forbidden);
            assert!(s.quarantined());
            assert!(h.record.lock().unwrap().is_none());
            assert!(!f.calls.lock().unwrap().contains(&"policy"));
        }
    }

    #[test]
    fn lost_and_historical_heartbeat_do_not_feed_authority() {
        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        let h = Harness::new(&f);
        let feed = RecordingFeed(&f, Mutex::new(Vec::new()));
        let mut scheduler = h.scheduler().with_session_heartbeat(&feed);
        f.lost.store(true, Ordering::SeqCst);
        assert!(run(scheduler.tick()).is_err());
        assert!(feed.1.lock().unwrap().is_empty());
        let pending = f.pending().remove(0);
        let historical = receipt_for(
            &pending,
            w::MutationReply::Heartbeat(w::HeartbeatAck {
                server_time: 100,
                cancel_jobs: Vec::new(),
            }),
        );
        // Simulate exact durable recovery of the lost heartbeat receipt.
        f.state.lock().unwrap().ack(&historical).unwrap();
        assert!(feed.1.lock().unwrap().is_empty());
        f.lost.store(false, Ordering::SeqCst);
        let mut restarted = h.scheduler().with_session_heartbeat(&feed);
        assert_eq!(run(restarted.tick()).unwrap(), Tick::Idle);
        let accepted = feed.1.lock().unwrap();
        assert_eq!(accepted.len(), 1);
        assert_ne!(accepted[0], pending.request_id);
    }

    #[test]
    fn open_lost_ack_then_action_after_opening_lease_and_verified_close() {
        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        f.lose_completion.store(true, Ordering::SeqCst);
        let h = Harness::new(&f);
        let mut s = h.scheduler();
        h.open_job();
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        assert_eq!(h.state(), SessionState::Live);
        assert_eq!(h.handoffs.load(Ordering::SeqCst), 1);
        assert_eq!(h.releases.load(Ordering::SeqCst), 0);
        f.lose_completion.store(false, Ordering::SeqCst);
        f.now.store(220, Ordering::SeqCst);
        h.resize_job();
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        assert_eq!(h.actions.load(Ordering::SeqCst), 1);
        h.enqueue(
            "close",
            w::Operation::TerminalClose {
                session_id: RequestId::new("session").unwrap(),
            },
            350,
        );
        assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
        assert_eq!(h.state(), SessionState::StoppedVerified);
        assert_eq!(h.stops.load(Ordering::SeqCst), 1);
        run(s.shutdown_sessions()).unwrap();
        assert_eq!(h.stops.load(Ordering::SeqCst), 1);
        assert_eq!(h.releases.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_handoff_stops_before_activation() {
        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        let h = Harness::new(&f);
        h.fail_handoff.store(true, Ordering::SeqCst);
        let mut s = h.scheduler();
        h.open_job();
        assert!(run(s.tick()).is_err());
        assert_eq!(h.handoffs.load(Ordering::SeqCst), 1);
        assert_eq!(h.state(), SessionState::StoppedVerified);
        assert_eq!(h.releases.load(Ordering::SeqCst), 1);
        assert_eq!(h.actions.load(Ordering::SeqCst), 0);
        assert!(run(s.tick()).is_err());
    }

    #[test]
    fn missing_receipt_and_ambiguous_action_stop_without_retry() {
        for missing in [true, false] {
            let f = Fixture::default();
            f.now.store(100, Ordering::SeqCst);
            let h = Harness::new(&f);
            h.missing_receipt.store(missing, Ordering::SeqCst);
            let mut s = h.scheduler();
            h.open_job();
            if missing {
                assert!(run(s.tick()).is_err());
            } else {
                assert_eq!(run(s.tick()).unwrap(), Tick::Completed);
                h.fail_action.store(true, Ordering::SeqCst);
                h.resize_job();
                assert!(run(s.tick()).is_err());
                assert_eq!(h.actions.load(Ordering::SeqCst), 1);
            }
            assert_eq!(h.state(), SessionState::StoppedVerified);
            assert_eq!(h.stops.load(Ordering::SeqCst), 1);
            assert!(run(s.tick()).is_err());
        }
    }

    #[test]
    fn dropped_tick_retains_grant_for_explicit_cleanup() {
        let f = Fixture::default();
        f.now.store(100, Ordering::SeqCst);
        let h = Harness::new(&f);
        h.pause_prepare.store(true, Ordering::SeqCst);
        let mut s = h.scheduler();
        h.open_job();
        {
            let mut tick = Box::pin(s.tick());
            assert!(tick
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        }
        assert!(s.quarantined());
        assert_eq!(h.state(), SessionState::Reserved);
        assert_eq!(h.stops.load(Ordering::SeqCst), 0);
        run(s.shutdown_sessions()).unwrap();
        assert_eq!(h.state(), SessionState::StoppedVerified);
        assert_eq!(h.stops.load(Ordering::SeqCst), 1);
    }
}
