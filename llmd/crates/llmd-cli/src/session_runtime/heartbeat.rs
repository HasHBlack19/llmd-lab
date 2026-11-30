//! Fresh direct receipts only. No historical refresh.
use llmd_agent::{
    scheduler::session_runtime::HeartbeatFeed,
    session::{SessionBinding, SessionEnvironment, SessionObservation},
    Clock,
};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, RequestId, Result};
use llmd_security::Control;
use llmd_store::v2::SqliteStoreV2;
use std::sync::Mutex;
use w::Wire;

struct Sample {
    receipt: w::Receipt,
    started_wall: u64,
    started_mono: u64,
}

fn deadline(start: u64) -> Result<u64> {
    start
        .checked_add(w::HEARTBEAT_FRESH_MS)
        .filter(|end| *end <= w::MAX_SAFE)
        .ok_or_else(|| E::Expired.into())
}

fn age(start_wall: u64, start_mono: u64, wall: u64, mono: u64) -> Option<u64> {
    let wall_age = wall.checked_sub(start_wall)?;
    let mono_age = mono.checked_sub(start_mono)?;
    if wall_age.abs_diff(mono_age) > 2 {
        return None;
    }
    Some(wall_age.max(mono_age))
}

#[derive(Default)]
struct State {
    latest: Option<Sample>,
    last: Option<(u64, u64)>,
    uncertain: bool,
    sequence: u64,
}

pub(super) struct Heartbeats<'a> {
    pub(super) actor: RequestId,
    pub(super) agent: AgentId,
    pub(super) boot: RequestId,
    pub(super) broker: RequestId,
    pub(super) generation: RequestId,
    pub(super) clock: &'a dyn Clock,
    pub(super) control: Control,
    store: &'a SqliteStoreV2,
    state: Mutex<State>,
    fixture_clock: bool,
}

impl<'a> Heartbeats<'a> {
    pub(super) fn new(
        actor: RequestId,
        agent: AgentId,
        boot: RequestId,
        broker: RequestId,
        generation: RequestId,
        durable: (&'a dyn Clock, &'a SqliteStoreV2),
        control: Control,
    ) -> Self {
        Self {
            actor,
            agent,
            boot,
            broker,
            generation,
            clock: durable.0,
            control,
            store: durable.1,
            state: Mutex::new(State::default()),
            fixture_clock: false,
        }
    }

    // Only the fixed TLS fixture may select this controlled clock.
    pub(super) fn with_fixture_clock(mut self, enabled: bool) -> Self {
        self.fixture_clock = enabled;
        self
    }

    pub(super) fn next(&self, binding: &SessionBinding) -> Result<u64> {
        self.exact(binding)?;
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        state.sequence = state.sequence.checked_add(1).ok_or(E::Expired)?;
        Ok(state.sequence)
    }

    fn exact(&self, b: &SessionBinding) -> Result<()> {
        b.validate()?;
        if b.actor != self.actor
            || b.opening.request.agent_id != self.agent
            || b.boot != self.boot
            || b.broker != self.broker
            || b.policy_generation != self.generation
        {
            return Err(E::Forbidden.into());
        }
        Ok(())
    }

    pub(super) fn authority(&self, b: &SessionBinding) -> Result<(u64, w::Receipt, u64, u64)> {
        self.exact(b)?;
        self.control.check()?;
        let now = self.observe()?;
        b.check_observation(&now, &now)?;
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        let sample = state.latest.as_ref().ok_or(E::Unavailable)?;
        let mono_end = deadline(sample.started_mono)?;
        let wall_end = deadline(sample.started_wall)?;
        if state.uncertain
            || now.monotonic_ms >= mono_end
            || now.wall_ms >= wall_end
            || age(
                sample.started_wall,
                sample.started_mono,
                now.wall_ms,
                now.monotonic_ms,
            )
            .is_none()
        {
            return Err(E::Expired.into());
        }
        let receipt = sample.receipt.clone();
        state.sequence = state.sequence.checked_add(1).ok_or(E::Expired)?;
        Ok((state.sequence, receipt, mono_end, wall_end))
    }
}

impl SessionEnvironment for Heartbeats<'_> {
    fn observe(&self) -> Result<SessionObservation> {
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        let (mono, wall) = if self.fixture_clock {
            let now = self.clock.now();
            (now, now)
        } else {
            let time = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
            let mono = u64::try_from(time.tv_sec)
                .ok()
                .and_then(|n| n.checked_mul(1000))
                .and_then(|n| n.checked_add(u64::try_from(time.tv_nsec).ok()? / 1_000_000))
                .ok_or(E::Expired)?;
            (mono, self.clock.now())
        };
        if state
            .last
            .is_some_and(|(w, m)| age(w, m, wall, mono).is_none())
            || wall > w::MAX_SAFE
            || mono > w::MAX_SAFE
        {
            state.uncertain = true;
        }
        state.last = Some((wall, mono));
        Ok(SessionObservation {
            boot: self.boot.clone(),
            broker: self.broker.clone(),
            wall_ms: wall,
            monotonic_ms: mono,
            heartbeat_age_ms: state
                .latest
                .as_ref()
                .and_then(|s| age(s.started_wall, s.started_mono, wall, mono)),
            accepting: self.control.accepting(),
            clock_certain: !state.uncertain,
        })
    }
}

impl HeartbeatFeed for Heartbeats<'_> {
    fn accepted(
        &self,
        actor: &RequestId,
        receipt: &w::Receipt,
        started: &SessionObservation,
        finished: &SessionObservation,
    ) -> Result<()> {
        self.control.check()?;
        receipt.validate()?;
        if actor != &self.actor
            || receipt.original.agent_id != self.agent
            || !matches!(&receipt.original.payload, w::Mutation::Heartbeat(h) if h.accepting)
            || !matches!(&receipt.reply.payload, w::MutationReply::Heartbeat(h) if h.cancel_jobs.is_empty())
        {
            return Err(E::Forbidden.into());
        }
        for sample in [started, finished] {
            if sample.boot != self.boot
                || sample.broker != self.broker
                || !sample.clock_certain
                || !sample.accepting
            {
                return Err(E::Forbidden.into());
            }
        }
        if finished.wall_ms >= deadline(started.wall_ms)?
            || finished.monotonic_ms >= deadline(started.monotonic_ms)?
            || age(
                started.wall_ms,
                started.monotonic_ms,
                finished.wall_ms,
                finished.monotonic_ms,
            )
            .is_none()
        {
            return Err(E::Expired.into());
        }
        // The trusted direct-feed caller supplies the network provenance.
        // Commit exact one-use evidence before publishing freshness.
        self.store.consume_direct_heartbeat(actor, receipt)?;
        let now = self.observe()?;
        if !now.clock_certain
            || !now.accepting
            || now.wall_ms >= deadline(started.wall_ms)?
            || now.monotonic_ms >= deadline(started.monotonic_ms)?
            || age(
                finished.wall_ms,
                finished.monotonic_ms,
                now.wall_ms,
                now.monotonic_ms,
            )
            .is_none()
        {
            return Err(E::Expired.into());
        }
        let mut state = self.state.lock().map_err(|_| E::Unavailable)?;
        if state.uncertain
            || state.latest.as_ref().is_some_and(|s| {
                started.monotonic_ms < s.started_mono || started.wall_ms < s.started_wall
            })
        {
            return Err(E::Conflict.into());
        }
        state.latest = Some(Sample {
            receipt: receipt.clone(),
            started_wall: started.wall_ms,
            started_mono: started.monotonic_ms,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_deadline_is_exclusive_and_checked() {
        assert_eq!(deadline(10).unwrap(), 30_010);
        assert!(deadline(w::MAX_SAFE - 29_999).is_err());
        assert!(deadline(u64::MAX).is_err());
        assert_eq!(age(10, 20, 30_009, 30_019), Some(29_999));
        assert_eq!(age(10, 20, 30_010, 30_020), Some(30_000));
        assert_eq!(age(10, 20, 9, 21), None);
        assert_eq!(age(10, 20, 15, 21), None);
    }
}
