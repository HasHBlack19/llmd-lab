//! Caller-driven, single-owner daemon loop. No spawned tasks or runtime dependency.
use super::{Scheduler, StopControl, Tick, E};
use crate::BoxFuture;
use llmd_protocol::Result;
use std::{
    future::{poll_fn, Future},
    num::NonZeroU32,
    sync::{Arc, Mutex, MutexGuard},
    task::{Poll, Waker},
};

/// Local trusted monotonic milliseconds, independent of the wire UTC clock.
/// Sleep must be cancellation-safe, wake at/after the deadline, and never block
/// the executor thread. A timer error or clock regression is terminal.
pub trait MonotonicTimer: Send + Sync {
    fn now_ms(&self) -> u64;
    fn sleep_until(&self, deadline_ms: u64) -> BoxFuture<'_, ()>;
}

#[derive(Clone, Copy, Debug)]
pub struct Cadence {
    pub min_poll_ms: u64,
    pub max_idle_ms: u64,
    pub tick_timeout_ms: u64,
}

impl Default for Cadence {
    fn default() -> Self {
        Self {
            min_poll_ms: 250,
            max_idle_ms: 5_000,
            tick_timeout_ms: 20_000,
        }
    }
}

impl Cadence {
    fn validate(self) -> Result<()> {
        if self.min_poll_ms == 0
            || self.min_poll_ms > self.max_idle_ms
            || self.max_idle_ms > 10_000
            || !(1..=30_000).contains(&self.tick_timeout_ms)
        {
            return Err(E::InvalidRequest.into());
        }
        Ok(())
    }
}

/// Local loop phase, not a remote link or containment attestation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    NotStarted,
    TickInFlight,
    Waiting,
    Finished,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub phase: Phase,
    /// Historical successful ticks only; never a live job count.
    pub last_tick: Option<Tick>,
    pub successful_ticks: u64,
    pub stop_requested: bool,
}

struct Shared {
    snapshot: Snapshot,
    waiter: Option<Waker>,
}

/// Trusted local observer/control. No remote approval or stop-proof authority.
#[derive(Clone)]
pub struct DaemonControl {
    stop: StopControl,
    shared: Arc<Mutex<Shared>>,
}

impl DaemonControl {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn stopped(&self) -> bool {
        !self.stop.control.accepting() || self.stop.cancellation.is_requested()
    }

    /// Cancellation is one-way: disable admission as well, wake the driver.
    /// Never implies verified stop.
    pub fn shutdown(&self) {
        self.stop.disable();
        let waiter = self.lock().waiter.take();
        if let Some(waker) = waiter {
            waker.wake();
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut value = self.lock().snapshot;
        value.stop_requested = self.stopped();
        value
    }

    fn phase(&self, phase: Phase) {
        self.lock().snapshot.phase = phase;
    }

    fn record_tick(&self, tick: Tick) {
        let mut shared = self.lock();
        shared.snapshot.last_tick = Some(tick);
        shared.snapshot.successful_ticks = shared.snapshot.successful_ticks.saturating_add(1);
    }

    fn register(&self, waker: &Waker) {
        self.lock().waiter = Some(waker.clone());
    }
}

struct RunGuard {
    control: DaemonControl,
    finished: bool,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.control.phase(Phase::Unknown);
            self.control.shutdown();
        }
        self.control.lock().waiter = None;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    Shutdown,
    TickBudget,
}

/// Owns the scheduler exclusively; never overlaps tick and recovery worker.
/// One run per instance. After error/drop, only a newly constructed scheduler
/// passing the durable recovery barrier may proceed.
pub struct Daemon<'a> {
    scheduler: Scheduler<'a>,
    timer: &'a dyn MonotonicTimer,
    cadence: Cadence,
    control: DaemonControl,
    started: bool,
}

impl<'a> Daemon<'a> {
    pub fn new(
        scheduler: Scheduler<'a>,
        timer: &'a dyn MonotonicTimer,
        cadence: Cadence,
    ) -> Result<Self> {
        cadence.validate()?;
        let control = DaemonControl {
            stop: scheduler.stop_control(),
            shared: Arc::new(Mutex::new(Shared {
                snapshot: Snapshot {
                    phase: Phase::NotStarted,
                    last_tick: None,
                    successful_ticks: 0,
                    stop_requested: false,
                },
                waiter: None,
            })),
        };
        Ok(Self {
            scheduler,
            timer,
            cadence,
            control,
            started: false,
        })
    }

    pub fn control(&self) -> DaemonControl {
        self.control.clone()
    }

    /// None runs continuously until local shutdown or failure. A finite
    /// budget is for fixtures; it does not reset durable state.
    pub async fn run(&mut self, budget: Option<NonZeroU32>) -> Result<Exit> {
        if self.started {
            return Err(E::Conflict.into());
        }
        self.started = true;
        let mut guard = RunGuard {
            control: self.control.clone(),
            finished: false,
        };
        let result = self.run_inner(budget).await;
        let cleanup = self.scheduler.shutdown_sessions().await;
        let result = match cleanup {
            Ok(()) => result,
            Err(error) => Err(error),
        };
        if result.is_ok() {
            self.control.phase(Phase::Finished);
            self.control.shutdown();
            guard.finished = true;
        }
        result
    }

    async fn run_inner(&mut self, budget: Option<NonZeroU32>) -> Result<Exit> {
        let mut last = self.timer.now_ms();
        let mut delay = self.cadence.min_poll_ms;
        let mut remaining = budget.map(NonZeroU32::get);
        loop {
            if self.control.stopped() {
                return Ok(Exit::Shutdown);
            }
            let now = checked_now(self.timer, &mut last)?;
            let deadline = add(now, self.cadence.tick_timeout_ms)?;
            self.control.phase(Phase::TickInFlight);
            let tick = bounded_tick(
                self.timer,
                &self.control,
                &mut last,
                deadline,
                self.scheduler.tick(),
            )
            .await?;
            self.control.record_tick(tick);
            if let Some(left) = &mut remaining {
                *left -= 1;
                if *left == 0 {
                    return Ok(Exit::TickBudget);
                }
            }
            if tick == Tick::Completed {
                delay = self.cadence.min_poll_ms;
            }
            let deadline = add(checked_now(self.timer, &mut last)?, delay)?;
            self.control.phase(Phase::Waiting);
            wait(self.timer, &self.control, &mut last, deadline).await?;
            if tick == Tick::Idle {
                delay = delay.saturating_mul(2).min(self.cadence.max_idle_ms);
            }
        }
    }
}

fn add(now: u64, duration: u64) -> Result<u64> {
    now.checked_add(duration).ok_or_else(|| E::Expired.into())
}

fn checked_now(timer: &dyn MonotonicTimer, last: &mut u64) -> Result<u64> {
    let now = timer.now_ms();
    if now < *last {
        return Err(E::Expired.into());
    }
    *last = now;
    Ok(now)
}

async fn bounded_tick<T>(
    timer: &dyn MonotonicTimer,
    control: &DaemonControl,
    last: &mut u64,
    deadline: u64,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut tick = std::pin::pin!(future);
    let mut timeout = timer.sleep_until(deadline);
    poll_fn(|cx| {
        control.register(cx.waker());
        if control.stopped() {
            return Poll::Ready(Err(E::Cancelled.into()));
        }
        if checked_now(timer, last)? >= deadline {
            return Poll::Ready(Err(E::Expired.into()));
        }
        if let Poll::Ready(result) = tick.as_mut().poll(cx) {
            if checked_now(timer, last)? >= deadline {
                return Poll::Ready(Err(E::Expired.into()));
            }
            if control.stopped() {
                return Poll::Ready(Err(E::Cancelled.into()));
            }
            return Poll::Ready(result);
        }
        match timeout.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                result?;
                let now = checked_now(timer, last)?;
                Poll::Ready(Err(if now >= deadline {
                    E::Expired.into()
                } else {
                    E::Unavailable.into()
                }))
            }
        }
    })
    .await
}

async fn wait(
    timer: &dyn MonotonicTimer,
    control: &DaemonControl,
    last: &mut u64,
    deadline: u64,
) -> Result<()> {
    let mut sleep = timer.sleep_until(deadline);
    poll_fn(|cx| {
        control.register(cx.waker());
        if control.stopped() || checked_now(timer, last)? >= deadline {
            return Poll::Ready(Ok(()));
        }
        match sleep.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                result?;
                if checked_now(timer, last)? < deadline {
                    return Poll::Ready(Err(E::Unavailable.into()));
                }
                Poll::Ready(Ok(()))
            }
        }
    })
    .await
}
