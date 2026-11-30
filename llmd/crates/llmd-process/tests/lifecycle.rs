use llmd_agent::{BoxFuture, Clock, ContainmentState, ExecutionContext, ProcessContainment};
use llmd_process::{
    Backend, Denied, Handle, Limits, Observation, Owner, Profile, Scope, Spec, Supervisor,
};
use llmd_protocol::{
    AgentId, ErrorCode, JobId, Operation, Request, RequestId, Result, Timestamp, VERSION,
};
use llmd_security::{Cancellation, Control};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        self.0.load(Ordering::SeqCst)
    }
}
impl TestClock {
    fn set(&self, time: u64) {
        self.0.store(time, Ordering::SeqCst);
    }
}

struct Noop;
impl Wake for Noop {
    fn wake(self: Arc<Self>) {}
}

fn ready<T>(mut future: BoxFuture<'_, T>) -> Result<T> {
    let waker = Waker::from(Arc::new(Noop));
    let mut context = Context::from_waker(&waker);
    match Future::poll(future.as_mut(), &mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly pending"),
    }
}

fn request(job: &str) -> Request {
    Request {
        protocol_version: VERSION,
        request_id: RequestId::new(format!("req-{job}")).unwrap(),
        agent_id: AgentId::new("fixture-agent").unwrap(),
        job_id: JobId::new(job).unwrap(),
        deadline: 10_000,
        operation: Operation::Ping,
    }
}

fn spec() -> Spec {
    Spec::new(
        Profile::Terminal,
        Limits {
            memory_bytes: 32 * 1024 * 1024,
            tasks: 8,
            cpu_millis_per_second: 500,
            runtime_ms: 5_000,
        },
    )
    .unwrap()
}

/// Model of an exclusive scope, not a claim about actual kernel isolation.
/// root and descendants are independent; setsid does not remove a task from
/// this mock cgroup. escaped represents an unverified migration/attestation.
#[derive(Default)]
struct Fixture {
    root: bool,
    descendants: u32,
    escaped: bool,
    sealed: bool,
    launch_error: bool,
    kill_pending: bool,
    kill_error: bool,
    observe_error: bool,
    cleanup_error: bool,
    unavailable: bool,
    launches: usize,
    kills: usize,
    cleanups: usize,
    budget_ms: u128,
}

#[derive(Clone, Default)]
struct FakeBackend(Arc<Mutex<Fixture>>);
struct FakeScope(Arc<Mutex<Fixture>>);

impl Backend for FakeBackend {
    type Scope = FakeScope;

    fn prepare(&self, _: &Owner, _: &Spec) -> Result<FakeScope> {
        let mut f = self.0.lock().unwrap();
        if f.unavailable {
            return Err(ErrorCode::Unavailable.into());
        }
        f.sealed = false;
        Ok(FakeScope(self.0.clone()))
    }
}

impl Scope for FakeScope {
    fn launch(&mut self, budget: Duration) -> Result<()> {
        let mut f = self.0.lock().unwrap();
        f.launches += 1;
        f.budget_ms = budget.as_millis();
        f.root = true;
        f.descendants = 1;
        f.sealed = true;
        if f.launch_error {
            Err(ErrorCode::Unavailable.into())
        } else {
            Ok(())
        }
    }

    fn observe(&mut self) -> Result<Observation> {
        let f = self.0.lock().unwrap();
        if f.observe_error {
            return Err(ErrorCode::Unavailable.into());
        }
        if f.escaped || !f.sealed {
            return Ok(Observation::Unknown);
        }
        if f.root || f.descendants != 0 {
            Ok(Observation::Populated)
        } else {
            Ok(Observation::EmptySealed)
        }
    }

    fn kill(&mut self) -> Result<()> {
        let mut f = self.0.lock().unwrap();
        f.kills += 1;
        f.sealed = true;
        if f.kill_error {
            return Err(ErrorCode::Unavailable.into());
        }
        if !f.kill_pending {
            f.root = false;
            f.descendants = 0;
        }
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        let mut f = self.0.lock().unwrap();
        assert!(f.sealed && !f.root && f.descendants == 0 && !f.escaped);
        f.cleanups += 1;
        if f.cleanup_error {
            Err(ErrorCode::Unavailable.into())
        } else {
            Ok(())
        }
    }
}

struct Harness {
    supervisor: Supervisor<FakeBackend, TestClock>,
    backend: FakeBackend,
    clock: TestClock,
    control: Control,
    cancel: Cancellation,
}
impl Harness {
    fn new() -> Self {
        let clock = TestClock::default();
        clock.set(100);
        let backend = FakeBackend::default();
        Self {
            supervisor: Supervisor::new(backend.clone(), clock.clone()),
            backend,
            clock,
            control: Control::enabled_for_offline(),
            cancel: Cancellation::default(),
        }
    }

    fn start(&self, req: &Request) -> Result<Handle> {
        let context =
            ExecutionContext::for_offline_fixture(req, &self.clock, &self.control, &self.cancel);
        ready(self.supervisor.start(&context, spec()))
    }

    fn edit(&self, edit: impl FnOnce(&mut Fixture)) {
        edit(&mut self.backend.0.lock().unwrap());
    }

    fn state(&self, h: &Handle) -> ContainmentState {
        ready(self.supervisor.state(h)).unwrap()
    }

    fn stop(&self, h: &Handle) -> ContainmentState {
        ready(self.supervisor.stop(h)).unwrap()
    }
}

#[test]
fn normal_exit_requires_descendants_gone_and_cleanup() {
    let h = Harness::new();
    let handle = h.start(&request("normal")).unwrap();
    assert_eq!(h.state(&handle), ContainmentState::Running);
    h.edit(|f| f.root = false);
    assert_eq!(h.state(&handle), ContainmentState::Running);
    h.edit(|f| f.descendants = 0);
    assert_eq!(h.state(&handle), ContainmentState::Stopped);
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    h.edit(|f| {
        assert_eq!(f.cleanups, 1);
        assert_eq!(f.kills, 0);
    });
}

#[test]
fn stop_is_idempotent_and_waits_for_descendants() {
    let h = Harness::new();
    let handle = h.start(&request("stop")).unwrap();
    h.edit(|f| {
        f.root = false;
        f.kill_pending = true;
    });
    assert_eq!(h.stop(&handle), ContainmentState::Unknown);
    assert_eq!(h.state(&handle), ContainmentState::Unknown);
    assert_eq!(
        h.start(&request("other")).err().unwrap().code,
        ErrorCode::QuotaExceeded
    );
    h.edit(|f| f.kill_pending = false);
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    h.edit(|f| assert_eq!(f.cleanups, 1));
}

#[test]
fn timeout_sweep_and_deadline_budget() {
    let h = Harness::new();
    let mut req = request("timeout");
    req.deadline = 1_100;
    let handle = h.start(&req).unwrap();
    h.edit(|f| assert!(f.budget_ms > 0 && f.budget_ms <= 1000));
    h.clock.set(1099);
    assert_eq!(h.state(&handle), ContainmentState::Running);
    h.clock.set(1100);
    let states = h.supervisor.sweep().unwrap();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].1, ContainmentState::Stopped);
}

#[test]
fn runtime_budget_caps_longer_request_deadline() {
    let h = Harness::new();
    let handle = h.start(&request("runtime")).unwrap();
    h.edit(|f| assert!(f.budget_ms <= 5000));
    h.clock.set(5100);
    assert_eq!(h.state(&handle), ContainmentState::Stopped);
}

#[test]
fn wrong_owner_cross_supervisor_and_stale_handle() {
    let h = Harness::new();
    let other = Harness::new();
    let handle = h.start(&request("owner")).unwrap();
    let foreign = other.start(&request("owner")).unwrap();
    assert_eq!(
        ready(h.supervisor.stop(&foreign)).unwrap_err().code,
        ErrorCode::Forbidden
    );
    let mut wrong = handle.owner().clone();
    wrong.request = RequestId::new("other").unwrap();
    assert_eq!(
        h.supervisor.check_owner(&handle, &wrong).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert!(h.supervisor.recover_handle(&wrong).unwrap().is_none());
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    h.supervisor.forget(&handle).unwrap();
    let new_handle = h.start(&request("new")).unwrap();
    assert_eq!(
        ready(h.supervisor.stop(&handle)).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(h.state(&new_handle), ContainmentState::Running);
    h.stop(&new_handle);
    other.stop(&foreign);
}

#[test]
fn suspected_escape_never_becomes_stopped_on_pid_exit() {
    let h = Harness::new();
    let handle = h.start(&request("escape")).unwrap();
    h.edit(|f| {
        f.root = false;
        f.descendants = 0;
        f.escaped = true;
    });
    assert_eq!(h.stop(&handle), ContainmentState::Unknown);
    assert_eq!(
        h.supervisor.forget(&handle).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        h.start(&request("other")).err().unwrap().code,
        ErrorCode::QuotaExceeded
    );
    h.edit(|f| assert_eq!(f.cleanups, 0));
}

#[test]
fn missing_containment_denies_without_launch() {
    let h = Harness::new();
    h.edit(|f| f.unavailable = true);
    assert_eq!(
        h.start(&request("no-scope")).err().unwrap().code,
        ErrorCode::Unavailable
    );
    h.edit(|f| assert_eq!(f.launches, 0));
    let req = request("default");
    let ctx = ExecutionContext::for_offline_fixture(&req, &h.clock, &h.control, &h.cancel);
    let denied = Supervisor::new(Denied, h.clock.clone());
    assert_eq!(
        ready(denied.start(&ctx, spec())).err().unwrap().code,
        ErrorCode::Unavailable
    );
}

#[test]
fn ambiguous_launch_is_not_retried_and_recoverable() {
    let h = Harness::new();
    let req = request("ambiguous");
    h.edit(|f| {
        f.launch_error = true;
        f.kill_pending = true;
    });
    assert_eq!(h.start(&req).err().unwrap().code, ErrorCode::UnknownOutcome);
    assert_eq!(h.start(&req).err().unwrap().code, ErrorCode::Conflict);
    let owner = Owner {
        agent: req.agent_id,
        job: req.job_id,
        request: req.request_id,
    };
    let handle = h.supervisor.recover_handle(&owner).unwrap().unwrap();
    h.edit(|f| {
        assert_eq!(f.launches, 1);
        f.kill_pending = false;
    });
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
}

#[test]
fn cleanup_failure_retains_quota_and_retries_cleanup_only() {
    let h = Harness::new();
    let handle = h.start(&request("cleanup")).unwrap();
    h.edit(|f| f.cleanup_error = true);
    assert_eq!(h.stop(&handle), ContainmentState::Unknown);
    assert_eq!(
        h.start(&request("other")).err().unwrap().code,
        ErrorCode::QuotaExceeded
    );
    h.edit(|f| {
        assert_eq!(f.kills, 1);
        f.cleanup_error = false;
    });
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    h.edit(|f| {
        assert_eq!(f.kills, 1);
        assert_eq!(f.cleanups, 2);
    });
}

#[test]
fn quota_duplicate_and_bounded_tombstones() {
    let h = Harness::new();
    let handle = h.start(&request("first")).unwrap();
    assert_eq!(
        h.start(&request("first")).err().unwrap().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        h.start(&request("second")).err().unwrap().code,
        ErrorCode::QuotaExceeded
    );
    assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    for i in 0..31 {
        let handle = h.start(&request(&format!("job-{i}"))).unwrap();
        assert_eq!(h.stop(&handle), ContainmentState::Stopped);
    }
    assert_eq!(
        h.start(&request("overflow")).err().unwrap().code,
        ErrorCode::QuotaExceeded
    );
    h.supervisor.forget(&handle).unwrap();
    let handle = h.start(&request("overflow")).unwrap();
    h.stop(&handle);
}

#[test]
fn bounds_cancellation_disable_and_expiry() {
    let mut limits = spec().limits();
    limits.tasks = 129;
    assert_eq!(
        Spec::new(Profile::Browser, limits).unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    limits = spec().limits();
    limits.memory_bytes = 0;
    assert!(Spec::new(Profile::Browser, limits).is_err());
    limits = spec().limits();
    limits.cpu_millis_per_second = 1001;
    assert!(Spec::new(Profile::Browser, limits).is_err());
    limits = spec().limits();
    limits.runtime_ms = 300_001;
    assert!(Spec::new(Profile::Browser, limits).is_err());

    let h = Harness::new();
    h.cancel.request();
    assert_eq!(
        h.start(&request("cancel")).err().unwrap().code,
        ErrorCode::Cancelled
    );
    let h = Harness::new();
    h.control.disable();
    assert_eq!(
        h.start(&request("disabled")).err().unwrap().code,
        ErrorCode::Forbidden
    );
    let h = Harness::new();
    h.clock.set(10_000);
    assert_eq!(
        h.start(&request("expired")).err().unwrap().code,
        ErrorCode::Expired
    );
    h.edit(|f| assert_eq!(f.launches, 0));
}

#[test]
fn observation_error_and_kill_error_not_success() {
    let h = Harness::new();
    let handle = h.start(&request("error")).unwrap();
    h.edit(|f| {
        f.kill_error = true;
        f.observe_error = true;
    });
    assert_eq!(h.stop(&handle), ContainmentState::Unknown);
    h.edit(|f| {
        f.kill_error = false;
        f.observe_error = false;
    });
    let states = h.supervisor.stop_all().unwrap();
    assert_eq!(states[0].1, ContainmentState::Stopped);
}
