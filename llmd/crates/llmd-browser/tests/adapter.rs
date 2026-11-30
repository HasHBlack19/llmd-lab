use llmd_agent::{
    BoxFuture, Clock, ContainmentState, ExecutionContext, Module, OutputSink, ProcessContainment,
};
use llmd_browser::{
    Action, BrowserAdapter, BrowserJob, FixturePolicy, Observation, WorkerIo, WorkerSpec, MAX_DOM,
    MAX_REPLY,
};
use llmd_protocol::{
    AgentId, ErrorCode, JobId, Operation, OutputChunk, Request, RequestId, Result, VERSION,
};
use llmd_security::{Cancellation, Control};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll, Wake, Waker},
};

struct Noop;
impl Wake for Noop {
    fn wake(self: Arc<Self>) {}
}
fn ready<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(Noop));
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("mock must complete synchronously"),
    }
}
struct Now;
impl Clock for Now {
    fn now(&self) -> u64 {
        1
    }
}
struct Sink;
impl OutputSink for Sink {
    fn emit(&self, _: OutputChunk) -> BoxFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}
#[derive(Default)]
struct Counters {
    start: AtomicUsize,
    exchange: AtomicUsize,
    stop: AtomicUsize,
}
struct Supervisor {
    counters: Arc<Counters>,
    stopped: bool,
}
impl ProcessContainment for Supervisor {
    type Handle = ();
    type Spec = ();
    fn start<'a>(&'a self, _: &'a ExecutionContext<'a>, _: ()) -> BoxFuture<'a, ()> {
        self.counters.start.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
    fn state<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, ContainmentState> {
        Box::pin(async move {
            Ok(if self.stopped {
                ContainmentState::Stopped
            } else {
                ContainmentState::Unknown
            })
        })
    }
    fn stop<'a>(&'a self, _: &'a ()) -> BoxFuture<'a, ContainmentState> {
        self.counters.stop.fetch_add(1, Ordering::SeqCst);
        self.state(&())
    }
}
struct Spec;
impl WorkerSpec<()> for Spec {
    fn fixture_spec(&self, _: &FixturePolicy, _: u32) -> Result<()> {
        Ok(())
    }
}
struct Io {
    counters: Arc<Counters>,
    reply: Result<Vec<u8>>,
    cancel: Option<Cancellation>,
}
impl WorkerIo<()> for Io {
    fn exchange<'a>(
        &'a self,
        _: &'a ExecutionContext<'a>,
        _: &'a (),
        request: Vec<u8>,
        _: u32,
        max: usize,
    ) -> BoxFuture<'a, Vec<u8>> {
        self.counters.exchange.fetch_add(1, Ordering::SeqCst);
        assert_eq!(max, MAX_REPLY);
        assert!(serde_json::from_slice::<BrowserJob>(&request).is_ok());
        if let Some(token) = &self.cancel {
            token.request();
        }
        Box::pin(async move { self.reply.clone() })
    }
}
fn policy() -> FixturePolicy {
    FixturePolicy::new(4321).unwrap()
}
fn url() -> String {
    "http://127.0.0.1:4321/fixture".into()
}
fn job() -> BrowserJob {
    BrowserJob {
        timeout_ms: 1000,
        actions: vec![Action::Navigate { url: url() }, Action::Inspect],
    }
}
fn reply() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"status":"ok","observations":[{"kind":"navigated","url":url()},{"kind":"dom","text":"fixture","truncated":false}]})).unwrap()
}
fn execute(
    job: BrowserJob,
    response: Result<Vec<u8>>,
    stopped: bool,
    before: bool,
    during: bool,
) -> (Result<Vec<Observation>>, Arc<Counters>) {
    let counters = Arc::new(Counters::default());
    let cancellation = Cancellation::default();
    if before {
        cancellation.request();
    }
    let adapter = BrowserAdapter::new(
        Supervisor {
            counters: counters.clone(),
            stopped,
        },
        Io {
            counters: counters.clone(),
            reply: response,
            cancel: during.then(|| cancellation.clone()),
        },
        Spec,
        policy(),
    );
    let request = Request {
        protocol_version: VERSION,
        request_id: RequestId::new("r").unwrap(),
        agent_id: AgentId::new("a").unwrap(),
        job_id: JobId::new("j").unwrap(),
        deadline: 1000,
        operation: Operation::Ping,
    };
    let control = Control::enabled_for_offline();
    let context = ExecutionContext::for_offline_fixture(&request, &Now, &control, &cancellation);
    (ready(adapter.execute(&context, job, &Sink)), counters)
}
#[test]
fn narrow_url_allowlist() {
    assert!(policy().permits(&url()));
    for bad in [
        "file:///etc/passwd",
        "https://127.0.0.1:4321/",
        "http://localhost:4321/",
        "http://127.0.0.1:43210/",
        "http://127.0.0.1:4321@evil.invalid/",
        "http://127.0.0.1:4321/../x",
        "http://127.0.0.1:4321/%2e%2e",
        "http://127.0.0.1:4321//x",
        "http://127.0.0.1:4321/x?y",
        "http://127.0.0.1:4321/x\n",
        "data:text/html,hello",
        "http://169.254.169.254/",
    ] {
        assert!(!policy().permits(bad), "{bad}");
    }
}
#[test]
fn success_requires_cleanup() {
    let (result, c) = execute(job(), Ok(reply()), true, false, false);
    assert_eq!(result.unwrap().len(), 2);
    assert_eq!(c.start.load(Ordering::SeqCst), 1);
    assert_eq!(c.stop.load(Ordering::SeqCst), 1);
    let (result, c) = execute(job(), Ok(reply()), false, false, false);
    assert_eq!(result.unwrap_err().code, ErrorCode::UnknownOutcome);
    assert_eq!(c.stop.load(Ordering::SeqCst), 1);
}
#[test]
fn cancellation_before_and_during() {
    let (result, c) = execute(job(), Ok(reply()), true, true, false);
    assert_eq!(result.unwrap_err().code, ErrorCode::Cancelled);
    assert_eq!(c.start.load(Ordering::SeqCst), 0);
    let (result, c) = execute(job(), Ok(reply()), true, false, true);
    assert_eq!(result.unwrap_err().code, ErrorCode::Cancelled);
    assert_eq!(c.stop.load(Ordering::SeqCst), 1);
}
#[test]
fn exchange_failure_never_retries_and_stops() {
    let (result, c) = execute(job(), Err(ErrorCode::TimedOut.into()), true, false, false);
    assert_eq!(result.unwrap_err().code, ErrorCode::TimedOut);
    assert_eq!(c.exchange.load(Ordering::SeqCst), 1);
    assert_eq!(c.stop.load(Ordering::SeqCst), 1);
}
#[test]
fn rejects_bad_job_before_start() {
    let mut j = job();
    j.actions.push(Action::Click {
        selector: "".into(),
    });
    let (result, c) = execute(j, Ok(reply()), true, false, false);
    assert_eq!(result.unwrap_err().code, ErrorCode::InvalidRequest);
    assert_eq!(c.start.load(Ordering::SeqCst), 0);
}
#[test]
fn rejects_oversize_and_mismatched_reply() {
    let (result, _) = execute(job(), Ok(vec![b'x'; MAX_REPLY + 1]), true, false, false);
    assert_eq!(result.unwrap_err().code, ErrorCode::QuotaExceeded);
    let bad = serde_json::to_vec(&serde_json::json!({"status":"ok","observations":[
        {"kind":"navigated","url":url()},{"kind":"dom","text":"x".repeat(MAX_DOM+1),"truncated":false}
    ]})).unwrap();
    let (result, _) = execute(job(), Ok(bad), true, false, false);
    assert_eq!(result.unwrap_err().code, ErrorCode::UnknownOutcome);
}
#[test]
fn malformed_png_rejected() {
    let png = Observation::Png {
        base64: "YWJj".into(),
        sha256: "0".repeat(64),
        bytes: 3,
        width: 800,
        height: 600,
    };
    assert!(png.png_bytes().is_err());
}
