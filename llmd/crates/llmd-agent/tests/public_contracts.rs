//! Downstream-style implementations of public traits; no production adapters.
use llmd_agent::*;
use llmd_protocol::*;
use llmd_security::*;
use std::{
    future::Future,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

struct NoopWake;
impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}

// Fixtures must finish immediately; no executor or network is required.
fn ready<T>(mut future: BoxFuture<'_, T>) -> Result<T> {
    let waker = Waker::from(Arc::new(NoopWake));
    let mut context = Context::from_waker(&waker);
    match Future::poll(future.as_mut(), &mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly pending"),
    }
}

struct TestClock;
impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        100
    }
}

struct Sink;
impl OutputSink for Sink {
    fn emit(&self, chunk: OutputChunk) -> BoxFuture<'_, ()> {
        Box::pin(async move { chunk.validate() })
    }
}

struct TestModule;
impl Module for TestModule {
    type Input = String;
    type Output = usize;

    fn execute<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        input: String,
        output: &'a dyn OutputSink,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            context.checkpoint()?;
            let len = input.len();
            output
                .emit(OutputChunk {
                    seq: 0,
                    stream: Stream::Stdout,
                    text: input,
                    truncated: false,
                })
                .await?;
            Ok(len)
        })
    }
}

struct Supervisor;
impl ProcessContainment for Supervisor {
    type Handle = u64;
    type Spec = ();

    fn start<'a>(&'a self, context: &'a ExecutionContext<'a>, _: ()) -> BoxFuture<'a, u64> {
        Box::pin(async move {
            context.checkpoint()?;
            Ok(1)
        })
    }

    fn state<'a>(&'a self, _: &'a u64) -> BoxFuture<'a, ContainmentState> {
        Box::pin(async { Ok(ContainmentState::Running) })
    }

    fn stop<'a>(&'a self, _: &'a u64) -> BoxFuture<'a, ContainmentState> {
        Box::pin(async { Ok(ContainmentState::Unknown) })
    }
}

#[test]
fn external_module_and_containment_contract() {
    let req: Request = decode(include_bytes!("../../../tests/fixtures/echo-request.json")).unwrap();
    let clock = TestClock;
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let ctx = ExecutionContext::for_offline_fixture(&req, &clock, &control, &cancellation);
    let module: &dyn Module<Input = String, Output = usize> = &TestModule;
    assert_eq!(ctx.request_id(), &req.request_id);
    assert_eq!(ctx.job_id(), &req.job_id);
    assert_eq!(ctx.agent_id(), &req.agent_id);
    assert_eq!(ctx.deadline(), 200);
    assert_eq!(
        ready(module.execute(&ctx, "fixture".into(), &Sink)).unwrap(),
        7
    );
    let supervisor: &dyn ProcessContainment<Handle = u64, Spec = ()> = &Supervisor;
    let handle = ready(supervisor.start(&ctx, ())).unwrap();
    assert_eq!(
        ready(supervisor.state(&handle)).unwrap(),
        ContainmentState::Running
    );
    assert_eq!(
        ready(supervisor.stop(&handle)).unwrap(),
        ContainmentState::Unknown
    );
    cancellation.request();
    assert_eq!(
        ready(module.execute(&ctx, "fixture".into(), &Sink))
            .unwrap_err()
            .code,
        ErrorCode::Cancelled
    );
}

struct FakeTransport;
impl Transport for FakeTransport {
    fn heartbeat(
        &self,
        request: DeviceRequest<Heartbeat>,
    ) -> BoxFuture<'_, DeviceResponse<HeartbeatAck>> {
        Box::pin(async move {
            request.validate_header(100)?;
            request.payload.validate()?;
            Ok(DeviceResponse {
                protocol_version: VERSION,
                request_id: request.request_id,
                agent_id: request.agent_id,
                payload: HeartbeatAck {
                    server_time: 100,
                    cancel_jobs: vec![],
                },
            })
        })
    }

    fn claim(&self, _: DeviceRequest<Claim>) -> BoxFuture<'_, DeviceResponse<Claimed>> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }

    fn events(&self, _: DeviceRequest<JobEvent>) -> BoxFuture<'_, DeviceResponse<Ack>> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }

    fn complete(&self, _: DeviceRequest<Completion>) -> BoxFuture<'_, DeviceResponse<Ack>> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
}

struct FakeStore;
impl JobStore for FakeStore {
    fn record_intent(&self, _: LeasedJob) -> BoxFuture<'_, IntentDecision> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }

    fn append_event(&self, _: JobEvent) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }

    fn record_completion(&self, _: Completion) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }

    fn state(&self, _: JobId) -> BoxFuture<'_, Option<JobState>> {
        Box::pin(async { Ok(None) })
    }

    fn recover_incomplete(&self) -> BoxFuture<'_, Vec<RecoveryRecord>> {
        Box::pin(async { Ok(vec![]) })
    }

    fn pending_delivery(&self, limit: u16) -> BoxFuture<'_, Vec<PendingDelivery>> {
        Box::pin(async move {
            if !(1..=MAX_DELIVERY_BATCH).contains(&limit) {
                return Err(ErrorCode::InvalidRequest.into());
            }
            Ok(vec![])
        })
    }

    fn acknowledge_delivery(&self, _: RequestId) -> BoxFuture<'_, ()> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
}

#[test]
fn external_transport_and_store_contract() {
    let transport: &dyn Transport = &FakeTransport;
    let request = DeviceRequest {
        protocol_version: VERSION,
        request_id: RequestId::new("r").unwrap(),
        agent_id: AgentId::new("a").unwrap(),
        deadline: 200,
        payload: Heartbeat {
            capabilities: vec![OperationKind::Ping],
            accepting: false,
        },
    };
    let response = ready(transport.heartbeat(request.clone())).unwrap();
    response.validate_for(&request).unwrap();
    response.payload.validate().unwrap();
    let store: &dyn JobStore = &FakeStore;
    assert!(ready(store.recover_incomplete()).unwrap().is_empty());
    assert!(ready(store.pending_delivery(1)).unwrap().is_empty());
    assert!(ready(store.pending_delivery(0)).is_err());
    assert!(ready(store.pending_delivery(MAX_DELIVERY_BATCH + 1)).is_err());
}
