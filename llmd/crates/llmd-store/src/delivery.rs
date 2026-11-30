//! One ordered durable delivery attempt per tick; no automatic mutation resend.
use crate::v2::SqliteStoreV2;
use llmd_agent::v2::{DurableStoreV2, TransportV2};
use llmd_protocol::{v2 as w, ErrorCode as E, RequestId, Result};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryStatus {
    Idle,
    Delivered,
    Unknown { retry_after: Duration },
}

/// In-process backoff; restart resets timing, never the durable send marker.
/// Drive from one serialized scheduler; no detached/background execution.
#[derive(Default)]
pub struct DeliveryWorker {
    failures: u8,
    not_before: u64,
}
impl DeliveryWorker {
    pub async fn tick(
        &mut self,
        store: &SqliteStoreV2,
        transport: &dyn TransportV2,
        actor: RequestId,
        now: u64,
        lookup_id: RequestId,
        check_control: impl Fn() -> Result<()>,
    ) -> Result<DeliveryStatus> {
        check_control()?;
        if now < self.not_before {
            return Ok(DeliveryStatus::Unknown {
                retry_after: Duration::from_millis(self.not_before - now),
            });
        }
        let Some(original) = store.next_delivery(&actor)? else {
            *self = Self::default();
            return Ok(DeliveryStatus::Idle);
        };
        self.failures = self.failures.saturating_add(1).min(8);
        let delay = 250 * (1 << self.failures);
        self.not_before = now.saturating_add(delay);
        // Only the direct scheduler may send a new claim and admit its reply.
        // Recovery can look up a claim but never create fresh authority.
        if !matches!(&original.payload, w::Mutation::Claim(_))
            && now < original.deadline
            && store.begin_attempt(actor.clone(), original.clone()).await?
        {
            check_control()?;
            store.check_send_deadline(&original)?;
            if let Ok(receipt) = send(transport, &original).await {
                store.acknowledge_receipt(receipt).await?;
                *self = Self::default();
                return Ok(DeliveryStatus::Delivered);
            }
        }
        check_control()?;
        let (job_id, lease) = match original.payload.scope() {
            Some((id, lease)) => (Some(id.clone()), Some(lease.clone())),
            None => (None, None),
        };
        let lookup = w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: lookup_id,
            agent_id: original.agent_id.clone(),
            deadline: now
                .checked_add(5_000)
                .filter(|n| *n <= w::MAX_SAFE)
                .ok_or(E::Expired)?,
            payload: w::ReceiptQuery {
                route: original.payload.route(),
                original_request_id: original.request_id.clone(),
                job_id,
                lease,
            },
        };
        if let Ok(response) = transport.receipt_v2(lookup.clone()).await {
            if response.validate_for(&lookup).is_ok() {
                if let w::ReceiptLookup::Found(receipt) = response.payload {
                    if receipt.validate_query(&lookup).is_ok()
                        && receipt.validate_original(&original).is_ok()
                    {
                        store.acknowledge_receipt(*receipt).await?;
                        *self = Self::default();
                        return Ok(DeliveryStatus::Delivered);
                    }
                }
            }
        }
        Ok(DeliveryStatus::Unknown {
            retry_after: Duration::from_millis(delay),
        })
    }
}

async fn send(
    transport: &dyn TransportV2,
    original: &w::DeviceRequest<w::Mutation>,
) -> Result<w::Receipt> {
    macro_rules! dispatch {
        ($body:expr, $method:ident, $variant:ident) => {{
            let request = w::DeviceRequest {
                protocol_version: original.protocol_version,
                request_id: original.request_id.clone(),
                agent_id: original.agent_id.clone(),
                deadline: original.deadline,
                payload: $body.clone(),
            };
            let reply = transport.$method(request.clone()).await?;
            reply.validate_for(&request)?;
            w::DeviceResponse {
                protocol_version: reply.protocol_version,
                request_id: reply.request_id,
                agent_id: reply.agent_id,
                payload: w::MutationReply::$variant(reply.payload),
            }
        }};
    }
    let reply = match &original.payload {
        w::Mutation::Heartbeat(v) => dispatch!(v, heartbeat_v2, Heartbeat),
        w::Mutation::Claim(v) => dispatch!(v, claim_v2, Claim),
        w::Mutation::Events(v) => dispatch!(v, events_v2, Events),
        w::Mutation::Complete(v) => dispatch!(v, complete_v2, Complete),
        w::Mutation::Renew(v) => dispatch!(v, renew_v2, Renew),
        w::Mutation::Reconcile(v) => dispatch!(v, reconcile_v2, Reconcile),
    };
    let receipt = w::Receipt {
        original: original.clone(),
        reply,
    };
    receipt.validate_original(original)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use llmd_agent::{BoxFuture, Clock};
    use llmd_protocol::AgentId;
    use std::{
        future::Future,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
        task::{Context, Poll, Wake, Waker},
    };

    struct TestClock;
    impl Clock for TestClock {
        fn now(&self) -> u64 {
            100
        }
    }
    struct Noop;
    impl Wake for Noop {
        fn wake(self: Arc<Self>) {}
    }
    fn ready<T>(future: impl Future<Output = Result<T>>) -> T {
        let mut future = Box::pin(future);
        let waker = Waker::from(Arc::new(Noop));
        match future.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(r) => r.unwrap(),
            Poll::Pending => panic!("fixture unexpectedly pending"),
        }
    }
    fn id(s: &str) -> RequestId {
        RequestId::new(s).unwrap()
    }

    #[derive(Default)]
    struct LostReply {
        sends: AtomicUsize,
        lookups: AtomicUsize,
        receipt: Mutex<Option<w::Receipt>>,
    }

    macro_rules! unsupported {
        ($method:ident, $input:ty, $output:ty) => {
            fn $method(
                &self,
                _: w::DeviceRequest<$input>,
            ) -> BoxFuture<'_, w::DeviceResponse<$output>> {
                Box::pin(async { Err(E::Unavailable.into()) })
            }
        };
    }

    impl TransportV2 for LostReply {
        fn heartbeat_v2(
            &self,
            r: w::DeviceRequest<w::Heartbeat>,
        ) -> BoxFuture<'_, w::DeviceResponse<w::HeartbeatAck>> {
            Box::pin(async move {
                self.sends.fetch_add(1, Ordering::SeqCst);
                let receipt = w::Receipt {
                    original: w::DeviceRequest {
                        protocol_version: r.protocol_version,
                        request_id: r.request_id.clone(),
                        agent_id: r.agent_id.clone(),
                        deadline: r.deadline,
                        payload: w::Mutation::Heartbeat(r.payload),
                    },
                    reply: w::DeviceResponse {
                        protocol_version: w::VERSION,
                        request_id: r.request_id,
                        agent_id: r.agent_id,
                        payload: w::MutationReply::Heartbeat(w::HeartbeatAck {
                            server_time: 100,
                            cancel_jobs: vec![],
                        }),
                    },
                };
                *self.receipt.lock().unwrap() = Some(receipt);
                Err(E::UnknownOutcome.into())
            })
        }
        fn receipt_v2(
            &self,
            r: w::DeviceRequest<w::ReceiptQuery>,
        ) -> BoxFuture<'_, w::DeviceResponse<w::ReceiptLookup>> {
            Box::pin(async move {
                let n = self.lookups.fetch_add(1, Ordering::SeqCst);
                let stored = self.receipt.lock().unwrap().clone();
                let payload = match (n, stored) {
                    (0, _) | (_, None) => w::ReceiptLookup::Missing,
                    (_, Some(mut receipt)) => {
                        if n == 1 {
                            receipt.original.deadline += 1;
                        }
                        w::ReceiptLookup::Found(Box::new(receipt))
                    }
                };
                Ok(w::DeviceResponse {
                    protocol_version: w::VERSION,
                    request_id: r.request_id,
                    agent_id: r.agent_id,
                    payload,
                })
            })
        }
        unsupported!(claim_v2, w::Claim, w::Claimed);
        unsupported!(events_v2, w::JobEvent, w::Ack);
        unsupported!(complete_v2, w::Completion, w::Ack);
        unsupported!(renew_v2, w::Renew, w::RenewGrant);
        unsupported!(reconcile_v2, w::Reconcile, w::ReconcileAck);
    }

    #[test]
    fn lost_reply_restart_backoff_and_wrong_receipt_never_resend() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("delivery.sqlite");
        let agent = AgentId::new("agent").unwrap();
        let request = w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: id("stable"),
            agent_id: agent.clone(),
            deadline: 1000,
            payload: w::Mutation::Heartbeat(w::Heartbeat {
                capabilities: vec![],
                accepting: false,
            }),
        };
        let transport = LostReply::default();
        let mut worker = DeliveryWorker::default();
        {
            let store = SqliteStoreV2::open(&path, agent.clone(), Arc::new(TestClock)).unwrap();
            assert!(ready(store.claim_ready(id("actor"), agent.clone())));
            ready(store.persist_mutation(request.clone()));
            assert!(matches!(
                ready(
                    worker.tick(&store, &transport, id("actor"), 100, id("lookup-1"), || Ok(
                        ()
                    ))
                ),
                DeliveryStatus::Unknown { .. }
            ));
            assert!(matches!(
                ready(
                    worker.tick(&store, &transport, id("actor"), 200, id("lookup-2"), || Ok(
                        ()
                    ))
                ),
                DeliveryStatus::Unknown { .. }
            ));
            assert_eq!(transport.lookups.load(Ordering::SeqCst), 1);
        }
        let store = SqliteStoreV2::open(path, agent, Arc::new(TestClock)).unwrap();
        let mut worker = DeliveryWorker::default();
        assert!(matches!(
            ready(
                worker.tick(&store, &transport, id("actor"), 700, id("lookup-3"), || Ok(
                    ()
                ))
            ),
            DeliveryStatus::Unknown { .. }
        ));
        assert_eq!(ready(store.pending_mutations(1)), vec![request.clone()]);
        assert_eq!(
            ready(worker.tick(
                &store,
                &transport,
                id("actor"),
                1300,
                id("lookup-4"),
                || Ok(())
            )),
            DeliveryStatus::Delivered
        );
        assert_eq!(transport.sends.load(Ordering::SeqCst), 1);
        assert!(ready(store.pending_mutations(1)).is_empty());
        assert_eq!(
            store
                .receipt_by_id(&request.request_id)
                .unwrap()
                .unwrap()
                .original,
            request
        );
    }

    #[test]
    fn scheduler_mark_and_restart_never_send_again_even_when_receipt_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("scheduler.sqlite");
        let agent = AgentId::new("agent").unwrap();
        let request = w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: id("scheduler-mark"),
            agent_id: agent.clone(),
            deadline: 1000,
            payload: w::Mutation::Heartbeat(w::Heartbeat {
                capabilities: vec![],
                accepting: false,
            }),
        };
        let transport = LostReply::default();
        {
            let store = SqliteStoreV2::open(&path, agent.clone(), Arc::new(TestClock)).unwrap();
            assert!(ready(store.claim_ready(id("actor"), agent.clone())));
            ready(store.persist_mutation(request.clone()));
            assert!(ready(store.begin_attempt(id("actor"), request.clone())));
            // Simulate a dropped scheduler after the marker but before send.
        }
        let store = SqliteStoreV2::open(path, agent.clone(), Arc::new(TestClock)).unwrap();
        let mut worker = DeliveryWorker::default();
        for now in [100, 700, 1800] {
            assert!(matches!(
                ready(worker.tick(
                    &store,
                    &transport,
                    id("actor"),
                    now,
                    id("lookup"),
                    || Ok(())
                )),
                DeliveryStatus::Unknown { .. }
            ));
        }
        assert_eq!(transport.sends.load(Ordering::SeqCst), 0);
        assert_eq!(transport.lookups.load(Ordering::SeqCst), 3);
        assert_eq!(ready(store.pending_mutations(1)), vec![request]);
        assert!(!ready(store.claim_ready(id("actor"), agent)));
    }

    #[test]
    fn control_interruption_after_marker_is_unknown_and_never_resends() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("interrupt.sqlite");
        let agent = AgentId::new("agent").unwrap();
        let store = SqliteStoreV2::open(path, agent.clone(), Arc::new(TestClock)).unwrap();
        assert!(ready(store.claim_ready(id("actor"), agent)));
        let request = w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: id("interrupt"),
            agent_id: AgentId::new("agent").unwrap(),
            deadline: 1000,
            payload: w::Mutation::Heartbeat(w::Heartbeat {
                capabilities: vec![],
                accepting: false,
            }),
        };
        ready(store.persist_mutation(request.clone()));
        let transport = LostReply::default();
        let mut worker = DeliveryWorker::default();
        let checks = AtomicUsize::new(0);
        let result = worker.tick(&store, &transport, id("actor"), 100, id("lookup"), || {
            if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err(E::Cancelled.into())
            }
        });
        let mut result = Box::pin(result);
        let waker = Waker::from(Arc::new(Noop));
        assert!(matches!(
            result.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(_))
        ));
        drop(result);
        assert!(!ready(store.begin_attempt(id("actor"), request)));
        assert_eq!(transport.sends.load(Ordering::SeqCst), 0);
    }
}
