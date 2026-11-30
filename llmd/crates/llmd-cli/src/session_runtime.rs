//! Trusted local composition helpers. No wire-selected backend or launch path.
use llmd_agent::{
    scheduler::{routing::StatInput, MutationIds},
    session::{SessionBinding, SessionReceiptSource, SessionState, SessionStore},
    v2::{AuthorizedIntent, ModuleV2, OutputSinkV2, TransportV2},
    BoxFuture, Clock,
};
use llmd_files::finite_stat::FiniteStat;
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, RequestId};
use llmd_store::v2::SqliteStoreV2;
use llmd_transport::HttpsTransport;

/// Construct from the same trusted TLS actor/agent configuration and SQLite
/// authority used by Scheduler. No historical heartbeat refresh or mutation
/// retry. SessionGrant owns the actual activation transaction.
pub struct OpeningReceipts<'a> {
    transport: &'a HttpsTransport,
    store: &'a SqliteStoreV2,
    clock: &'a dyn Clock,
    ids: &'a dyn MutationIds,
    actor: RequestId,
    agent: AgentId,
}

impl<'a> OpeningReceipts<'a> {
    pub fn new(
        transport: &'a HttpsTransport,
        store: &'a SqliteStoreV2,
        clock: &'a dyn Clock,
        ids: &'a dyn MutationIds,
        actor: RequestId,
        agent: AgentId,
    ) -> Self {
        Self {
            transport,
            store,
            clock,
            ids,
            actor,
            agent,
        }
    }
}

impl SessionReceiptSource for OpeningReceipts<'_> {
    fn receipt<'a>(
        &'a self,
        binding: &'a SessionBinding,
        completion: &'a w::DeviceRequest<w::Mutation>,
    ) -> BoxFuture<'a, Option<w::Receipt>> {
        Box::pin(async move {
            if binding.actor != self.actor || binding.opening.request.agent_id != self.agent {
                return Err(E::Forbidden.into());
            }
            binding.check_completion(completion)?;
            let record = self.store.lookup(binding).await?;
            record.validate()?;
            if record.binding != *binding
                || record.state != SessionState::LivePendingAck
                || record.completion.as_ref() != Some(completion)
            {
                return Err(E::Conflict.into());
            }
            let now = self.clock.now();
            let request = w::DeviceRequest {
                protocol_version: w::VERSION,
                request_id: self.ids.next_id()?,
                agent_id: self.agent.clone(),
                deadline: binding.lifetime.limit(now.saturating_add(5_000)),
                payload: w::ReceiptQuery {
                    route: completion.payload.route(),
                    original_request_id: completion.request_id.clone(),
                    job_id: Some(binding.opening.request.job_id.clone()),
                    lease: Some(binding.opening.lease.clone()),
                },
            };
            request.validate_at(now)?;
            let reply = self.transport.receipt_v2(request.clone()).await?;
            reply.validate_for(&request)?;
            request.validate_at(self.clock.now())?;
            let w::ReceiptLookup::Found(receipt) = reply.payload else {
                return Ok(None);
            };
            receipt.validate_query(&request)?;
            record.check_ack(&receipt)?;
            Ok(Some(*receipt))
        })
    }
}

/// Real rooted, finite FilesStat adapter. The caller runs the scheduler on
/// its own blocking-capable lane; no arbitrary path or offline dispatcher.
pub struct StatModule(pub FiniteStat);

impl ModuleV2 for StatModule {
    type Input = StatInput;
    type Output = w::OperationResult;

    fn execute<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        input: StatInput,
        _: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, Self::Output> {
        Box::pin(async move { self.0.stat(intent, &input.root, &input.path) })
    }
}

/// Explicit fixed, synthetic session client; never system broker activation.
pub mod fixture;
mod heartbeat;
/// Staged system broker composition; activation remains denied.
pub mod system;
