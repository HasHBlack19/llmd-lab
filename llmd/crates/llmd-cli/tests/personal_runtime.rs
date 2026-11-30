//! Contract reproduction only: injected inert claim receipt, no broker or process.
use llmd_agent::{
    v2::{Admission, DurableStoreV2},
    Clock,
};
use llmd_cli::{
    fixture_runtime::{actor, agent},
    local::{DecisionAudit, DecisionEvent, LocalPolicy, PolicyConfig},
};
use llmd_protocol::{v2 as w, ErrorCode, JobId, LeaseId, RequestId, Result};
use llmd_security::{Cancellation, Control};
use llmd_store::v2::SqliteStoreV2;
use std::sync::Arc;

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> u64 {
        100
    }
}
struct Audit;
impl DecisionAudit for Audit {
    fn record(&self, _: DecisionEvent<'_>) -> Result<()> {
        Ok(())
    }
}

#[test]
fn live_terminal_scope_blocks_completion_and_next_claim() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FixedClock);
    let store =
        SqliteStoreV2::open(dir.path().join("repro.sqlite"), agent(), clock.clone()).unwrap();
    let control = Control::enabled_for_offline();
    let cancellation = Cancellation::default();
    let operation = w::Operation::TerminalOpen {
        profile_id: RequestId::new("personal-shell").unwrap(),
        rows: 24,
        cols: 80,
        ttl_ms: 1_000,
    };
    let policy = LocalPolicy::new(
        PolicyConfig {
            actor: actor(),
            agent: agent(),
            server_port: 12345,
            expires_at: 10_000,
            max_jobs: 1,
            operations: vec![operation.clone()],
        },
        &agent(),
        12345,
        clock.as_ref(),
        &Audit,
        control.clone(),
    )
    .unwrap();
    let device = agent();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let job = w::LeasedJob {
            request: w::Request {
                protocol_version: w::VERSION,
                request_id: RequestId::new("fixture-request").unwrap(),
                agent_id: device.clone(),
                job_id: JobId::new("fixture-job").unwrap(),
                deadline: 5_000,
                operation,
            },
            lease: w::Lease {
                lease_id: LeaseId::new("fixture-lease").unwrap(),
                fencing_token: 1,
                expires_at: 4_000,
            },
        };
        let claim = w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: RequestId::new("fixture-claim").unwrap(),
            agent_id: device.clone(),
            deadline: 2_000,
            payload: w::Mutation::Claim(w::Claim { limit: 1 }),
        };
        assert!(store.claim_ready(actor(), device.clone()).await.unwrap());
        store.persist_mutation(claim.clone()).await.unwrap();
        assert!(store.begin_attempt(actor(), claim.clone()).await.unwrap());
        // Test-only injected reply. This is not a live server or scope proof.
        store
            .acknowledge_live_claim(
                actor(),
                w::Receipt {
                    original: claim.clone(),
                    reply: w::DeviceResponse {
                        protocol_version: w::VERSION,
                        request_id: claim.request_id,
                        agent_id: device.clone(),
                        payload: w::MutationReply::Claim(w::Claimed {
                            jobs: vec![job.clone()],
                        }),
                    },
                },
            )
            .await
            .unwrap();
        let admission = Admission {
            agent: &device,
            policy: &policy,
            store: &store,
            clock: clock.as_ref(),
            control: &control,
            cancellation: &cancellation,
        };
        let intent = admission
            .authorize_claim(actor(), job.clone())
            .await
            .unwrap();
        let scope = w::ScopeIdentity {
            agent_id: device.clone(),
            job_id: job.request.job_id.clone(),
            lease_id: job.lease.lease_id.clone(),
            fencing_token: job.lease.fencing_token,
            generation: RequestId::new("inert-scope").unwrap(),
        };
        store.record_scope(scope).await.unwrap();
        intent.checkpoint().unwrap();
        let completion = w::DeviceRequest {
            protocol_version: w::VERSION,
            request_id: RequestId::new("fixture-completion").unwrap(),
            agent_id: device.clone(),
            deadline: 2_000,
            payload: w::Mutation::Complete(w::Completion {
                job_id: job.request.job_id,
                lease: job.lease,
                timestamp: 100,
                body: w::CompletionBody::Succeeded(w::OperationResult::TerminalOpened {
                    session_id: RequestId::new("inert-session").unwrap(),
                    expires_at: 1_100,
                }),
            }),
        };
        assert_eq!(
            store.persist_mutation(completion).await.unwrap_err().code,
            ErrorCode::UnknownOutcome
        );
        assert!(!store.claim_ready(actor(), device).await.unwrap());
        assert!(store.pending_mutations(1).await.unwrap().is_empty());
    });
}
