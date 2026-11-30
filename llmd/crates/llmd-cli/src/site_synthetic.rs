//! One-shot synthetic Site trial. No effect provider, session or shell.
use llmd_agent::{scheduler::MutationIds, v2::TransportV2, Clock};
use llmd_cli::fixture_runtime::{RandomIds, WallClock};
use llmd_protocol::{v2 as w, AgentId, ErrorCode as E, JobState, Result};
use llmd_transport::{Credentials, HttpsTransport, Limits};
use serde::Deserialize;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

const ORIGIN: &str = "https://llmd-test.synthetic-ci-lab.invalid";
const MAX_CONFIG: u64 = 12_288;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    agent_id: AgentId,
    platform_token: String,
    device_token: String,
}

fn load(path: &Path) -> Result<Config> {
    use rustix::fs::{open, Mode, OFlags};
    let uid = rustix::process::geteuid().as_raw();
    let parent = path.parent().ok_or(E::Forbidden)?;
    if uid == 0 || !path.is_absolute() || parent.canonicalize().ok().as_deref() != Some(parent) {
        return Err(E::Forbidden.into());
    }
    let dir = parent.metadata().map_err(|_| E::Forbidden)?;
    if !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o077 != 0 {
        return Err(E::Forbidden.into());
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| E::Forbidden)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| E::Forbidden)?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
        return Err(E::Forbidden.into());
    }
    let mut data = Vec::new();
    file.take(MAX_CONFIG + 1)
        .read_to_end(&mut data)
        .map_err(|_| E::Unavailable)?;
    if data.len() as u64 > MAX_CONFIG {
        return Err(E::QuotaExceeded.into());
    }
    let config: Config = serde_json::from_slice(&data).map_err(|_| E::InvalidRequest)?;
    if config.platform_token.len() < 32
        || config.device_token.len() < 32
        || !config
            .platform_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(E::InvalidRequest.into());
    }
    Ok(config)
}

fn envelope<T>(agent: &AgentId, payload: T, deadline: u64) -> Result<w::DeviceRequest<T>> {
    let now = WallClock.now();
    if now >= deadline || now > w::MAX_SAFE {
        return Err(E::Expired.into());
    }
    Ok(w::DeviceRequest {
        protocol_version: w::VERSION,
        request_id: RandomIds.next_id()?,
        agent_id: agent.clone(),
        deadline: deadline.min(now + 5_000),
        payload,
    })
}

fn mutation<T>(r: &w::DeviceRequest<T>, payload: w::Mutation) -> w::DeviceRequest<w::Mutation> {
    w::DeviceRequest {
        protocol_version: r.protocol_version,
        request_id: r.request_id.clone(),
        agent_id: r.agent_id.clone(),
        deadline: r.deadline,
        payload,
    }
}

async fn receipt(
    t: &dyn TransportV2,
    original: w::DeviceRequest<w::Mutation>,
    reply: w::MutationReply,
    deadline: u64,
) -> Result<()> {
    let scope = original.payload.scope();
    let query = envelope(
        &original.agent_id,
        w::ReceiptQuery {
            route: original.payload.route(),
            original_request_id: original.request_id.clone(),
            job_id: scope.map(|(j, _)| j.clone()),
            lease: scope.map(|(_, l)| l.clone()),
        },
        deadline,
    )?;
    let found = t.receipt_v2(query).await?;
    let w::ReceiptLookup::Found(found) = found.payload else {
        return Err(E::UnknownOutcome.into());
    };
    found
        .validate_original(&original)
        .map_err(|_| E::UnknownOutcome)?;
    if found.reply.payload != reply {
        return Err(E::UnknownOutcome.into());
    }
    Ok(())
}

fn synthetic(operation: &w::Operation) -> Result<w::OperationResult> {
    match operation {
        w::Operation::Ping => Ok(w::OperationResult::Pong),
        w::Operation::Echo { text } => Ok(w::OperationResult::Echo { text: text.clone() }),
        w::Operation::SystemStatus => Ok(w::OperationResult::SystemStatus {
            accepting: true,
            active_job_limit: 1,
        }),
        _ => Err(E::Forbidden.into()),
    }
}

async fn heartbeat(t: &dyn TransportV2, agent: &AgentId, deadline: u64) -> Result<w::HeartbeatAck> {
    let r = envelope(
        agent,
        w::Heartbeat {
            capabilities: vec![
                w::OperationKind::Ping,
                w::OperationKind::Echo,
                w::OperationKind::SystemStatus,
            ],
            accepting: true,
        },
        deadline,
    )?;
    Ok(t.heartbeat_v2(r).await?.payload)
}

async fn event(
    t: &dyn TransportV2,
    job: &w::LeasedJob,
    seq: u64,
    body: w::EventBody,
    deadline: u64,
) -> Result<()> {
    let r = envelope(
        &job.request.agent_id,
        w::JobEvent {
            job_id: job.request.job_id.clone(),
            lease: job.lease.clone(),
            seq,
            timestamp: WallClock.now(),
            body,
        },
        deadline,
    )?;
    let ack = t.events_v2(r.clone()).await?.payload;
    receipt(
        t,
        mutation(&r, w::Mutation::Events(r.payload.clone())),
        w::MutationReply::Events(ack),
        deadline,
    )
    .await
}

async fn drive(t: &dyn TransportV2, agent: &AgentId) -> Result<bool> {
    let end = WallClock.now().saturating_add(60_000);
    let job = loop {
        if !heartbeat(t, agent, end).await?.cancel_jobs.is_empty() {
            return Err(E::Conflict.into());
        }
        let r = envelope(agent, w::Claim { limit: 1 }, end)?;
        let claim = t.claim_v2(r.clone()).await?.payload;
        if let Some(job) = claim.jobs.first() {
            // Reject unexpected operations before event or completion.
            synthetic(&job.request.operation)?;
            receipt(
                t,
                mutation(&r, w::Mutation::Claim(r.payload.clone())),
                w::MutationReply::Claim(claim.clone()),
                end,
            )
            .await?;
            break job.clone();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let end = end.min(job.request.deadline).min(job.lease.expires_at);
    event(t, &job, 1, w::EventBody::State(JobState::Running), end).await?;
    let mut cancelled = false;
    // Bounded observation interval allows a separate operator to cancel.
    for _ in 0..5 {
        let ack = heartbeat(t, agent, end).await?;
        if ack.cancel_jobs.contains(&job.request.job_id) {
            cancelled = true;
            break;
        }
        if !ack.cancel_jobs.is_empty() {
            return Err(E::Conflict.into());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // Observe once more immediately before preparing the synthetic result.
    let ack = heartbeat(t, agent, end).await?;
    if ack.cancel_jobs.contains(&job.request.job_id) {
        cancelled = true;
    } else if !ack.cancel_jobs.is_empty() {
        return Err(E::Conflict.into());
    }
    let body = if cancelled {
        event(t, &job, 2, w::EventBody::CancelObserved, end).await?;
        w::CompletionBody::Cancelled
    } else {
        w::CompletionBody::Succeeded(synthetic(&job.request.operation)?)
    };
    let completion = w::Completion {
        job_id: job.request.job_id.clone(),
        lease: job.lease.clone(),
        timestamp: WallClock.now(),
        body,
    };
    completion.validate_for(&job)?;
    let r = envelope(agent, completion, end)?;
    let ack = t.complete_v2(r.clone()).await?.payload;
    receipt(
        t,
        mutation(&r, w::Mutation::Complete(r.payload.clone())),
        w::MutationReply::Complete(ack),
        end,
    )
    .await?;
    Ok(cancelled)
}

pub fn run(path: &Path) -> Result<bool> {
    let config = load(path)?;
    let credentials = Credentials::new(
        Some(&format!("Bearer {}", config.platform_token)),
        &config.device_token,
    )?;
    // The directory is disposable and dedicated to exactly one identity.
    // Never remove this marker to retry an ambiguous trial.
    let marker = path.parent().ok_or(E::Forbidden)?.join("attempted");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(marker)
        .map_err(|_| E::Forbidden)?
        .sync_all()
        .map_err(|_| E::Unavailable)?;
    File::open(path.parent().ok_or(E::Forbidden)?)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| E::Unavailable)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| E::Unavailable)?;
    runtime.block_on(async {
        let transport = HttpsTransport::new_site_v2(
            ORIGIN,
            config.agent_id.clone(),
            credentials,
            Arc::new(WallClock),
            Limits::default(),
        )?;
        tokio::time::timeout(Duration::from_secs(65), drive(&transport, &config.agent_id))
            .await
            .map_err(|_| E::UnknownOutcome)?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use llmd_protocol::RequestId;

    #[test]
    fn only_pure_operations_allowed() {
        assert_eq!(
            synthetic(&w::Operation::Ping).unwrap(),
            w::OperationResult::Pong
        );
        let op = w::Operation::Echo {
            text: "synthetic\n".into(),
        };
        synthetic(&op).unwrap().validate_for(&op).unwrap();
        synthetic(&w::Operation::SystemStatus).unwrap();
        assert_eq!(
            synthetic(&w::Operation::TerminalOpenLive {
                profile_id: RequestId::new("denied").unwrap(),
                rows: 24,
                cols: 80,
            })
            .unwrap_err()
            .code,
            E::Forbidden
        );
    }
}
