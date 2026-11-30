//! v0.2 bridge. All process effects are delegated to trusted containment.
use super::{parse_reply, BrowserJob, FixturePolicy, Observation, MAX_INPUT, MAX_REPLY};
use llmd_agent::{
    v2::{
        ArtifactStoreV2, AuthorizedIntent, ContainmentV2, DurableStoreV2, ModuleV2, OutputSinkV2,
    },
    BoxFuture,
};
use llmd_protocol::{v2 as w, ErrorCode as E, Result};
use std::{
    io::Cursor,
    time::{Duration, Instant},
};
use w::Wire;

pub mod file_io;

/// Trusted bootstrap: fixed reviewed worker, private temporary HOME/TMPDIR,
/// fixture-only network, scrubbed environment, sandbox and hard watchdog.
/// A missing or unverified profile must return Unavailable, never fall back.
pub trait BrowserProfile<S>: Send + Sync {
    fn spec(&self, policy: &FixturePolicy, deadline: Instant) -> Result<S>;
}

/// Local adapter for the provider's exclusively owned worker pipes. Every
/// operation must be bounded, cancellation-aware and respect the absolute
/// monotonic deadline; stderr must be independently drained with a hard cap.
/// EOF is zero, short writes/reads are allowed. No retry after uncertain I/O.
pub trait WorkerPipes<I>: Send + Sync {
    type Session: Send;

    fn attach(&self, io: I) -> Result<Self::Session>;

    fn write<'a>(
        &'a self,
        io: &'a mut Self::Session,
        bytes: &'a [u8],
        intent: &'a AuthorizedIntent<'a>,
        deadline: Instant,
    ) -> BoxFuture<'a, usize>;
    fn close_input<'a>(
        &'a self,
        io: &'a mut Self::Session,
        intent: &'a AuthorizedIntent<'a>,
        deadline: Instant,
    ) -> BoxFuture<'a, ()>;
    fn read<'a>(
        &'a self,
        io: &'a mut Self::Session,
        bytes: &'a mut [u8],
        intent: &'a AuthorizedIntent<'a>,
        deadline: Instant,
    ) -> BoxFuture<'a, usize>;
}

/// Trusted D16/local authorization seam. The bridge independently binds the
/// returned grant to the intent and exact PNG metadata before publication.
pub trait ScreenshotGrants: Send + Sync {
    fn grant(
        &self,
        intent: &AuthorizedIntent<'_>,
        ordinal: u16,
        size: u64,
        sha256: &str,
    ) -> Result<w::ArtifactGrant>;
}

pub struct BrowserV2<C, D, P, F, A, G> {
    containment: C,
    durable: D,
    pipes: P,
    profile: F,
    artifacts: A,
    grants: G,
    policy: FixturePolicy,
}

impl<C, D, P, F, A, G> BrowserV2<C, D, P, F, A, G> {
    pub fn new(
        containment: C,
        durable: D,
        pipes: P,
        profile: F,
        artifacts: A,
        grants: G,
        policy: FixturePolicy,
    ) -> Self {
        Self {
            containment,
            durable,
            pipes,
            profile,
            artifacts,
            grants,
            policy,
        }
    }
}

fn checkpoint(intent: &AuthorizedIntent<'_>, deadline: Instant) -> Result<()> {
    intent.checkpoint()?;
    if Instant::now() >= deadline {
        return Err(E::TimedOut.into());
    }
    Ok(())
}

fn request(batch: &w::BrowserBatch, policy: &FixturePolicy) -> Result<(BrowserJob, Vec<u8>)> {
    batch.validate()?;
    // Existing worker framing uses the same action shape, not the wire envelope.
    let bytes = serde_json::to_vec(batch).map_err(|_| E::InvalidRequest)?;
    if bytes.len() > MAX_INPUT {
        return Err(E::QuotaExceeded.into());
    }
    let job: BrowserJob = serde_json::from_slice(&bytes).map_err(|_| E::InvalidRequest)?;
    job.validate(policy)?;
    Ok((job, bytes))
}

async fn exchange<I: Send>(
    pipes: &impl WorkerPipes<I>,
    io: I,
    intent: &AuthorizedIntent<'_>,
    deadline: Instant,
    request: &[u8],
) -> Result<Vec<u8>> {
    let mut io = pipes.attach(io)?;
    let mut written = 0;
    while written < request.len() {
        checkpoint(intent, deadline)?;
        let n = pipes
            .write(&mut io, &request[written..], intent, deadline)
            .await?;
        if n == 0 || n > request.len() - written {
            return Err(E::UnknownOutcome.into());
        }
        written += n;
    }
    checkpoint(intent, deadline)?;
    pipes.close_input(&mut io, intent, deadline).await?;
    let mut reply = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        checkpoint(intent, deadline)?;
        // Read one byte beyond the limit at most, to distinguish EOF/overflow.
        let cap = chunk.len().min(MAX_REPLY - reply.len() + 1);
        let n = pipes
            .read(&mut io, &mut chunk[..cap], intent, deadline)
            .await?;
        if n > cap {
            return Err(E::UnknownOutcome.into());
        }
        if n == 0 {
            break;
        }
        if n > MAX_REPLY - reply.len() {
            return Err(E::QuotaExceeded.into());
        }
        reply.extend_from_slice(&chunk[..n]);
    }
    checkpoint(intent, deadline)?;
    Ok(reply)
}

// Check PNG chunk framing, CRC and supported screenshot layout. Full bounded
// IDAT decompression is performed by the reviewed Node worker; Rust does not
// claim decoder-level validation. No trailing bytes, unknown chunks or APNG.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn check_png(data: &[u8]) -> Result<()> {
    let invalid = || E::InvalidRequest.into();
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(invalid());
    }
    let mut pos = 8;
    let mut idat = false;
    let mut first = true;
    while data.len() - pos >= 12 {
        let n = u32::from_be_bytes(data[pos..pos + 4].try_into().map_err(|_| invalid())?) as usize;
        if n > data.len() - pos - 12 {
            return Err(invalid());
        }
        let end = pos + 8 + n;
        let kind = &data[pos + 4..pos + 8];
        let body = &data[pos + 8..end];
        let crc = u32::from_be_bytes(data[end..end + 4].try_into().map_err(|_| invalid())?);
        if crc32(&data[pos + 4..end]) != crc {
            return Err(invalid());
        }
        if first && kind != b"IHDR" {
            return Err(invalid());
        }
        match kind {
            b"IHDR" if first && n == 13 => {
                if body[..8] != [0, 0, 3, 32, 0, 0, 2, 88]
                    || body[8] != 8
                    || !matches!(body[9], 2 | 6)
                    || body[10..] != [0, 0, 0]
                {
                    return Err(invalid());
                }
            }
            b"IDAT" if !first => idat |= n > 0,
            b"IEND" if idat && n == 0 && end + 4 == data.len() => return Ok(()),
            // Chromium may emit standard color/physical metadata.
            b"sRGB" | b"gAMA" | b"cHRM" | b"pHYs" if !first && !idat => {}
            _ => return Err(invalid()),
        }
        first = false;
        pos = end + 4;
    }
    Err(invalid())
}

impl<C, D, P, F, A, G> ModuleV2 for BrowserV2<C, D, P, F, A, G>
where
    C: ContainmentV2,
    D: DurableStoreV2,
    P: WorkerPipes<C::OwnedIo>,
    F: BrowserProfile<C::Spec>,
    A: ArtifactStoreV2,
    G: ScreenshotGrants,
{
    type Input = w::BrowserBatch;
    type Output = w::OperationResult;

    fn execute<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        batch: Self::Input,
        _output: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, Self::Output> {
        Box::pin(async move {
            intent.checkpoint()?;
            if intent.job().request.operation != w::Operation::BrowserBatch(batch.clone()) {
                return Err(E::Forbidden.into());
            }
            let (job, bytes) = request(&batch, &self.policy)?;
            let deadline = Instant::now() + Duration::from_millis(u64::from(batch.timeout_ms));
            let spec = self.profile.spec(&self.policy, deadline)?;
            checkpoint(intent, deadline)?;
            let scope = self.containment.prepare(intent, spec).await?;
            // Do not start until the exact scope identity is durably recorded.
            let raw = async {
                scope.identity.validate_job(intent.job())?;
                self.durable.record_scope(scope.identity.clone()).await?;
                checkpoint(intent, deadline)?;
                self.containment
                    .start(intent, &scope.handle)
                    .await
                    .map_err(|_| E::UnknownOutcome)?;
                checkpoint(intent, deadline)?;
                let io = self.containment.take_io(&scope.handle).await?;
                exchange(&self.pipes, io, intent, deadline, &bytes).await
            }
            .await;
            // Explicit cleanup on all completed paths, including record/start
            // failure and cancellation. Drop/crash needs provider watchdog and
            // durable recovery; async Drop is not available.
            if !matches!(
                self.containment.stop(&scope.handle).await,
                Ok(w::StopState::StoppedVerified)
            ) || !matches!(
                self.containment.state(&scope.handle).await,
                Ok(w::StopState::StoppedVerified)
            ) {
                return Err(E::UnknownOutcome.into());
            }
            let raw = raw?;
            checkpoint(intent, deadline)?;
            let parsed = parse_reply(&raw, &job, &self.policy)?;
            // Validate all screenshots before publishing any.
            for item in &parsed {
                if matches!(item, Observation::Png { .. }) {
                    check_png(&item.png_bytes()?)?;
                }
            }
            let mut observations = Vec::with_capacity(parsed.len());
            let mut dom_remaining = 4096;
            for (index, item) in parsed.into_iter().enumerate() {
                checkpoint(intent, deadline)?;
                let result = match item {
                    Observation::Navigated { url } => w::BrowserObservation::Navigated { url },
                    Observation::Dom {
                        mut text,
                        truncated,
                    } => {
                        // Keep total DOM bytes bounded for receipt overhead.
                        // D16 still performs exact completion receipt preflight.
                        let mut end = text.len().min(dom_remaining);
                        while !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        let truncated = truncated || end < text.len();
                        text.truncate(end);
                        dom_remaining -= end;
                        w::BrowserObservation::Dom { text, truncated }
                    }
                    Observation::Clicked => w::BrowserObservation::Clicked,
                    Observation::Filled => w::BrowserObservation::Filled,
                    ref item @ Observation::Png { ref sha256, .. } => {
                        let data = item.png_bytes()?;
                        let grant =
                            self.grants
                                .grant(intent, index as u16, data.len() as u64, sha256)?;
                        intent.validate_artifact_grant(&grant)?;
                        if grant.artifact.media_type != "image/png"
                            || grant.artifact.size != data.len() as u64
                            || &grant.artifact.sha256 != sha256
                        {
                            return Err(E::Forbidden.into());
                        }
                        let staged = self
                            .artifacts
                            .stage(intent, grant.clone(), Box::new(Cursor::new(data)))
                            .await?;
                        checkpoint(intent, deadline)?;
                        let receipt = self.artifacts.publish(intent, staged).await?;
                        receipt.validate_for(&grant)?;
                        w::BrowserObservation::Screenshot(receipt.artifact)
                    }
                };
                observations.push(result);
            }
            checkpoint(intent, deadline)?;
            let result = w::OperationResult::BrowserBatch { observations };
            result.validate_for(&intent.job().request.operation)?;
            w::encode(&result)?;
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_origin_and_exact_worker_shape() {
        let policy = FixturePolicy::new(4321).unwrap();
        let batch = w::BrowserBatch {
            timeout_ms: 1000,
            actions: vec![w::BrowserAction::Navigate {
                url: "http://127.0.0.1:4321/fixture".into(),
            }],
        };
        let (_, bytes) = request(&batch, &policy).unwrap();
        assert_eq!(
            serde_json::from_slice::<w::BrowserBatch>(&bytes).unwrap(),
            batch
        );
        assert!(request(&batch, &FixturePolicy::new(4322).unwrap()).is_err());
    }

    #[test]
    fn png_crc_known_vector_and_truncated_png_rejected() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert!(check_png(b"\x89PNG\r\n\x1a\n").is_err());
        assert!(check_png(b"not a png").is_err());
    }

    #[test]
    fn png_chunk_crc_and_no_trailing_bytes() {
        fn chunk(data: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
            data.extend_from_slice(&(body.len() as u32).to_be_bytes());
            let pos = data.len();
            data.extend_from_slice(kind);
            data.extend_from_slice(body);
            let crc = crc32(&data[pos..]);
            data.extend_from_slice(&crc.to_be_bytes());
        }
        // Structural fixture only; IDAT is deliberately not a valid zlib stream.
        let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
        chunk(
            &mut data,
            b"IHDR",
            &[0, 0, 3, 32, 0, 0, 2, 88, 8, 2, 0, 0, 0],
        );
        chunk(&mut data, b"IDAT", &[1]);
        chunk(&mut data, b"IEND", &[]);
        assert!(check_png(&data).is_ok());
        let mut corrupt = data.clone();
        corrupt[41] ^= 1;
        assert!(check_png(&corrupt).is_err());
        data.push(0);
        assert!(check_png(&data).is_err());
    }
}
