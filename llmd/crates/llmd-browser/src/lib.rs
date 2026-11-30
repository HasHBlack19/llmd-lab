//! Job-scoped browser adapter; no process launch outside the injected supervisor.
use base64::{engine::general_purpose::STANDARD, Engine};
use llmd_agent::{
    BoxFuture, ContainmentState, ExecutionContext, Module, OutputSink, ProcessContainment,
};
use llmd_protocol::{ErrorCode, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_INPUT: usize = 65_536;
pub const MAX_REPLY: usize = 3 * 1024 * 1024;
pub const MAX_PNG: usize = 1024 * 1024;
pub const MAX_DOM: usize = 16_384;
pub const MAX_STEPS: usize = 16;
pub const MAX_TIMEOUT_MS: u32 = 15_000;
pub const VIEWPORT: (u32, u32) = (800, 600);

/// Trusted bootstrap configuration; never constructed from model-supplied URL.
#[derive(Clone, Debug)]
pub struct FixturePolicy {
    port: u16,
}

impl FixturePolicy {
    pub fn new(port: u16) -> Result<Self> {
        if port < 1024 {
            return Err(ErrorCode::InvalidRequest.into());
        }
        Ok(Self { port })
    }

    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    // Narrow canonical URL grammar. No parser ambiguity, credentials, fragments,
    // escaping, backslashes, query strings or alternative loopback spellings.
    pub fn permits(&self, url: &str) -> bool {
        let origin = self.origin();
        let Some(path) = url.strip_prefix(&origin) else {
            return false;
        };
        url.len() <= 2048
            && path.starts_with('/')
            && !path.contains("//")
            && !path.split('/').any(|s| s == "." || s == "..")
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Navigate { url: String },
    Inspect,
    Screenshot,
    Click { selector: String },
    Fill { selector: String, text: String },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserJob {
    pub timeout_ms: u32,
    pub actions: Vec<Action>,
}

impl BrowserJob {
    pub fn validate(&self, policy: &FixturePolicy) -> Result<()> {
        if self.timeout_ms == 0
            || self.timeout_ms > MAX_TIMEOUT_MS
            || self.actions.is_empty()
            || self.actions.len() > MAX_STEPS
            || !matches!(self.actions.first(), Some(Action::Navigate { .. }))
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let mut screenshots = 0;
        for action in &self.actions {
            match action {
                Action::Navigate { url } if !policy.permits(url) => {
                    return Err(ErrorCode::Forbidden.into());
                }
                Action::Click { selector } | Action::Fill { selector, .. }
                    if selector.is_empty() || selector.len() > 512 || selector.contains('\0') =>
                {
                    return Err(ErrorCode::InvalidRequest.into());
                }
                Action::Fill { text, .. } if text.len() > 4096 || text.contains('\0') => {
                    return Err(ErrorCode::QuotaExceeded.into());
                }
                Action::Screenshot => screenshots += 1,
                _ => {}
            }
        }
        if screenshots > 2 {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Observation {
    Navigated {
        url: String,
    },
    Dom {
        text: String,
        truncated: bool,
    },
    Png {
        base64: String,
        sha256: String,
        bytes: usize,
        width: u32,
        height: u32,
    },
    Clicked,
    Filled,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Ok { observations: Vec<Observation> },
    Error { code: ErrorCode },
}

impl Observation {
    /// Returns the verified decoded artifact; binary delivery is not a v0.1 wire operation.
    pub fn png_bytes(&self) -> Result<Vec<u8>> {
        let Self::Png {
            base64,
            sha256,
            bytes,
            width,
            height,
        } = self
        else {
            return Err(ErrorCode::InvalidRequest.into());
        };
        if *bytes > MAX_PNG
            || base64.len() > MAX_PNG.div_ceil(3) * 4
            || (*width, *height) != VIEWPORT
        {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        let data = STANDARD
            .decode(base64)
            .map_err(|_| ErrorCode::InvalidRequest)?;
        // Signature, IHDR shape, dimensions and digest; decoder-level validation
        // is a real-browser integration test, not claimed by this header check.
        if data.len() != *bytes
            || data.len() < 33
            || &data[..8] != b"\x89PNG\r\n\x1a\n"
            || &data[8..16] != b"\0\0\0\rIHDR"
            || data[16..20] != width.to_be_bytes()
            || data[20..24] != height.to_be_bytes()
            || format!("{:x}", Sha256::digest(&data)) != *sha256
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        Ok(data)
    }
}

/// Trusted D06 bridge. Must use only the owned handle's stdin/stdout, cap
/// reads before allocation, close stdin after writing, enforce monotonic
/// timeout and poll context.checkpoint during exchange. Never retry.
pub trait WorkerIo<H>: Send + Sync {
    fn exchange<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        handle: &'a H,
        request: Vec<u8>,
        timeout_ms: u32,
        max_reply: usize,
    ) -> BoxFuture<'a, Vec<u8>>;
}

/// Bootstrap provides a fixed worker spec for the trusted fixture policy:
/// private tmp/home, unprivileged UID, scrubbed env, fixture-only egress,
/// browser sandbox, and hard CPU/RSS/disk/time limits. No request-derived
/// executable, arguments, paths or environment. No concrete production bridge.
pub trait WorkerSpec<S>: Send + Sync {
    fn fixture_spec(&self, policy: &FixturePolicy, timeout_ms: u32) -> Result<S>;
}

pub struct BrowserAdapter<C, I, F> {
    containment: C,
    io: I,
    factory: F,
    policy: FixturePolicy,
}

impl<C, I, F> BrowserAdapter<C, I, F> {
    pub fn new(containment: C, io: I, factory: F, policy: FixturePolicy) -> Self {
        Self {
            containment,
            io,
            factory,
            policy,
        }
    }
}

fn parse_reply(raw: &[u8], job: &BrowserJob, policy: &FixturePolicy) -> Result<Vec<Observation>> {
    if raw.len() > MAX_REPLY {
        return Err(ErrorCode::QuotaExceeded.into());
    }
    let reply: Reply = serde_json::from_slice(raw).map_err(|_| ErrorCode::UnknownOutcome)?;
    let observations = match reply {
        Reply::Ok { observations } => observations,
        Reply::Error { code } => return Err(code.into()),
    };
    if observations.len() != job.actions.len() {
        return Err(ErrorCode::UnknownOutcome.into());
    }
    for (action, observation) in job.actions.iter().zip(&observations) {
        match (action, observation) {
            (Action::Navigate { url }, Observation::Navigated { url: actual })
                if url == actual && policy.permits(actual) => {}
            (Action::Inspect, Observation::Dom { text, .. }) if text.len() <= MAX_DOM => {}
            (Action::Screenshot, Observation::Png { .. }) => {
                observation.png_bytes()?;
            }
            (Action::Click { .. }, Observation::Clicked)
            | (Action::Fill { .. }, Observation::Filled) => {}
            _ => return Err(ErrorCode::UnknownOutcome.into()),
        }
    }
    Ok(observations)
}

impl<C, I, F> Module for BrowserAdapter<C, I, F>
where
    C: ProcessContainment,
    I: WorkerIo<C::Handle>,
    F: WorkerSpec<C::Spec>,
{
    type Input = BrowserJob;
    type Output = Vec<Observation>;

    fn execute<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        input: BrowserJob,
        _output: &'a dyn OutputSink,
    ) -> BoxFuture<'a, Vec<Observation>> {
        Box::pin(async move {
            context.checkpoint()?;
            input.validate(&self.policy)?;
            let request = serde_json::to_vec(&input).map_err(|_| ErrorCode::InvalidRequest)?;
            if request.len() > MAX_INPUT {
                return Err(ErrorCode::QuotaExceeded.into());
            }
            let spec = self.factory.fixture_spec(&self.policy, input.timeout_ms)?;
            context.checkpoint()?;
            // A start error without a handle is conservatively ambiguous.
            let handle = self
                .containment
                .start(context, spec)
                .await
                .map_err(|_| ErrorCode::UnknownOutcome)?;
            let result = match context.checkpoint() {
                Ok(()) => {
                    self.io
                        .exchange(context, &handle, request, input.timeout_ms, MAX_REPLY)
                        .await
                }
                Err(error) => Err(error),
            };
            // Always stop even when exchange/checkpoint failed. Do not short
            // circuit on cancellation or interpret notification as proof of stop.
            if !matches!(
                self.containment.stop(&handle).await,
                Ok(ContainmentState::Stopped)
            ) || !matches!(
                self.containment.state(&handle).await,
                Ok(ContainmentState::Stopped)
            ) {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            let raw = result?;
            context.checkpoint()?;
            parse_reply(&raw, &input, &self.policy)
        })
    }
}

/// Authorized v0.2 containment bridge.
pub mod v2;
