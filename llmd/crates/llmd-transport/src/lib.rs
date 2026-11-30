//! Bounded outbound device transport. No execution, enrollment or persistence.
use llmd_agent::{BoxFuture, Clock, Transport};
use llmd_protocol::{
    decode, encode, Ack, AgentId, Claim, Claimed, Completion, DeviceRequest, DeviceResponse,
    ErrorCode, Heartbeat, HeartbeatAck, JobEvent, ProtocolError, Result, Timestamp, MAX_JSON_BYTES,
};
use reqwest::{
    header::{HeaderValue, ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE},
    redirect::Policy,
    Client, StatusCode, Url,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::time::{sleep, timeout_at, Instant};

const HEARTBEAT: &str = "/v1/agent/heartbeat";
const CLAIM: &str = "/v1/agent/claim";
const EVENTS: &str = "/v1/agent/events";
const COMPLETE: &str = "/v1/agent/complete";
const SITE_ORIGIN: &str = "https://llmd-test.synthetic-ci-lab.invalid";
const PLATFORM_HEADER: &str = "oai-sites-authorization";

/// Explicit local configuration; not deserialized from a job.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub connect_ms: u64,
    pub read_ms: u64,
    pub total_ms: u64,
    /// Includes the first attempt; only heartbeat can retry.
    pub heartbeat_attempts: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect_ms: 1_000,
            read_ms: 2_000,
            total_ms: 5_000,
            heartbeat_attempts: 3,
        }
    }
}

impl Limits {
    fn validate(self) -> Result<()> {
        if !(100..=30_000).contains(&self.total_ms)
            || self.connect_ms == 0
            || self.connect_ms > self.total_ms
            || self.read_ms == 0
            || self.read_ms > self.total_ms
            || !(1..=4).contains(&self.heartbeat_attempts)
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        Ok(())
    }
}

/// Separate opaque platform header and device bearer. No Debug/Serialize.
pub struct Credentials {
    platform: Option<HeaderValue>,
    device: HeaderValue,
}

impl Credentials {
    /// The platform header value is supplied verbatim by trusted local config.
    /// This candidate uses synthetic values only; actual ingress format is unverified.
    pub fn new(platform: Option<&str>, device_token: &str) -> Result<Self> {
        fn checked(value: &str) -> Result<HeaderValue> {
            if value.is_empty() || value.len() > 4096 || value.trim() != value {
                return Err(ErrorCode::InvalidRequest.into());
            }
            let mut header = HeaderValue::from_str(value)
                .map_err(|_| ProtocolError::from(ErrorCode::InvalidRequest))?;
            header.set_sensitive(true);
            Ok(header)
        }
        if !device_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
            || device_token.is_empty()
            || device_token.len() > 4089
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let device = checked(&format!("Bearer {device_token}"))?;
        if platform.is_some_and(|p| p == device_token || p == format!("Bearer {device_token}")) {
            return Err(ErrorCode::InvalidRequest.into());
        }
        Ok(Self {
            platform: platform.map(checked).transpose()?,
            device,
        })
    }
}

/// Only the four fixed routes are reachable. No Debug for credential-bearing state.
pub struct HttpsTransport {
    client: Client,
    origin: Url,
    agent: AgentId,
    credentials: Credentials,
    clock: Arc<dyn Clock>,
    limits: Limits,
    v2_fixture: bool,
    v2_site: bool,
}

#[derive(Clone, Copy)]
struct Failure {
    code: ErrorCode,
    retryable: bool,
    ambiguous: bool,
}

impl Failure {
    fn rejected(code: ErrorCode) -> Self {
        Self {
            code,
            retryable: false,
            ambiguous: false,
        }
    }

    fn uncertain(code: ErrorCode, retryable: bool) -> Self {
        Self {
            code,
            retryable,
            ambiguous: true,
        }
    }

    fn protocol(self, mutation: bool) -> ProtocolError {
        if mutation && self.ambiguous {
            ErrorCode::UnknownOutcome.into()
        } else {
            self.code.into()
        }
    }
}

impl HttpsTransport {
    /// Origin must be supplied by trusted configuration, never from a wire job.
    /// HTTPS with normal WebPKI certificate and hostname verification is mandatory.
    pub fn new(
        origin: &str,
        agent: AgentId,
        credentials: Credentials,
        clock: Arc<dyn Clock>,
        limits: Limits,
    ) -> Result<Self> {
        Self::build(origin, agent, credentials, clock, limits, false, None)
    }

    /// Explicit S9 private Site v2 route. No custom trust or remote origin.
    pub fn new_site_v2(
        origin: &str,
        agent: AgentId,
        credentials: Credentials,
        clock: Arc<dyn Clock>,
        limits: Limits,
    ) -> Result<Self> {
        if !matches!(
            origin,
            SITE_ORIGIN
                | "https://llmd-test.synthetic-ci-lab.invalid/"
                | "https://llmd-test.synthetic-ci-lab.invalid:443"
                | "https://llmd-test.synthetic-ci-lab.invalid:443/"
        ) || credentials.platform.is_none()
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let mut transport = Self::build(origin, agent, credentials, clock, limits, false, None)?;
        transport.v2_site = true;
        Ok(transport)
    }

    /// Opt-in local TLS fixture transport; never accepts a platform credential.
    /// The supplied test CA is the only trust root; hostname validation stays on.
    #[cfg(feature = "fixture-tls")]
    pub fn new_tls_fixture(
        origin: &str,
        agent: AgentId,
        credentials: Credentials,
        clock: Arc<dyn Clock>,
        limits: Limits,
        ca_pem: &[u8],
    ) -> Result<Self> {
        if ca_pem.is_empty() || ca_pem.len() > 16 * 1024 {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let mut certs = reqwest::Certificate::from_pem_bundle(ca_pem)
            .map_err(|_| ProtocolError::from(ErrorCode::InvalidRequest))?;
        if certs.len() != 1 {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let ca = certs.pop().ok_or(ErrorCode::InvalidRequest)?;
        Self::build(origin, agent, credentials, clock, limits, false, Some(ca))
    }

    fn build(
        origin: &str,
        agent: AgentId,
        credentials: Credentials,
        clock: Arc<dyn Clock>,
        limits: Limits,
        loopback_fixture: bool,
        fixture_ca: Option<reqwest::Certificate>,
    ) -> Result<Self> {
        limits.validate()?;
        let origin =
            Url::parse(origin).map_err(|_| ProtocolError::from(ErrorCode::InvalidRequest))?;
        let fixture_http = cfg!(test)
            && loopback_fixture
            && origin.scheme() == "http"
            && origin.host_str() == Some("127.0.0.1");
        if (!fixture_http && origin.scheme() != "https")
            || !origin.has_host()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        if fixture_ca.is_some()
            && (origin.scheme() != "https"
                || origin.host_str() != Some("127.0.0.1")
                || credentials.platform.is_some())
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let builder = Client::builder()
            .use_rustls_tls()
            .https_only(!fixture_http)
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .http1_only()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_millis(limits.connect_ms))
            .read_timeout(Duration::from_millis(limits.read_ms))
            .timeout(Duration::from_millis(limits.total_ms))
            .pool_max_idle_per_host(0);
        let fixture_mode = fixture_ca.is_some();
        let builder = match fixture_ca {
            Some(ca) => builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(ca),
            None => builder,
        };
        let client = builder.build().map_err(|_| {
            ProtocolError::from(if fixture_mode {
                ErrorCode::InvalidRequest
            } else {
                ErrorCode::Internal
            })
        })?;
        Ok(Self {
            client,
            origin,
            agent,
            credentials,
            clock,
            limits,
            v2_fixture: fixture_mode || fixture_http,
            v2_site: false,
        })
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    fn preflight<T>(&self, request: &DeviceRequest<T>) -> Result<()> {
        if self.v2_site {
            return Err(ErrorCode::Forbidden.into());
        }
        request.validate_header(self.now())?;
        if request.agent_id != self.agent {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(())
    }

    async fn attempt<T: DeserializeOwned>(
        &self,
        route: &str,
        body: &[u8],
        budget: Duration,
    ) -> std::result::Result<DeviceResponse<T>, Failure> {
        // Private call sites supply constants; never join an untrusted URL.
        let mut url = self.origin.clone();
        url.set_path(route);
        let mut req = self
            .client
            .post(url)
            .timeout(budget)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header(AUTHORIZATION, self.credentials.device.clone());
        if let Some(platform) = &self.credentials.platform {
            req = req.header(PLATFORM_HEADER, platform.clone());
        }
        let network_error = |error: reqwest::Error| {
            if error.is_timeout() {
                Failure::uncertain(ErrorCode::TimedOut, true)
            } else {
                Failure::uncertain(ErrorCode::Unavailable, true)
            }
        };
        let mut response = req
            .body(body.to_vec())
            .send()
            .await
            .map_err(network_error)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::BAD_REQUEST => return Err(Failure::rejected(ErrorCode::InvalidRequest)),
            StatusCode::UNAUTHORIZED => return Err(Failure::rejected(ErrorCode::Unauthorized)),
            StatusCode::FORBIDDEN => return Err(Failure::rejected(ErrorCode::Forbidden)),
            StatusCode::CONFLICT => return Err(Failure::rejected(ErrorCode::Conflict)),
            StatusCode::GONE => return Err(Failure::rejected(ErrorCode::Expired)),
            StatusCode::PAYLOAD_TOO_LARGE | StatusCode::TOO_MANY_REQUESTS => {
                return Err(Failure::rejected(ErrorCode::QuotaExceeded));
            }
            StatusCode::REQUEST_TIMEOUT => {
                return Err(Failure::uncertain(ErrorCode::TimedOut, true));
            }
            StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT => {
                return Err(Failure::uncertain(ErrorCode::Unavailable, true));
            }
            _ => return Err(Failure::uncertain(ErrorCode::Unavailable, false)),
        }
        // Error bodies are deliberately never decoded or logged.
        let headers = response.headers();
        let json = headers
            .get(CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
            });
        let encoded = headers.get_all(CONTENT_ENCODING).iter().any(|h| {
            !h.to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
        });
        if !json || encoded {
            return Err(Failure::uncertain(ErrorCode::InvalidRequest, false));
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_JSON_BYTES as u64)
        {
            return Err(Failure::uncertain(ErrorCode::QuotaExceeded, false));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > MAX_JSON_BYTES - bytes.len() {
                return Err(Failure::uncertain(ErrorCode::QuotaExceeded, false));
            }
            bytes.extend_from_slice(&chunk);
        }
        decode(&bytes).map_err(|e| Failure::uncertain(e.code, false))
    }

    async fn exchange<T: Serialize, U: DeserializeOwned>(
        &self,
        route: &str,
        request: &DeviceRequest<T>,
    ) -> Result<DeviceResponse<U>> {
        self.preflight(request)?;
        let mutation = route != HEARTBEAT;
        let attempts = if mutation {
            1
        } else {
            self.limits.heartbeat_attempts
        };
        let start = Instant::now();
        let budget_ms = self
            .limits
            .total_ms
            .min(request.deadline.saturating_sub(self.now()));
        if budget_ms == 0 {
            return Err(ErrorCode::Expired.into());
        }
        let end = start + Duration::from_millis(budget_ms);
        // Encode once: hard bound includes JSON escaping and envelope metadata.
        let body = encode(request)?;
        for index in 0..attempts {
            self.preflight(request)?;
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ErrorCode::TimedOut.into());
            }
            let remaining = remaining.min(Duration::from_millis(
                request.deadline.saturating_sub(self.now()),
            ));
            if remaining.is_zero() {
                return Err(ErrorCode::Expired.into());
            }
            let result = timeout_at(
                end.min(Instant::now() + remaining),
                self.attempt::<U>(route, &body, remaining),
            )
            .await;
            let result = match result {
                Ok(value) => value,
                Err(_) => Err(Failure::uncertain(ErrorCode::TimedOut, true)),
            };
            if self.now() >= request.deadline || Instant::now() >= end {
                return Err(Failure::uncertain(
                    if self.now() >= request.deadline {
                        ErrorCode::Expired
                    } else {
                        ErrorCode::TimedOut
                    },
                    false,
                )
                .protocol(mutation));
            }
            match result {
                Ok(response) => {
                    response
                        .validate_for(request)
                        .map_err(|e| Failure::uncertain(e.code, false).protocol(mutation))?;
                    return Ok(response);
                }
                Err(failure) if failure.retryable && index + 1 < attempts => {
                    // Full jitter, exponentially bounded (100, 200, 400 ms).
                    let cap = 100_u64 << index;
                    let delay = Duration::from_millis(rand::random_range(0..=cap));
                    if delay >= end.saturating_duration_since(Instant::now())
                        || delay.as_millis()
                            >= u128::from(request.deadline.saturating_sub(self.now()))
                    {
                        return Err(failure.protocol(mutation));
                    }
                    sleep(delay).await;
                }
                Err(failure) => return Err(failure.protocol(mutation)),
            }
        }
        Err(ErrorCode::Internal.into())
    }
}

fn positive(response: DeviceResponse<Ack>) -> Result<DeviceResponse<Ack>> {
    if response.payload.accepted {
        Ok(response)
    } else {
        Err(ErrorCode::Conflict.into())
    }
}

impl Transport for HttpsTransport {
    fn heartbeat(
        &self,
        request: DeviceRequest<Heartbeat>,
    ) -> BoxFuture<'_, DeviceResponse<HeartbeatAck>> {
        Box::pin(async move {
            self.preflight(&request)?;
            request.payload.validate()?;
            let response: DeviceResponse<HeartbeatAck> = self.exchange(HEARTBEAT, &request).await?;
            response.payload.validate()?;
            Ok(response)
        })
    }

    fn claim(&self, request: DeviceRequest<Claim>) -> BoxFuture<'_, DeviceResponse<Claimed>> {
        Box::pin(async move {
            self.preflight(&request)?;
            request.payload.validate()?;
            let response: DeviceResponse<Claimed> = self.exchange(CLAIM, &request).await?;
            // A malformed or expired claimed job may nevertheless have been leased.
            response
                .payload
                .validate(&request.agent_id, &request.payload, self.now())
                .map_err(|_| ProtocolError::from(ErrorCode::UnknownOutcome))?;
            Ok(response)
        })
    }

    fn events(&self, request: DeviceRequest<JobEvent>) -> BoxFuture<'_, DeviceResponse<Ack>> {
        Box::pin(async move {
            self.preflight(&request)?;
            request.payload.validate_shape()?;
            positive(self.exchange(EVENTS, &request).await?)
        })
    }

    fn complete(&self, request: DeviceRequest<Completion>) -> BoxFuture<'_, DeviceResponse<Ack>> {
        Box::pin(async move {
            self.preflight(&request)?;
            request.payload.validate_shape()?;
            positive(self.exchange(COMPLETE, &request).await?)
        })
    }
}

#[cfg(test)]
mod tests;

mod v2;
