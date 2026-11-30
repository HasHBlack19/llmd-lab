//! Explicit loopback fixture worker. No production route or scheduler adapter.
use super::*;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use w::Wire;

const FRAME_META: usize = 4096;
const TRANSFER_TIME: Duration = Duration::from_secs(15);

#[derive(Serialize)]
struct Header<'a> {
    request_id: &'a str,
    transfer_id: &'a str,
    deadline: u64,
    grant: &'a w::ArtifactGrant,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Payload {
    Staged { offset: u64 },
    Published { receipt: w::ArtifactReceipt },
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    request_id: String,
    transfer_id: String,
    payload: Payload,
}

impl Wire for Reply {
    fn validate(&self) -> Result<()> {
        llmd_protocol::RequestId::new(self.request_id.clone())?;
        llmd_protocol::RequestId::new(self.transfer_id.clone())?;
        match &self.payload {
            Payload::Staged { offset } if *offset > w::ARTIFACT_ITEM_BYTES => {
                Err(E::InvalidRequest.into())
            }
            Payload::Published { receipt } => receipt.validate(),
            _ => Ok(()),
        }
    }
}

fn wall() -> Result<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| E::Unavailable)?;
    u64::try_from(duration.as_millis()).map_err(|_| E::Unavailable.into())
}

struct DisabledSink;
impl FixtureSink for DisabledSink {
    fn put(&self, _: &w::ArtifactGrant, _: &[u8]) -> Result<w::ArtifactReceipt> {
        Err(E::Unavailable.into())
    }
}

/// The caller supplies a trusted private directory, literal loopback port and
/// fixture CA. The server must independently provision transfer_id = grant_id.
/// This synchronous API must run on a dedicated blocking caller, never inside
/// the async scheduler. It admits one operation per rooted instance; no queue.
pub struct RootedHttpsWorker {
    store: FixtureArtifactStore<DisabledSink>,
    busy: Mutex<()>,
    port: u16,
    ca: reqwest::Certificate,
}

impl RootedHttpsWorker {
    pub fn new(dir: File, port: u16, ca_pem: &[u8]) -> Result<Self> {
        if port == 0 || ca_pem.is_empty() || ca_pem.len() > 16384 {
            return Err(E::InvalidRequest.into());
        }
        let mut certs =
            reqwest::Certificate::from_pem_bundle(ca_pem).map_err(|_| E::InvalidRequest)?;
        if certs.len() != 1 {
            return Err(E::InvalidRequest.into());
        }
        let ca = certs.pop().ok_or(E::InvalidRequest)?;
        Ok(Self {
            store: FixtureArtifactStore::new(dir, DisabledSink)?,
            busy: Mutex::new(()),
            port,
            ca,
        })
    }

    pub fn stage(
        &self,
        intent: &AuthorizedIntent<'_>,
        grant: w::ArtifactGrant,
        source: Box<dyn Read + Send>,
    ) -> Result<Staged> {
        let _busy = self.busy.try_lock().map_err(|_| E::Conflict)?;
        self.store.stage_sync(intent, grant, source)
    }

    fn load(&self, grant: &w::ArtifactGrant) -> Result<Vec<u8>> {
        FixtureArtifactStore::<DisabledSink>::unpack(
            grant,
            &self
                .store
                .read_named(&format!("stage-{}", key(grant)), MAX_STAGE)?
                .ok_or(E::Conflict)?,
        )
    }

    fn receipt(&self, grant: &w::ArtifactGrant) -> Result<Option<w::ArtifactReceipt>> {
        let name = format!("receipt-{}", key(grant));
        let Some(raw) = self.store.read_named(&name, MAX_META)? else {
            return Ok(None);
        };
        let receipt: w::ArtifactReceipt = w::decode(&raw)?;
        receipt.validate_for(grant)?;
        regular(&self.store.root.root, &name)?
            .sync_all()
            .map_err(io_error)?;
        self.store
            .root
            .root
            .sync_all()
            .map_err(|_| E::UnknownOutcome)?;
        Ok(Some(receipt))
    }

    fn persist_receipt(
        &self,
        grant: &w::ArtifactGrant,
        receipt: w::ArtifactReceipt,
    ) -> Result<w::ArtifactReceipt> {
        let _guard = self
            .store
            .root
            .serial
            .try_lock()
            .map_err(|_| E::UnknownOutcome)?;
        self.load(grant).map_err(|_| E::UnknownOutcome)?;
        receipt.validate_for(grant).map_err(|_| E::UnknownOutcome)?;
        self.store
            .create(&format!("receipt-{}", key(grant)), &w::encode(&receipt)?)
            .map_err(|_| E::UnknownOutcome)?;
        Ok(receipt)
    }

    /// The existing rooted attempt file is the sole authority to send once.
    /// Its creation and directory fsync precede the first request.
    pub fn publish(
        &self,
        intent: &AuthorizedIntent<'_>,
        staged: Staged,
    ) -> Result<w::ArtifactReceipt> {
        let _busy = self.busy.try_lock().map_err(|_| E::Conflict)?;
        let grant = staged.grant;
        intent.validate_artifact_grant(&grant)?;
        let data = {
            let _guard = self.store.root.serial.try_lock().map_err(|_| E::Conflict)?;
            let data = self.load(&grant)?;
            let attempt = format!("attempt-{}", key(&grant));
            if let Some(raw) = self.store.read_named(&attempt, MAX_META)? {
                if w::decode::<w::ArtifactGrant>(&raw)? != grant {
                    return Err(E::Conflict.into());
                }
                return self
                    .receipt(&grant)?
                    .ok_or_else(|| E::UnknownOutcome.into());
            }
            if self.receipt(&grant)?.is_some() {
                return Err(E::Conflict.into());
            }
            intent.checkpoint()?;
            self.store.create(&attempt, &w::encode(&grant)?)?;
            data
        };
        let deadline = intent.deadline().min(wall()?.saturating_add(15000));
        let receipt = self.run(&grant, &data, deadline, Some(intent))?;
        self.persist_receipt(&grant, receipt)
    }

    /// Trusted local recovery supplies the original grant, not a new execution
    /// intent. The exact persisted attempt and staged digest must match.
    /// Even after expiry/revocation this sends lookup only.
    pub fn recover(&self, grant: &w::ArtifactGrant) -> Result<w::ArtifactReceipt> {
        let _busy = self.busy.try_lock().map_err(|_| E::Conflict)?;
        {
            let _guard = self.store.root.serial.try_lock().map_err(|_| E::Conflict)?;
            grant.validate()?;
            self.load(grant)?;
            let raw = self
                .store
                .read_named(&format!("attempt-{}", key(grant)), MAX_META)?
                .ok_or(E::Conflict)?;
            if w::decode::<w::ArtifactGrant>(&raw)? != *grant {
                return Err(E::Conflict.into());
            }
            if let Some(receipt) = self.receipt(grant)? {
                return Ok(receipt);
            }
        }
        let receipt = self.run(grant, &[], wall()?.saturating_add(5000), None)?;
        self.persist_receipt(grant, receipt)
    }

    fn run(
        &self,
        grant: &w::ArtifactGrant,
        data: &[u8],
        deadline: u64,
        intent: Option<&AuthorizedIntent<'_>>,
    ) -> Result<w::ArtifactReceipt> {
        std::thread::scope(|scope| {
            let thread = std::thread::Builder::new()
                .name("llmd-artifact-fixture".into())
                .spawn_scoped(scope, || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| E::UnknownOutcome)?;
                    rt.block_on(self.transfer(grant, data, deadline, intent))
                })
                .map_err(|_| E::UnknownOutcome)?;
            thread.join().map_err(|_| E::UnknownOutcome)?
        })
    }

    async fn transfer(
        &self,
        grant: &w::ArtifactGrant,
        data: &[u8],
        deadline: u64,
        intent: Option<&AuthorizedIntent<'_>>,
    ) -> Result<w::ArtifactReceipt> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_built_in_root_certs(false)
            .add_root_certificate(self.ca.clone())
            .https_only(true)
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|_| E::UnknownOutcome)?;
        let exchange = Exchange {
            client,
            port: self.port,
            grant,
            deadline,
            end: Instant::now() + TRANSFER_TIME,
            intent,
        };
        let payload = if intent.is_some() {
            verify(grant, data)?;
            match exchange.send("begin", "begin", None).await? {
                Payload::Staged { offset: 0 } => {}
                _ => return Err(E::UnknownOutcome.into()),
            }
            for (i, chunk) in data.chunks(CHUNK).enumerate() {
                let offset = i * CHUNK;
                match exchange
                    .send("chunk", &format!("chunk-{i}"), Some((offset, chunk)))
                    .await?
                {
                    Payload::Staged { offset: actual }
                        if actual == (offset + chunk.len()) as u64 => {}
                    _ => return Err(E::UnknownOutcome.into()),
                }
            }
            exchange.send("commit", "commit", None).await?
        } else {
            exchange.send("lookup", "lookup", None).await?
        };
        match payload {
            Payload::Published { receipt } => {
                receipt.validate_for(grant).map_err(|_| E::UnknownOutcome)?;
                Ok(receipt)
            }
            _ => Err(E::UnknownOutcome.into()),
        }
    }
}

struct Exchange<'a> {
    client: reqwest::Client,
    port: u16,
    grant: &'a w::ArtifactGrant,
    deadline: u64,
    end: Instant,
    intent: Option<&'a AuthorizedIntent<'a>>,
}

impl Exchange<'_> {
    async fn send(&self, route: &str, id: &str, chunk: Option<(usize, &[u8])>) -> Result<Payload> {
        if let Some(intent) = self.intent {
            intent
                .validate_artifact_grant(self.grant)
                .map_err(|_| E::UnknownOutcome)?;
        }
        let now = wall()?;
        if now >= self.deadline || Instant::now() >= self.end {
            return Err(E::UnknownOutcome.into());
        }
        let tid = self.grant.grant_id.as_str();
        let meta = Header {
            request_id: id,
            transfer_id: tid,
            deadline: self.deadline,
            grant: self.grant,
            offset: chunk.map(|(offset, _)| offset),
            length: chunk.map(|(_, bytes)| bytes.len()),
            sha256: chunk.map(|(_, bytes)| format!("{:x}", Sha256::digest(bytes))),
        };
        let encoded = llmd_protocol::encode(&meta)?;
        if encoded.len() > FRAME_META {
            return Err(E::UnknownOutcome.into());
        }
        let mut body = (encoded.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(&encoded);
        if let Some((_, bytes)) = chunk {
            body.extend_from_slice(bytes);
        }
        let timeout = Duration::from_millis(self.deadline - now)
            .min(self.end.saturating_duration_since(Instant::now()))
            .min(Duration::from_secs(2));
        let result = tokio::time::timeout(timeout, async {
            let mut response = self
                .client
                .post(format!(
                    "https://127.0.0.1:{}/fixture-artifact/1/{route}",
                    self.port
                ))
                .header("Authorization", "Bearer llmd-artifact-fixture-only")
                .header("Content-Type", "application/octet-stream")
                .header("Accept-Encoding", "identity")
                .body(body)
                .send()
                .await
                .map_err(|_| E::UnknownOutcome)?;
            if response.status() != 200
                || response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    != Some("application/json")
                || response.headers().contains_key("content-encoding")
                || response.headers().contains_key("transfer-encoding")
                || !response
                    .content_length()
                    .is_some_and(|n| n > 0 && n <= FRAME_META as u64)
            {
                return Err(E::UnknownOutcome.into());
            }
            let mut bytes = Vec::new();
            while let Some(part) = response.chunk().await.map_err(|_| E::UnknownOutcome)? {
                if bytes.len() + part.len() > FRAME_META {
                    return Err(E::UnknownOutcome.into());
                }
                bytes.extend_from_slice(&part);
            }
            let reply: Reply = w::decode(&bytes).map_err(|_| E::UnknownOutcome)?;
            if reply.request_id != id || reply.transfer_id != tid {
                return Err(E::UnknownOutcome.into());
            }
            Ok(reply.payload)
        })
        .await
        .map_err(|_| E::UnknownOutcome)?;
        result
    }
}
