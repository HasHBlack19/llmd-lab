//! Fixture-only artifact staging. Dedicated rooted directory; no HTTP route.
use super::*;
use llmd_agent::v2::{ArtifactStoreV2, AuthorizedIntent};

mod https_worker;
pub use https_worker::RootedHttpsWorker;
use llmd_protocol::v2 as w;

const MAX_META: u64 = 65536;
const MAX_STAGE: u64 = w::ARTIFACT_ITEM_BYTES + MAX_META + 4;

/// The injected sink must be a trusted synthetic fixture, never production.
/// Its result may be ambiguous; an attempted marker prohibits re-publication.
pub trait FixtureSink: Send + Sync {
    fn put(&self, grant: &w::ArtifactGrant, bytes: &[u8]) -> Result<w::ArtifactReceipt>;
}

pub struct Staged {
    grant: w::ArtifactGrant,
}

pub struct FixtureArtifactStore<S> {
    root: Root,
    sink: S,
}

fn key(grant: &w::ArtifactGrant) -> String {
    let mut hash = Sha256::new();
    for field in [
        grant.actor_id.as_str(),
        grant.agent_id.as_str(),
        grant.job_id.as_str(),
        grant.lease.lease_id.as_str(),
        grant.artifact.artifact_id.as_str(),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.update(grant.lease.fencing_token.to_be_bytes());
    format!("{:x}", hash.finalize())
}
fn verify(grant: &w::ArtifactGrant, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != grant.artifact.size
        || format!("{:x}", Sha256::digest(bytes)) != grant.artifact.sha256
    {
        return Err(E::Conflict.into());
    }
    Ok(())
}

impl<S: FixtureSink> FixtureArtifactStore<S> {
    /// Dedicated private directory, approved by local bootstrap, not wire data.
    pub fn new(dir: File, sink: S) -> Result<Self> {
        Ok(Self {
            root: Root::new(
                dir,
                Limits {
                    file_bytes: MAX_STAGE,
                    root_bytes: w::ARTIFACT_TOTAL_BYTES + 96 * MAX_META,
                    entries: 96,
                },
            )?,
            sink,
        })
    }

    fn read_named(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        match fs::openat2(
            &self.root.root,
            name,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        ) {
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(os_error(e)),
            Ok(_) => {}
        }
        let file = regular(&self.root.root, name)?;
        let before = info(&file)?;
        if before.len() > limit {
            return Err(E::QuotaExceeded.into());
        }
        let mut data = Vec::new();
        (&file)
            .take(limit + 1)
            .read_to_end(&mut data)
            .map_err(io_error)?;
        if data.len() as u64 != before.len() || !unchanged(&before, &info(&file)?) {
            return Err(E::Conflict.into());
        }
        Ok(Some(data))
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut file = open(
            &self.root.root,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )?;
        // A partial file is deliberately retained and quarantined; no overwrite.
        file.write_all(bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        self.root.root.sync_all().map_err(|_| E::UnknownOutcome)?;
        Ok(())
    }

    fn check_quota(&self, extra: u64) -> Result<()> {
        let mut count = 0;
        let mut total = 0_u64;
        let mut entries = 0;
        for entry in Dir::read_from(&self.root.root).map_err(os_error)? {
            let entry = entry.map_err(os_error)?;
            let name = entry.file_name().to_str().map_err(|_| E::Forbidden)?;
            if name == "." || name == ".." {
                continue;
            }
            entries += 1;
            if entries > 96 {
                return Err(E::QuotaExceeded.into());
            }
            let (prefix, suffix) = name.split_once('-').ok_or(E::Forbidden)?;
            if !matches!(prefix, "stage" | "attempt" | "receipt")
                || suffix.len() != 64
                || !suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(E::Forbidden.into());
            }
            let f = regular(&self.root.root, name)?;
            let size = info(&f)?.len();
            if prefix == "stage" {
                count += 1;
                // Count metadata too, a deliberately conservative bound.
                total = total.checked_add(size).ok_or(E::QuotaExceeded)?;
            } else if size > MAX_META {
                return Err(E::QuotaExceeded.into());
            }
        }
        if count >= w::ARTIFACT_COUNT
            || total.checked_add(extra).ok_or(E::QuotaExceeded)? > w::ARTIFACT_TOTAL_BYTES
        {
            return Err(E::QuotaExceeded.into());
        }
        Ok(())
    }

    fn unpack(grant: &w::ArtifactGrant, staged: &[u8]) -> Result<Vec<u8>> {
        let header: [u8; 4] = staged
            .get(..4)
            .ok_or(E::Conflict)?
            .try_into()
            .map_err(|_| E::Conflict)?;
        let len = u32::from_be_bytes(header) as usize;
        if len as u64 > MAX_META {
            return Err(E::Conflict.into());
        }
        let meta = staged.get(4..4 + len).ok_or(E::Conflict)?;
        if w::decode::<w::ArtifactGrant>(meta)? != *grant {
            return Err(E::Conflict.into());
        }
        let data = staged.get(4 + len..).ok_or(E::Conflict)?;
        verify(grant, data)?;
        Ok(data.to_vec())
    }

    fn stage_sync(
        &self,
        intent: &AuthorizedIntent<'_>,
        grant: w::ArtifactGrant,
        mut source: Box<dyn Read + Send>,
    ) -> Result<Staged> {
        intent.validate_artifact_grant(&grant)?;
        let _guard = self.root.serial.try_lock().map_err(|_| E::Conflict)?;
        let mut data = Vec::new();
        let mut buffer = [0_u8; CHUNK];
        loop {
            intent.checkpoint()?;
            let n = source.read(&mut buffer).map_err(io_error)?;
            if n == 0 {
                break;
            }
            if data.len() as u64 + n as u64 > grant.artifact.size {
                return Err(E::QuotaExceeded.into());
            }
            data.extend_from_slice(&buffer[..n]);
        }
        verify(&grant, &data)?;
        let meta = w::encode(&grant)?;
        let mut packed = (meta.len() as u32).to_be_bytes().to_vec();
        packed.extend(meta);
        packed.extend_from_slice(&data);
        let name = format!("stage-{}", key(&grant));
        if let Some(old) = self.read_named(&name, MAX_STAGE)? {
            if old != packed {
                return Err(E::Conflict.into());
            }
            regular(&self.root.root, &name)?
                .sync_all()
                .map_err(io_error)?;
            self.root.root.sync_all().map_err(|_| E::UnknownOutcome)?;
        } else {
            self.check_quota(packed.len() as u64)?;
            intent.checkpoint()?;
            self.create(&name, &packed)?;
        }
        Ok(Staged { grant })
    }

    fn publish_sync(
        &self,
        intent: &AuthorizedIntent<'_>,
        staged: Staged,
    ) -> Result<w::ArtifactReceipt> {
        let grant = staged.grant;
        intent.validate_artifact_grant(&grant)?;
        let _guard = self.root.serial.try_lock().map_err(|_| E::Conflict)?;
        let key = key(&grant);
        let data = Self::unpack(
            &grant,
            &self
                .read_named(&format!("stage-{key}"), MAX_STAGE)?
                .ok_or(E::Conflict)?,
        )?;
        let receipt_name = format!("receipt-{key}");
        if let Some(bytes) = self.read_named(&receipt_name, MAX_META)? {
            let receipt: w::ArtifactReceipt = w::decode(&bytes)?;
            receipt.validate_for(&grant)?;
            regular(&self.root.root, &receipt_name)?
                .sync_all()
                .map_err(io_error)?;
            self.root.root.sync_all().map_err(|_| E::UnknownOutcome)?;
            return Ok(receipt);
        }
        let attempt = format!("attempt-{key}");
        if self.read_named(&attempt, MAX_META)?.is_some() {
            return Err(E::UnknownOutcome.into());
        }
        intent.checkpoint()?;
        self.create(&attempt, &w::encode(&grant)?)?;
        intent.checkpoint()?;
        let receipt = self
            .sink
            .put(&grant, &data)
            .map_err(|_| E::UnknownOutcome)?;
        receipt
            .validate_for(&grant)
            .map_err(|_| E::UnknownOutcome)?;
        self.create(&receipt_name, &w::encode(&receipt)?)
            .map_err(|_| E::UnknownOutcome)?;
        Ok(receipt)
    }
}

impl<S: FixtureSink> ArtifactStoreV2 for FixtureArtifactStore<S> {
    type Staged = Staged;
    fn stage<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        grant: w::ArtifactGrant,
        source: Box<dyn Read + Send>,
    ) -> BoxFuture<'a, Staged> {
        Box::pin(async move { self.stage_sync(intent, grant, source) })
    }
    fn publish<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        staged: Staged,
    ) -> BoxFuture<'a, w::ArtifactReceipt> {
        Box::pin(async move { self.publish_sync(intent, staged) })
    }
}
