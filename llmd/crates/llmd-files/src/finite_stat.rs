//! Finite read-only FilesStat. Trusted bootstrap supplies the root ID and FD.
use super::{check_meta, directory, info, open, unchanged, valid_path, Root};
use llmd_agent::v2::AuthorizedIntent;
use llmd_protocol::{v2 as w, ErrorCode as E, RequestId, Result};
use rustix::fs::{Mode, OFlags};
use std::fs::Metadata;

/// One configured root, never resolved from an untrusted OS path.
/// Existing Root exclusive cooperative-owner assumptions apply.
pub struct FiniteStat {
    root_id: RequestId,
    root: Root,
}

impl FiniteStat {
    pub fn new(root_id: RequestId, root: Root) -> Self {
        Self { root_id, root }
    }

    /// Execute only the exact admitted operation. Use a blocking worker.
    pub fn stat(
        &self,
        intent: &AuthorizedIntent<'_>,
        root: &RequestId,
        path: &str,
    ) -> Result<w::OperationResult> {
        intent.checkpoint()?;
        let op = &intent.job().request.operation;
        match op {
            w::Operation::FilesStat {
                root: allowed_root,
                path: allowed_path,
            } if allowed_root == root && root == &self.root_id && allowed_path == path => {}
            _ => return Err(E::Forbidden.into()),
        }
        valid_path(path, false)?;
        let _guard = self.root.serial.try_lock().map_err(|_| E::Conflict)?;
        let before = self.probe(intent, path)?;
        intent.checkpoint()?;
        let after = self.probe(intent, path)?;
        if !unchanged(&before, &after) {
            return Err(E::Conflict.into());
        }
        let size = if after.is_dir() { 0 } else { after.len() };
        if size > self.root.limits.file_bytes {
            return Err(E::QuotaExceeded.into());
        }
        let result = w::OperationResult::FilesStat(w::FileEntry {
            path: path.to_owned(),
            directory: after.is_dir(),
            size,
        });
        result.validate_for(op)?;
        intent.checkpoint()?;
        Ok(result)
    }

    fn probe(&self, intent: &AuthorizedIntent<'_>, path: &str) -> Result<Metadata> {
        intent.checkpoint()?;
        let mut dir = directory(&self.root.root, ".")?;
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            intent.checkpoint()?;
            if parts.peek().is_none() {
                // Metadata only; never open a FIFO or device for I/O.
                let handle = open(&dir, part, OFlags::PATH, Mode::empty())?;
                let metadata = info(&handle)?;
                check_meta(&metadata, metadata.is_dir())?;
                intent.checkpoint()?;
                // Re-resolve from the root to detect a detached parent.
                let current = open(&self.root.root, path, OFlags::PATH, Mode::empty())?;
                let current_metadata = info(&current)?;
                check_meta(&current_metadata, current_metadata.is_dir())?;
                if !unchanged(&metadata, &current_metadata) {
                    return Err(E::Conflict.into());
                }
                return Ok(metadata);
            }
            dir = directory(&dir, part)?;
        }
        Err(E::InvalidRequest.into())
    }
}
