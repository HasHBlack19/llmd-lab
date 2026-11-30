//! Linux-only rooted file capability. Not an authorization or shell sandbox.
#![forbid(unsafe_code)]
#[cfg(not(target_os = "linux"))]
compile_error!("llmd-files requires Linux openat2; no fallback");

use llmd_agent::{BoxFuture, ExecutionContext, Module, OutputSink};
use llmd_protocol::{ErrorCode as E, ProtocolError, Result};
use rustix::fs::{self, AtFlags, Dir, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

const CHUNK: usize = 16 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 16;
const MAX_PATH: usize = 512;
const MAX_RESULTS: usize = 128;
const TEMP_PREFIX: &str = ".llmd-stage-";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub file_bytes: u64,
    /// Total logical file bytes, including staged bytes before publication.
    pub root_bytes: u64,
    pub entries: usize,
}
impl Limits {
    fn validate(self) -> Result<()> {
        if self.file_bytes == 0
            || self.file_bytes > 64 * 1024 * 1024
            || self.root_bytes < self.file_bytes
            || self.root_bytes > 1024 * 1024 * 1024
            || self.entries == 0
            || self.entries > MAX_ENTRIES
        {
            return Err(E::InvalidRequest.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Artifact {
    pub path: String,
    pub size: u64,
    pub sha256: Hash,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub path: String,
    pub directory: bool,
    pub size: u64,
}
#[derive(Clone, Copy, Debug)]
pub enum Precondition {
    Absent,
    Match(Hash),
}
#[derive(Debug)]
pub enum Input {
    List {
        directory: String,
        limit: usize,
    },
    Search {
        needle: String,
        limit: usize,
    },
    Read {
        path: String,
        offset: u64,
        length: usize,
        expected: Option<Hash>,
    },
    Write {
        path: String,
        data: Vec<u8>,
        checksum: Hash,
        precondition: Precondition,
    },
    Metadata {
        path: String,
    },
}
#[derive(Debug)]
pub enum Output {
    Entries(Vec<Entry>),
    Read {
        artifact: Artifact,
        offset: u64,
        data: Vec<u8>,
    },
    Artifact(Artifact),
}

fn os_error(e: rustix::io::Errno) -> ProtocolError {
    use rustix::io::Errno;
    match e {
        Errno::NOENT => E::InvalidRequest,
        Errno::EXIST | Errno::AGAIN => E::Conflict,
        Errno::ACCESS | Errno::PERM | Errno::LOOP | Errno::XDEV | Errno::NOTDIR => E::Forbidden,
        Errno::NOSPC | Errno::FBIG => E::QuotaExceeded,
        _ => E::Unavailable,
    }
    .into()
}
fn io_error(_: std::io::Error) -> ProtocolError {
    E::Unavailable.into()
}
fn component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.starts_with(TEMP_PREFIX)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
fn valid_path(s: &str, root_ok: bool) -> Result<()> {
    if root_ok && s.is_empty() {
        return Ok(());
    }
    if s.len() > MAX_PATH || s.split('/').count() > MAX_DEPTH || !s.split('/').all(component) {
        return Err(E::InvalidRequest.into());
    }
    Ok(())
}
fn open(base: &File, path: &str, flags: OFlags, mode: Mode) -> Result<File> {
    fs::openat2(
        base,
        path,
        flags | OFlags::CLOEXEC,
        mode,
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map(File::from)
    .map_err(os_error)
}
fn info(f: &File) -> Result<Metadata> {
    f.metadata().map_err(io_error)
}
fn check_meta(m: &Metadata, directory: bool) -> Result<()> {
    // Dedicated UID, no group/other permissions; reject hardlinked files.
    if m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o077 != 0
        || (directory && !m.is_dir())
        || (!directory && (!m.is_file() || m.nlink() != 1))
    {
        return Err(E::Forbidden.into());
    }
    Ok(())
}
fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.nlink() == b.nlink()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn directory(base: &File, name: &str) -> Result<File> {
    let f = open(
        base,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )?;
    check_meta(&info(&f)?, true)?;
    Ok(f)
}
fn regular(base: &File, name: &str) -> Result<File> {
    let probe = open(base, name, OFlags::PATH, Mode::empty())?;
    let before = info(&probe)?;
    check_meta(&before, false)?;
    let f = open(base, name, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())?;
    let after = info(&f)?;
    check_meta(&after, false)?;
    if !unchanged(&before, &after) {
        return Err(E::Conflict.into());
    }
    Ok(f)
}

/// Root must be approved and opened by trusted bootstrap, never from request JSON.
/// All tree mutation must be mediated by one cooperative owner; same-UID hostile
/// processes, mount changes and external directory moves are outside this boundary.
pub struct Root {
    root: File,
    limits: Limits,
    serial: Mutex<()>,
}
struct Scan {
    entries: Vec<Entry>,
    bytes: u64,
}
impl Root {
    pub fn new(approved: File, limits: Limits) -> Result<Self> {
        limits.validate()?;
        if rustix::process::geteuid().as_raw() == 0 {
            return Err(E::Forbidden.into());
        }
        check_meta(&info(&approved)?, true)?;
        let root = directory(&approved, ".")?;
        // A fresh open description; reject another cooperating Root instance.
        fs::flock(&root, FlockOperation::NonBlockingLockExclusive).map_err(os_error)?;
        Ok(Self {
            root,
            limits,
            serial: Mutex::new(()),
        })
    }
    fn parent(&self, path: &str) -> Result<(File, String)> {
        valid_path(path, false)?;
        let mut dir = directory(&self.root, ".")?;
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                return Ok((dir, part.to_owned()));
            }
            dir = directory(&dir, part)?;
        }
        Err(E::InvalidRequest.into())
    }
    fn scan(&self, ctx: &ExecutionContext<'_>) -> Result<Scan> {
        let mut scan = Scan {
            entries: Vec::new(),
            bytes: 0,
        };
        self.walk(ctx, &self.root, "", &mut scan)?;
        scan.entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(scan)
    }
    fn walk(
        &self,
        ctx: &ExecutionContext<'_>,
        dir: &File,
        prefix: &str,
        scan: &mut Scan,
    ) -> Result<()> {
        ctx.checkpoint()?;
        let before = info(dir)?;
        check_meta(&before, true)?;
        let stream = Dir::read_from(dir).map_err(os_error)?;
        for item in stream {
            ctx.checkpoint()?;
            let item = item.map_err(os_error)?;
            let name = item.file_name().to_str().map_err(|_| E::Forbidden)?;
            if name == "." || name == ".." {
                continue;
            }
            if !component(name) {
                return Err(E::Forbidden.into());
            }
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            valid_path(&path, false)?;
            if scan.entries.len() >= self.limits.entries {
                return Err(E::QuotaExceeded.into());
            }
            let handle = open(dir, name, OFlags::PATH, Mode::empty())?;
            let m = info(&handle)?;
            let is_dir = m.is_dir();
            check_meta(&m, is_dir)?;
            let size = if is_dir { 0 } else { m.len() };
            if size > self.limits.file_bytes {
                return Err(E::QuotaExceeded.into());
            }
            scan.bytes = scan.bytes.checked_add(size).ok_or(E::QuotaExceeded)?;
            if scan.bytes > self.limits.root_bytes {
                return Err(E::QuotaExceeded.into());
            }
            scan.entries.push(Entry {
                path: path.clone(),
                directory: is_dir,
                size,
            });
            if is_dir {
                let child = directory(dir, name)?;
                if !unchanged(&m, &info(&child)?) {
                    return Err(E::Conflict.into());
                }
                self.walk(ctx, &child, &path, scan)?;
            }
        }
        if !unchanged(&before, &info(dir)?) {
            return Err(E::Conflict.into());
        }
        Ok(())
    }
    fn digest_file(
        &self,
        ctx: &ExecutionContext<'_>,
        parent: &File,
        name: &str,
        path: &str,
        mut consume: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<Artifact> {
        ctx.checkpoint()?;
        let mut file = regular(parent, name)?;
        let before = info(&file)?;
        if before.len() > self.limits.file_bytes {
            return Err(E::QuotaExceeded.into());
        }
        let mut hash = Sha256::new();
        let mut buf = [0u8; CHUNK];
        let mut total = 0u64;
        loop {
            ctx.checkpoint()?;
            let n = file.read(&mut buf).map_err(io_error)?;
            if n == 0 {
                break;
            }
            let next = total.checked_add(n as u64).ok_or(E::QuotaExceeded)?;
            if next > self.limits.file_bytes || next > before.len() {
                return Err(E::Conflict.into());
            }
            hash.update(&buf[..n]);
            consume(total, &buf[..n])?;
            total = next;
        }
        let after = info(&file)?;
        let current = info(&regular(parent, name)?)?;
        if total != before.len() || !unchanged(&before, &after) || !unchanged(&after, &current) {
            return Err(E::Conflict.into());
        }
        ctx.checkpoint()?;
        Ok(Artifact {
            path: path.to_owned(),
            size: total,
            sha256: hash.finalize().into(),
        })
    }
    /// Stream into a trusted staging sink. The caller MUST discard all output
    /// on error and publish only after the returned metadata has been verified.
    pub fn read_into(
        &self,
        ctx: &ExecutionContext<'_>,
        path: &str,
        expected: Option<Hash>,
        sink: &mut dyn Write,
    ) -> Result<Artifact> {
        ctx.checkpoint()?;
        let _guard = self.serial.try_lock().map_err(|_| E::Conflict)?;
        let (parent, name) = self.parent(path)?;
        self.scan(ctx)?;
        let a = self.digest_file(ctx, &parent, &name, path, |_, bytes| {
            sink.write_all(bytes).map_err(io_error)
        })?;
        if expected.is_some_and(|h| h != a.sha256) {
            return Err(E::Conflict.into());
        }
        Ok(a)
    }
    fn precondition(
        &self,
        ctx: &ExecutionContext<'_>,
        parent: &File,
        name: &str,
        path: &str,
        condition: Precondition,
    ) -> Result<()> {
        match condition {
            Precondition::Absent => match fs::openat2(
                parent,
                name,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            ) {
                Err(rustix::io::Errno::NOENT) => Ok(()),
                Ok(_) => Err(E::Conflict.into()),
                Err(e) => Err(os_error(e)),
            },
            Precondition::Match(wanted) => {
                let existing = self.digest_file(ctx, parent, name, path, |_, _| Ok(()))?;
                if existing.sha256 != wanted {
                    return Err(E::Conflict.into());
                }
                Ok(())
            }
        }
    }
    /// Bounded streaming write. Source is trusted local staging I/O, not a
    /// network reader. Cancellation is checked between I/O calls.
    pub fn write_from(
        &self,
        ctx: &ExecutionContext<'_>,
        path: &str,
        size: u64,
        checksum: Hash,
        condition: Precondition,
        source: &mut dyn Read,
    ) -> Result<Artifact> {
        ctx.checkpoint()?;
        let _guard = self.serial.try_lock().map_err(|_| E::Conflict)?;
        let (parent, name) = self.parent(path)?;
        let scan = self.scan(ctx)?;
        if size > self.limits.file_bytes
            || size > self.limits.root_bytes - scan.bytes
            || scan.entries.len() >= self.limits.entries
        {
            return Err(E::QuotaExceeded.into());
        }
        self.precondition(ctx, &parent, &name, path, condition)?;
        let stage_name = format!(
            "{TEMP_PREFIX}{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let mut file = open(
            &parent,
            &stage_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )?;
        let staged = Stage {
            parent: &parent,
            name: &stage_name,
            active: true,
        };
        let mut hash = Sha256::new();
        let mut buf = [0u8; CHUNK];
        let mut remaining = size;
        while remaining > 0 {
            ctx.checkpoint()?;
            let want = remaining.min(CHUNK as u64) as usize;
            let n = source.read(&mut buf[..want]).map_err(io_error)?;
            if n == 0 || n > want {
                return Err(E::InvalidRequest.into());
            }
            file.write_all(&buf[..n]).map_err(io_error)?;
            hash.update(&buf[..n]);
            remaining -= n as u64;
        }
        ctx.checkpoint()?;
        if source.read(&mut buf[..1]).map_err(io_error)? != 0 {
            return Err(E::InvalidRequest.into());
        }
        let actual: Hash = hash.finalize().into();
        if actual != checksum {
            return Err(E::Conflict.into());
        }
        file.sync_all().map_err(io_error)?;
        let (current_parent, _) = self.parent(path)?;
        let a = info(&parent)?;
        let b = info(&current_parent)?;
        if a.dev() != b.dev() || a.ino() != b.ino() {
            return Err(E::Conflict.into());
        }
        self.precondition(ctx, &parent, &name, path, condition)?;
        ctx.checkpoint()?;
        let mut staged = staged;
        match condition {
            Precondition::Absent => {
                fs::renameat_with(&parent, &stage_name, &parent, &name, RenameFlags::NOREPLACE)
            }
            Precondition::Match(_) => fs::renameat(&parent, &stage_name, &parent, &name),
        }
        .map_err(os_error)?;
        staged.active = false;
        // Publication already happened; failure of durability is ambiguous.
        parent.sync_all().map_err(|_| E::UnknownOutcome)?;
        Ok(Artifact {
            path: path.to_owned(),
            size,
            sha256: actual,
        })
    }
    pub fn run(&self, ctx: &ExecutionContext<'_>, input: Input) -> Result<Output> {
        ctx.checkpoint()?;
        if let Input::Write {
            path,
            data,
            checksum,
            precondition,
        } = input
        {
            if data.len() > CHUNK {
                return Err(E::QuotaExceeded.into());
            }
            return self
                .write_from(
                    ctx,
                    &path,
                    data.len() as u64,
                    checksum,
                    precondition,
                    &mut data.as_slice(),
                )
                .map(Output::Artifact);
        }
        let _guard = self.serial.try_lock().map_err(|_| E::Conflict)?;
        match input {
            Input::List {
                directory: path,
                limit,
            } => {
                valid_path(&path, true)?;
                check_limit(limit)?;
                let scan = self.scan(ctx)?;
                if !path.is_empty() && !scan.entries.iter().any(|e| e.path == path && e.directory) {
                    return Err(E::InvalidRequest.into());
                }
                bounded(
                    scan.entries
                        .into_iter()
                        .filter(|e| e.path.rsplit_once('/').map_or("", |(p, _)| p) == path),
                    limit,
                )
            }
            Input::Search { needle, limit } => {
                check_limit(limit)?;
                if !component(&needle) {
                    return Err(E::InvalidRequest.into());
                }
                bounded(
                    self.scan(ctx)?
                        .entries
                        .into_iter()
                        .filter(|e| e.path.contains(&needle)),
                    limit,
                )
            }
            Input::Metadata { path } => {
                let (parent, name) = self.parent(&path)?;
                self.scan(ctx)?;
                self.digest_file(ctx, &parent, &name, &path, |_, _| Ok(()))
                    .map(Output::Artifact)
            }
            Input::Read {
                path,
                offset,
                length,
                expected,
            } => {
                if length == 0 || length > CHUNK {
                    return Err(E::QuotaExceeded.into());
                }
                let end = offset.checked_add(length as u64).ok_or(E::InvalidRequest)?;
                let (parent, name) = self.parent(&path)?;
                self.scan(ctx)?;
                let mut data = Vec::with_capacity(length);
                let artifact = self.digest_file(ctx, &parent, &name, &path, |start, bytes| {
                    let stop = start + bytes.len() as u64;
                    let a = start.max(offset);
                    let b = stop.min(end);
                    if a < b {
                        data.extend_from_slice(&bytes[(a - start) as usize..(b - start) as usize]);
                    }
                    Ok(())
                })?;
                if offset > artifact.size {
                    return Err(E::InvalidRequest.into());
                }
                if expected.is_some_and(|h| h != artifact.sha256) {
                    return Err(E::Conflict.into());
                }
                Ok(Output::Read {
                    artifact,
                    offset,
                    data,
                })
            }
            Input::Write { .. } => Err(E::Internal.into()),
        }
    }
}
fn check_limit(limit: usize) -> Result<()> {
    if limit == 0 || limit > MAX_RESULTS {
        Err(E::QuotaExceeded.into())
    } else {
        Ok(())
    }
}
fn bounded(entries: impl Iterator<Item = Entry>, limit: usize) -> Result<Output> {
    let entries: Vec<_> = entries.take(limit + 1).collect();
    if entries.len() > limit {
        return Err(E::QuotaExceeded.into());
    }
    Ok(Output::Entries(entries))
}
struct Stage<'a> {
    parent: &'a File,
    name: &'a str,
    active: bool,
}
impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if self.active {
            // If cleanup fails, subsequent scan rejects the reserved name.
            let _ = fs::unlinkat(self.parent, self.name, AtFlags::empty());
        }
    }
}
impl Module for Root {
    type Input = Input;
    type Output = Output;
    fn execute<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        input: Input,
        _output: &'a dyn OutputSink,
    ) -> BoxFuture<'a, Output> {
        // Integration must schedule blocking file I/O away from async event loops.
        // Binary artifacts are not UTF-8 stdout.
        Box::pin(async move { self.run(context, input) })
    }
}

/// Fixture-only durable binary staging.
pub mod artifact_v2;

/// Finite, explicitly authorized v0.2 metadata adapter.
pub mod finite_stat;
