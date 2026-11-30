//! Separate local administrative approval ledger. No privileged executor or ingress.
use llmd_protocol::{AgentId, ErrorCode as E, JobId, LeaseId, RequestId, Result};
use rustix::fs::{self, Mode, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const MAX_RECORDS: usize = 128;
const MAX_INPUTS: usize = 128;
const MAX_LEDGER: usize = 16 * 1024 * 1024;
const MAX_DURATION: u64 = 900_000;
const MAX_BYTES: usize = 4096;
const NAME: &str = "admin-ledger.json";
const TEMP: &str = "admin-ledger.next";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub actor: RequestId,
    pub device: AgentId,
    pub job: JobId,
    pub lease: LeaseId,
    pub fence: u64,
    pub generation: RequestId,
    pub guest: RequestId,
    pub lease_deadline_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Argv(Vec<Vec<u8>>),
    Shell(Vec<u8>),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Once,
    Session,
}

/// Local schema only. Root identity is implicit and fixed; no arbitrary UID or
/// environment entries. The environment policy ID resolves locally.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: RequestId,
    pub scope: Scope,
    pub access: Access,
    pub operation: Operation,
    pub cwd: Vec<u8>,
    pub environment_policy: RequestId,
    pub duration_ms: u64,
}

fn digest_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

impl Request {
    /// Fixed version prefix and deterministic JSON struct/enum encoding. No maps.
    pub fn digest(&self) -> Result<[u8; 32]> {
        if self.scope.fence == 0
            || self.scope.lease_deadline_ms == 0
            || !(1..=MAX_DURATION).contains(&self.duration_ms)
            || self.cwd.first() != Some(&b'/')
            || self.cwd.len() > 1024
            || self.cwd.contains(&0)
        {
            return Err(E::InvalidRequest.into());
        }
        match &self.operation {
            Operation::Argv(args)
                if !args.is_empty()
                    && args.len() <= 32
                    && !args[0].is_empty()
                    && args.iter().all(|a| a.len() <= MAX_BYTES && !a.contains(&0))
                    && args.iter().map(Vec::len).sum::<usize>() <= MAX_BYTES => {}
            Operation::Shell(bytes)
                if !bytes.is_empty() && bytes.len() <= MAX_BYTES && !bytes.contains(&0) => {}
            _ => return Err(E::InvalidRequest.into()),
        }
        let mut bytes = b"LLMD-local-admin-request-v1\0".to_vec();
        bytes.extend(serde_json::to_vec(self).map_err(|_| E::InvalidRequest)?);
        Ok(digest_bytes(&bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Approved,
    Attempted,
    SessionActive,
    Succeeded,
    Failed,
    Unknown,
    Denied,
    Revoked,
    Expired,
    RestartInvalidated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FixtureOutcome {
    Success,
    Failure,
    Unknown,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    sequence: u64,
    digest: [u8; 32],
    outcome: Option<FixtureOutcome>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    request: Request,
    digest: [u8; 32],
    status: Status,
    boot: [u8; 16],
    approved_by: Option<u32>,
    approved_at_ms: Option<u64>,
    attempted_at_ms: Option<u64>,
    revoked_at_ms: Option<u64>,
    deadline_ms: u64,
    wall_deadline_ms: u64,
    last_change_ms: u64,
    inputs: Vec<Input>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Agent,
    Operator,
}

/// Trusted local bootstrap configuration, not supplied by a model.
pub struct Binding {
    pub agent_uid: u32,
    pub operator_uid: u32,
    pub actor: RequestId,
    pub device: AgentId,
    pub guest: RequestId,
    pub environment_policy: RequestId,
}

pub struct Ledger {
    directory: File,
    binding: Binding,
    boot: [u8; 16],
    started: Instant,
    wall_started: u64,
    inner: Mutex<Inner>,
}

struct Inner {
    state: State,
    last_elapsed: u64,
    last_wall: u64,
    poisoned: bool,
}

/// Non-serializable role capability bound to this service instance and socket.
/// Only trusted local server code may pass a connected accepted socket here.
pub struct Peer<'a> {
    ledger: &'a Ledger,
    role: Role,
    _socket: &'a UnixStream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub digest: [u8; 32],
    pub status: Status,
    pub boot: [u8; 16],
    pub deadline_ms: u64,
    pub wall_deadline_ms: u64,
    pub attempted: bool,
    pub last_sequence: u64,
}

fn wall_ms() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| E::Unavailable)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| E::Unavailable.into())
}

fn protected_dir(dir: &File, uid: u32) -> Result<()> {
    let m = dir.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o700 {
        return Err(E::Forbidden.into());
    }
    Ok(())
}

fn protected_file(file: &File, uid: u32) -> Result<()> {
    let m = file.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_file() || m.uid() != uid || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
        return Err(E::Forbidden.into());
    }
    Ok(())
}

fn read_state(dir: &File, uid: u32) -> Result<State> {
    let file = File::from(
        fs::openat(
            dir,
            NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| E::Unavailable)?,
    );
    protected_file(&file, uid)?;
    let mut bytes = Vec::new();
    file.take(MAX_LEDGER as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| E::Unavailable)?;
    if bytes.len() > MAX_LEDGER {
        return Err(E::QuotaExceeded.into());
    }
    let state: State = serde_json::from_slice(&bytes).map_err(|_| E::Unavailable)?;
    if state.version != 1 || state.entries.len() > MAX_RECORDS {
        return Err(E::Unavailable.into());
    }
    for (i, e) in state.entries.iter().enumerate() {
        if e.request.digest()? != e.digest
            || e.inputs.len() > MAX_INPUTS
            || e.inputs
                .iter()
                .enumerate()
                .any(|(j, x)| x.sequence != j as u64 + 1)
            || state.entries[..i]
                .iter()
                .any(|x| x.request.id == e.request.id)
        {
            return Err(E::Unavailable.into());
        }
    }
    Ok(state)
}

fn write_state(dir: &File, uid: u32, state: &State) -> Result<()> {
    protected_dir(dir, uid)?;
    let bytes = serde_json::to_vec(state).map_err(|_| E::Unavailable)?;
    if bytes.len() > MAX_LEDGER {
        return Err(E::QuotaExceeded.into());
    }
    let mut file = File::from(
        fs::openat(
            dir,
            TEMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| E::Unavailable)?,
    );
    protected_file(&file, uid)?;
    file.write_all(&bytes).map_err(|_| E::Unavailable)?;
    file.sync_all().map_err(|_| E::Unavailable)?;
    fs::renameat(dir, TEMP, dir, NAME).map_err(|_| E::Unavailable)?;
    dir.sync_all().map_err(|_| E::Unavailable)?;
    Ok(())
}

impl Inner {
    fn check_clock(&mut self, elapsed: u64, wall: u64) -> Result<()> {
        if self.poisoned || elapsed < self.last_elapsed || wall < self.last_wall {
            self.poisoned = true;
            return Err(E::Unavailable.into());
        }
        self.last_elapsed = elapsed;
        self.last_wall = wall;
        Ok(())
    }
}

impl Ledger {
    /// Directory FD must be obtained by trusted bootstrap through a protected
    /// ancestor chain. Its owner is the separate operator service UID.
    /// Initialize is explicit, never a fallback for a missing/corrupt ledger.
    pub fn open(directory: File, binding: Binding, initialize: bool) -> Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        if uid == 0
            || binding.operator_uid != uid
            || binding.agent_uid == 0
            || binding.agent_uid == uid
        {
            return Err(E::Forbidden.into());
        }
        protected_dir(&directory, uid)?;
        // Linux flock; independent opens of the directory contend. Hold for
        // the lifetime of this service, and serialize threads with the mutex.
        directory.try_lock().map_err(|_| E::Conflict)?;
        let wall = wall_ms()?;
        let mut state = if initialize {
            match fs::statat(&directory, NAME, fs::AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => {}
                _ => return Err(E::Conflict.into()),
            }
            State {
                version: 1,
                entries: Vec::new(),
            }
        } else {
            read_state(&directory, uid)?
        };
        // A leftover temp means the last write was interrupted. Never use it
        // as authority. Reopen invalidates every nonterminal grant regardless.
        match fs::unlinkat(&directory, TEMP, fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(_) => return Err(E::Unavailable.into()),
        }
        for e in &mut state.entries {
            e.status = match e.status {
                Status::Pending | Status::Approved => Status::RestartInvalidated,
                Status::Attempted | Status::SessionActive => Status::Unknown,
                old => old,
            };
        }
        write_state(&directory, uid, &state)?;
        Ok(Self {
            directory,
            binding,
            boot: rand::random(),
            started: Instant::now(),
            wall_started: wall,
            inner: Mutex::new(Inner {
                state,
                last_elapsed: 0,
                last_wall: wall,
                poisoned: false,
            }),
        })
    }

    pub fn authenticate<'a>(&'a self, socket: &'a UnixStream) -> Result<Peer<'a>> {
        let uid = rustix::net::sockopt::socket_peercred(socket)
            .map_err(|_| E::Unauthorized)?
            .uid
            .as_raw();
        let role = if uid == self.binding.operator_uid {
            Role::Operator
        } else if uid == self.binding.agent_uid {
            Role::Agent
        } else {
            return Err(E::Unauthorized.into());
        };
        Ok(Peer {
            ledger: self,
            role,
            _socket: socket,
        })
    }

    fn role(&self, peer: &Peer<'_>, expected: Role) -> Result<()> {
        if !std::ptr::eq(peer.ledger, self) || peer.role != expected {
            return Err(E::Forbidden.into());
        }
        Ok(())
    }

    fn bound(&self, scope: &Scope) -> Result<()> {
        if scope.actor != self.binding.actor
            || scope.device != self.binding.device
            || scope.guest != self.binding.guest
        {
            return Err(E::Forbidden.into());
        }
        Ok(())
    }

    fn transaction<T>(&self, action: impl FnOnce(&mut State, u64, u64) -> Result<T>) -> Result<T> {
        let mut inner = self.inner.lock().map_err(|_| E::Unavailable)?;
        let elapsed =
            u64::try_from(self.started.elapsed().as_millis()).map_err(|_| E::Unavailable)?;
        let wall = wall_ms().inspect_err(|_| inner.poisoned = true)?;
        inner.check_clock(elapsed, wall)?;
        if wall < self.wall_started {
            inner.poisoned = true;
            return Err(E::Unavailable.into());
        }
        let mut next = inner.state.clone();
        let out = action(&mut next, elapsed, wall)?;
        if write_state(&self.directory, self.binding.operator_uid, &next).is_err() {
            inner.poisoned = true;
            return Err(E::Unavailable.into());
        }
        inner.state = next;
        Ok(out)
    }

    fn entry<'a>(state: &'a mut State, id: &RequestId) -> Result<&'a mut Entry> {
        state
            .entries
            .iter_mut()
            .find(|e| e.request.id == *id)
            .ok_or_else(|| E::Forbidden.into())
    }

    fn view(e: &Entry) -> View {
        View {
            digest: e.digest,
            status: e.status,
            boot: e.boot,
            deadline_ms: e.deadline_ms,
            wall_deadline_ms: e.wall_deadline_ms,
            attempted: e.attempted_at_ms.is_some(),
            last_sequence: e.inputs.len() as u64,
        }
    }

    pub fn request(&self, peer: &Peer<'_>, request: Request) -> Result<View> {
        self.role(peer, Role::Agent)?;
        self.bound(&request.scope)?;
        if request.environment_policy != self.binding.environment_policy {
            return Err(E::Forbidden.into());
        }
        let digest = request.digest()?;
        self.transaction(|s, elapsed, wall| {
            if wall >= request.scope.lease_deadline_ms {
                return Err(E::Expired.into());
            }
            if let Some(old) = s.entries.iter().find(|e| e.request.id == request.id) {
                if old.request != request {
                    return Err(E::Conflict.into());
                }
                return Ok(Self::view(old));
            }
            if s.entries.len() >= MAX_RECORDS {
                return Err(E::QuotaExceeded.into());
            }
            let e = Entry {
                request,
                digest,
                status: Status::Pending,
                boot: self.boot,
                approved_by: None,
                approved_at_ms: None,
                attempted_at_ms: None,
                revoked_at_ms: None,
                deadline_ms: 0,
                wall_deadline_ms: 0,
                last_change_ms: elapsed,
                inputs: Vec::new(),
            };
            let view = Self::view(&e);
            s.entries.push(e);
            Ok(view)
        })
    }

    /// Operator-only exact request presentation; no logs, no model output.
    pub fn review(&self, peer: &Peer<'_>, id: &RequestId) -> Result<Request> {
        self.role(peer, Role::Operator)?;
        self.transaction(|s, _, _| Ok(Self::entry(s, id)?.request.clone()))
    }

    pub fn query(&self, peer: &Peer<'_>, id: &RequestId) -> Result<View> {
        if !std::ptr::eq(peer.ledger, self) {
            return Err(E::Forbidden.into());
        }
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, id)?;
            self.bound(&e.request.scope)?;
            Self::expire(e, elapsed, wall);
            Ok(Self::view(e))
        })
    }

    fn expire(e: &mut Entry, elapsed: u64, wall: u64) {
        if (wall >= e.request.scope.lease_deadline_ms
            || (e.deadline_ms != 0 && elapsed >= e.deadline_ms)
            || (e.wall_deadline_ms != 0 && wall >= e.wall_deadline_ms))
            && matches!(
                e.status,
                Status::Pending | Status::Approved | Status::SessionActive
            )
        {
            e.status = Status::Expired;
            e.last_change_ms = elapsed;
        }
    }

    /// Trusted operator console calls only after human confirmation of review.
    /// A digest is correlation, not a bearer credential or proof of approval.
    pub fn decide(
        &self,
        peer: &Peer<'_>,
        id: &RequestId,
        digest: [u8; 32],
        approve: bool,
    ) -> Result<View> {
        self.role(peer, Role::Operator)?;
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, id)?;
            Self::expire(e, elapsed, wall);
            if e.status != Status::Pending || e.boot != self.boot || e.digest != digest {
                return Err(E::Conflict.into());
            }
            e.approved_by = Some(self.binding.operator_uid);
            e.approved_at_ms = Some(wall);
            e.wall_deadline_ms = wall
                .saturating_add(e.request.duration_ms)
                .min(e.request.scope.lease_deadline_ms);
            e.status = if approve {
                Status::Approved
            } else {
                Status::Denied
            };
            e.deadline_ms = elapsed
                .checked_add(
                    e.request
                        .duration_ms
                        .min(e.request.scope.lease_deadline_ms.saturating_sub(wall)),
                )
                .ok_or(E::Unavailable)?;
            e.last_change_ms = elapsed;
            Ok(Self::view(e))
        })
    }

    /// Revocation forbids future admissions, not evidence of termination.
    pub fn revoke(&self, peer: &Peer<'_>, id: &RequestId) -> Result<View> {
        self.role(peer, Role::Operator)?;
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, id)?;
            Self::expire(e, elapsed, wall);
            if !matches!(
                e.status,
                Status::Pending | Status::Approved | Status::Attempted | Status::SessionActive
            ) {
                return Err(E::Conflict.into());
            }
            e.status = Status::Revoked;
            e.revoked_at_ms = Some(wall);
            e.last_change_ms = elapsed;
            Ok(Self::view(e))
        })
    }

    // Only fixture tests use this boundary. A future broker must independently
    // bind live scheduler scope and check clock/revocation at submission.
    fn begin(&self, peer: &Peer<'_>, request: &Request, digest: [u8; 32]) -> Result<()> {
        self.role(peer, Role::Agent)?;
        self.bound(&request.scope)?;
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, &request.id)?;
            Self::expire(e, elapsed, wall);
            if e.status != Status::Approved
                || e.boot != self.boot
                || e.approved_by != Some(self.binding.operator_uid)
                || e.request != *request
                || e.digest != digest
                || request.digest()? != digest
            {
                return Err(E::Forbidden.into());
            }
            e.status = Status::Attempted;
            e.attempted_at_ms = Some(wall);
            e.last_change_ms = elapsed;
            Ok(())
        })
    }

    /// Fake executor only: no commands, processes, callbacks, IPC or shell.
    /// Attempted is committed before the synthetic result.
    pub fn fixture_dispatch(
        &self,
        peer: &Peer<'_>,
        request: &Request,
        digest: [u8; 32],
        result: FixtureOutcome,
    ) -> Result<View> {
        self.begin(peer, request, digest)?;
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, &request.id)?;
            if e.status != Status::Attempted {
                return Err(E::UnknownOutcome.into());
            }
            e.status = match (result, e.request.access) {
                (FixtureOutcome::Success, Access::Once) => Status::Succeeded,
                (FixtureOutcome::Success, Access::Session)
                    if elapsed < e.deadline_ms && wall < e.wall_deadline_ms =>
                {
                    Status::SessionActive
                }
                (FixtureOutcome::Success, Access::Session) => Status::Unknown,
                (FixtureOutcome::Failure, _) => Status::Failed,
                (FixtureOutcome::Unknown, _) => Status::Unknown,
            };
            e.last_change_ms = elapsed;
            Ok(Self::view(e))
        })
        .map_err(|_| E::UnknownOutcome.into())
    }

    /// Input belongs to the exact approval, current service generation and
    /// next sequence. Only fake submission; no input bytes retained or logged.
    pub fn fixture_input(
        &self,
        peer: &Peer<'_>,
        request: &Request,
        view: View,
        bytes: &[u8],
        result: FixtureOutcome,
    ) -> Result<View> {
        self.role(peer, Role::Agent)?;
        self.bound(&request.scope)?;
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(E::InvalidRequest.into());
        }
        let seq = view.last_sequence.checked_add(1).ok_or(E::QuotaExceeded)?;
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, &request.id)?;
            Self::expire(e, elapsed, wall);
            if e.status != Status::SessionActive
                || e.boot != self.boot
                || view.boot != e.boot
                || e.digest != view.digest
                || e.request != *request
                || e.inputs.len() as u64 + 1 != seq
                || e.inputs.last().is_some_and(|i| i.outcome.is_none())
            {
                return Err(E::Forbidden.into());
            }
            if e.inputs.len() >= MAX_INPUTS {
                return Err(E::QuotaExceeded.into());
            }
            e.inputs.push(Input {
                sequence: seq,
                digest: digest_bytes(bytes),
                outcome: None,
            });
            e.last_change_ms = elapsed;
            Ok(())
        })?;
        self.transaction(|s, elapsed, wall| {
            let e = Self::entry(s, &request.id)?;
            let input = e.inputs.last_mut().ok_or(E::UnknownOutcome)?;
            if input.sequence != seq || input.outcome.is_some() {
                return Err(E::UnknownOutcome.into());
            }
            input.outcome = Some(result);
            if e.status == Status::SessionActive {
                if result != FixtureOutcome::Success {
                    e.status = Status::Unknown;
                } else {
                    Self::expire(e, elapsed, wall);
                }
            }
            e.last_change_ms = elapsed;
            Ok(Self::view(e))
        })
        .map_err(|_| E::UnknownOutcome.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn binding() -> Binding {
        let uid = rustix::process::geteuid().as_raw();
        Binding {
            agent_uid: if uid == 12345 { 12346 } else { 12345 },
            operator_uid: uid,
            actor: RequestId::new("actor").unwrap(),
            device: AgentId::new("device").unwrap(),
            guest: RequestId::new("guest").unwrap(),
            environment_policy: RequestId::new("clean").unwrap(),
        }
    }

    fn setup() -> (tempfile::TempDir, Ledger, UnixStream) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let ledger = Ledger::open(File::open(dir.path()).unwrap(), binding(), true).unwrap();
        let (sock, _) = UnixStream::pair().unwrap();
        (dir, ledger, sock)
    }

    fn req(access: Access) -> Request {
        Request {
            id: RequestId::new("request").unwrap(),
            scope: Scope {
                actor: binding().actor,
                device: binding().device,
                job: JobId::new("job").unwrap(),
                lease: LeaseId::new("lease").unwrap(),
                fence: 1,
                generation: RequestId::new("generation").unwrap(),
                guest: binding().guest,
                lease_deadline_ms: wall_ms().unwrap() + 60_000,
            },
            access,
            operation: Operation::Argv(vec![b"fixture".to_vec()]),
            cwd: b"/fixture".to_vec(),
            environment_policy: binding().environment_policy,
            duration_ms: 30_000,
        }
    }

    fn agent<'a>(ledger: &'a Ledger, socket: &'a UnixStream) -> Peer<'a> {
        // Test-only role injection; real operator authentication uses SO_PEERCRED.
        Peer {
            ledger,
            role: Role::Agent,
            _socket: socket,
        }
    }

    #[test]
    fn peer_roles_and_exact_approval() {
        let (_dir, ledger, socket) = setup();
        let op = ledger.authenticate(&socket).unwrap();
        let a = agent(&ledger, &socket);
        let r = req(Access::Once);
        let d = r.digest().unwrap();
        assert!(ledger.request(&op, r.clone()).is_err());
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
        ledger.request(&a, r.clone()).unwrap();
        assert!(ledger.decide(&a, &r.id, d, true).is_err());
        assert!(ledger.review(&a, &r.id).is_err());
        assert!(ledger.revoke(&a, &r.id).is_err());
        assert!(ledger.review(&op, &r.id).unwrap() == r);
        assert!(ledger.decide(&op, &r.id, [0; 32], true).is_err());
        ledger.decide(&op, &r.id, d, true).unwrap();
        let mut changed = r.clone();
        changed.cwd = b"/changed".to_vec();
        assert!(ledger
            .fixture_dispatch(&a, &changed, d, FixtureOutcome::Success)
            .is_err());
        assert_eq!(
            ledger
                .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
                .unwrap()
                .status,
            Status::Succeeded
        );
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
    }

    #[test]
    fn crash_reopen_and_exclusive_writer() {
        let (dir, ledger, socket) = setup();
        let r = req(Access::Once);
        let d = r.digest().unwrap();
        {
            let a = agent(&ledger, &socket);
            let op = ledger.authenticate(&socket).unwrap();
            ledger.request(&a, r.clone()).unwrap();
            ledger.decide(&op, &r.id, d, true).unwrap();
            ledger.begin(&a, &r, d).unwrap();
            assert!(Ledger::open(File::open(dir.path()).unwrap(), binding(), false).is_err());
        }
        drop(ledger);
        let ledger = Ledger::open(File::open(dir.path()).unwrap(), binding(), false).unwrap();
        let a = agent(&ledger, &socket);
        let view = ledger.query(&a, &r.id).unwrap();
        assert_eq!(view.status, Status::Unknown);
        assert!(view.attempted);
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
    }

    #[test]
    fn concurrent_consumers() {
        let (_dir, ledger, socket) = setup();
        let r = req(Access::Once);
        let d = r.digest().unwrap();
        ledger.request(&agent(&ledger, &socket), r.clone()).unwrap();
        ledger
            .decide(&ledger.authenticate(&socket).unwrap(), &r.id, d, true)
            .unwrap();
        std::thread::scope(|s| {
            let run = || {
                ledger
                    .fixture_dispatch(&agent(&ledger, &socket), &r, d, FixtureOutcome::Success)
                    .is_ok()
            };
            let x = s.spawn(run);
            let y = s.spawn(run);
            assert_ne!(x.join().unwrap(), y.join().unwrap());
        });
    }

    #[test]
    fn session_revocation_and_replay() {
        let (_dir, ledger, socket) = setup();
        let a = agent(&ledger, &socket);
        let op = ledger.authenticate(&socket).unwrap();
        let r = req(Access::Session);
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        ledger.decide(&op, &r.id, d, true).unwrap();
        let v = ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .unwrap();
        assert_eq!(v.status, Status::SessionActive);
        let v2 = ledger
            .fixture_input(&a, &r, v, b"fixture", FixtureOutcome::Success)
            .unwrap();
        assert_eq!(v2.last_sequence, 1);
        assert!(ledger
            .fixture_input(&a, &r, v, b"changed", FixtureOutcome::Success)
            .is_err());
        ledger.revoke(&op, &r.id).unwrap();
        assert!(ledger
            .fixture_input(&a, &r, v2, b"fixture", FixtureOutcome::Success)
            .is_err());
        assert!(ledger.decide(&op, &r.id, d, true).is_err());
    }

    #[test]
    fn expiry_and_clock_regression() {
        let (_dir, ledger, socket) = setup();
        let a = agent(&ledger, &socket);
        let op = ledger.authenticate(&socket).unwrap();
        let mut r = req(Access::Once);
        r.duration_ms = 1;
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        ledger.decide(&op, &r.id, d, true).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert_eq!(ledger.query(&a, &r.id).unwrap().status, Status::Expired);
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
        {
            let mut inner = ledger.inner.lock().unwrap();
            let last = inner.last_wall;
            assert!(inner.check_clock(0, last - 1).is_err());
        }
        assert!(ledger.query(&a, &r.id).is_err());
    }

    #[test]
    fn session_unknown_and_restart() {
        let (dir, ledger, socket) = setup();
        let r = req(Access::Session);
        let d = r.digest().unwrap();
        {
            let a = agent(&ledger, &socket);
            let op = ledger.authenticate(&socket).unwrap();
            ledger.request(&a, r.clone()).unwrap();
            ledger.decide(&op, &r.id, d, true).unwrap();
            let v = ledger
                .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
                .unwrap();
            let v = ledger
                .fixture_input(&a, &r, v, b"fixture", FixtureOutcome::Unknown)
                .unwrap();
            assert_eq!(v.status, Status::Unknown);
            assert!(ledger
                .fixture_input(&a, &r, v, b"fixture", FixtureOutcome::Success)
                .is_err());
        }
        drop(ledger);
        let ledger = Ledger::open(File::open(dir.path()).unwrap(), binding(), false).unwrap();
        let a = agent(&ledger, &socket);
        assert_eq!(ledger.query(&a, &r.id).unwrap().status, Status::Unknown);
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
    }

    #[test]
    fn deny_failure_and_wall_cap() {
        let (_dir, ledger, socket) = setup();
        let a = agent(&ledger, &socket);
        let op = ledger.authenticate(&socket).unwrap();
        let mut r = req(Access::Once);
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        let denied = ledger.decide(&op, &r.id, d, false).unwrap();
        assert_eq!(denied.status, Status::Denied);
        assert!(!denied.attempted);
        assert!(ledger.decide(&op, &r.id, d, true).is_err());
        r.id = RequestId::new("failure").unwrap();
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        ledger.decide(&op, &r.id, d, true).unwrap();
        let failed = ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Failure)
            .unwrap();
        assert_eq!(failed.status, Status::Failed);
        assert!(failed.attempted);
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
        r.id = RequestId::new("wall_cap").unwrap();
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        let grant = ledger.decide(&op, &r.id, d, true).unwrap();
        let inner = ledger.inner.lock().unwrap();
        let mut entry = inner.state.entries.last().unwrap().clone();
        Ledger::expire(&mut entry, 0, grant.wall_deadline_ms);
        assert_eq!(entry.status, Status::Expired);
    }

    #[test]
    fn restart_invalidates_approved_and_active_session() {
        let (dir, ledger, socket) = setup();
        let a = agent(&ledger, &socket);
        let op = ledger.authenticate(&socket).unwrap();
        let r = req(Access::Once);
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        ledger.decide(&op, &r.id, d, true).unwrap();
        let mut session = req(Access::Session);
        session.id = RequestId::new("session").unwrap();
        let sd = session.digest().unwrap();
        ledger.request(&a, session.clone()).unwrap();
        ledger.decide(&op, &session.id, sd, true).unwrap();
        let v = ledger
            .fixture_dispatch(&a, &session, sd, FixtureOutcome::Success)
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(File::open(dir.path()).unwrap(), binding(), false).unwrap();
        let a = agent(&ledger, &socket);
        let old = ledger.query(&a, &r.id).unwrap();
        assert_eq!(old.status, Status::RestartInvalidated);
        assert!(!old.attempted);
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
        let old = ledger.query(&a, &session.id).unwrap();
        assert_eq!(old.status, Status::Unknown);
        assert!(old.attempted);
        assert!(ledger
            .fixture_input(&a, &session, v, b"fixture", FixtureOutcome::Success)
            .is_err());
    }

    #[test]
    fn revoke_after_attempt_preserves_marker() {
        let (_dir, ledger, socket) = setup();
        let a = agent(&ledger, &socket);
        let op = ledger.authenticate(&socket).unwrap();
        let r = req(Access::Session);
        let d = r.digest().unwrap();
        ledger.request(&a, r.clone()).unwrap();
        ledger.decide(&op, &r.id, d, true).unwrap();
        ledger.begin(&a, &r, d).unwrap();
        let v = ledger.revoke(&op, &r.id).unwrap();
        assert_eq!(v.status, Status::Revoked);
        assert!(v.attempted);
        assert!(ledger
            .fixture_dispatch(&a, &r, d, FixtureOutcome::Success)
            .is_err());
    }
}

/// Bounded local Unix IPC; no execution endpoint.
pub mod ipc;

pub mod session_policy;
