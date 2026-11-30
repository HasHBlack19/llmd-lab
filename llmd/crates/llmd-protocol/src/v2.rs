//! Strict v0.2 wire ABI. Legacy v0.1 is deliberately separate.
use crate::{
    AgentId, ErrorCode as E, JobId, JobState, LeaseId, ProtocolError, RequestId, Result, Stream,
    Version, MAX_ECHO_BYTES, MAX_JSON_BYTES, MAX_OUTPUT_BYTES,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashSet;

pub const VERSION: Version = Version { major: 0, minor: 2 };
pub const MAX_SAFE: u64 = 9_007_199_254_740_991;
pub const HEARTBEAT_FRESH_MS: u64 = 30_000;
pub const ARTIFACT_ITEM_BYTES: u64 = 1_048_576;
pub const ARTIFACT_TOTAL_BYTES: u64 = 4_194_304;
pub const ARTIFACT_COUNT: u16 = 32;
fn invalid() -> ProtocolError {
    E::InvalidRequest.into()
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(invalid())
    }
}
fn safe(n: u64) -> Result<()> {
    require(n <= MAX_SAFE)
}
fn positive(n: u64) -> Result<()> {
    require(n > 0 && n <= MAX_SAFE)
}
fn version(v: Version) -> Result<()> {
    if v == VERSION {
        Ok(())
    } else {
        Err(E::UnsupportedVersion.into())
    }
}
fn cap(n: usize, max: usize) -> Result<()> {
    if n <= max {
        Ok(())
    } else {
        Err(E::QuotaExceeded.into())
    }
}

/// Shape validation is not authorization, durable ordering or proof of an effect.
pub trait Wire: Serialize + DeserializeOwned {
    fn validate(&self) -> Result<()>;
}

/// The JSON grammar is checked by serde_json first. This additional bounded pass
/// rejects duplicate decoded object keys and noncanonical numeric lexemes even
/// when a serde target would otherwise discard or coerce them.
struct Lex<'a> {
    b: &'a [u8],
    i: usize,
}
impl Lex<'_> {
    fn ws(&mut self) {
        while self
            .b
            .get(self.i)
            .is_some_and(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
        {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.i).copied()
    }
    fn take(&mut self, c: u8) -> Result<()> {
        require(self.peek() == Some(c))?;
        self.i += 1;
        Ok(())
    }
    fn string(&mut self) -> Result<String> {
        self.ws();
        let start = self.i;
        self.take(b'"')?;
        while let Some(&b) = self.b.get(self.i) {
            self.i += 1;
            if b == b'\\' {
                self.i += 1;
            } else if b == b'"' {
                return serde_json::from_slice(&self.b[start..self.i]).map_err(|_| invalid());
            }
        }
        Err(invalid())
    }
    fn value(&mut self, depth: usize) -> Result<()> {
        require(depth <= 64)?;
        match self.peek().ok_or_else(invalid)? {
            b'{' => {
                self.take(b'{')?;
                let mut keys = HashSet::new();
                if self.peek() != Some(b'}') {
                    loop {
                        require(keys.insert(self.string()?))?;
                        self.take(b':')?;
                        self.value(depth + 1)?;
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.take(b',')?;
                    }
                }
                self.take(b'}')
            }
            b'[' => {
                self.take(b'[')?;
                if self.peek() != Some(b']') {
                    loop {
                        self.value(depth + 1)?;
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.take(b',')?;
                    }
                }
                self.take(b']')
            }
            b'"' => {
                self.string()?;
                Ok(())
            }
            _ => {
                let start = self.i;
                while self.b.get(self.i).is_some_and(|b| {
                    !matches!(b, b',' | b']' | b'}' | b' ' | b'\r' | b'\n' | b'\t')
                }) {
                    self.i += 1;
                }
                let t = &self.b[start..self.i];
                if matches!(t, b"true" | b"false" | b"null") {
                    return Ok(());
                }
                require(
                    !t.is_empty()
                        && t.iter().all(u8::is_ascii_digit)
                        && (t.len() == 1 || t[0] != b'0'),
                )?;
                let n = std::str::from_utf8(t)
                    .map_err(|_| invalid())?
                    .parse::<u64>()
                    .map_err(|_| invalid())?;
                safe(n)
            }
        }
    }
}
pub fn strict_json(bytes: &[u8]) -> Result<serde_json::Value> {
    cap(bytes.len(), MAX_JSON_BYTES)?;
    let value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let mut lex = Lex { b: bytes, i: 0 };
    lex.value(0)?;
    lex.ws();
    require(lex.i == bytes.len())?;
    Ok(value)
}
pub fn decode<T: Wire>(bytes: &[u8]) -> Result<T> {
    let parsed = strict_json(bytes)?;
    let typed: T = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    // Exact typed structure, including required nulls and unit variant shape.
    // Object key order and whitespace are irrelevant; ignored fields are not.
    require(serde_json::to_value(&typed).map_err(|_| invalid())? == parsed)?;
    typed.validate()?;
    Ok(typed)
}
pub fn encode<T: Wire>(value: &T) -> Result<Vec<u8>> {
    value.validate()?;
    let bytes = crate::encode(value)?;
    strict_json(&bytes)?;
    Ok(bytes)
}
macro_rules! dto {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $(pub $field: $ty),* }
    }
}
macro_rules! wire {
    ($name:ty, $s:ident, $body:block) => { impl Wire for $name { fn validate(&$s) -> Result<()> $body } };
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Heartbeat,
    Claim,
    Events,
    Complete,
    Renew,
    Receipt,
    Reconcile,
}
impl Route {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Heartbeat => "/v2/agent/heartbeat",
            Self::Claim => "/v2/agent/claim",
            Self::Events => "/v2/agent/events",
            Self::Complete => "/v2/agent/complete",
            Self::Renew => "/v2/agent/renew",
            Self::Receipt => "/v2/agent/receipt",
            Self::Reconcile => "/v2/agent/reconcile",
        }
    }
    pub const fn mutation(self) -> bool {
        !matches!(self, Self::Receipt)
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Ping,
    Echo,
    #[serde(rename = "system.status")]
    SystemStatus,
    TerminalOpen,
    TerminalOpenLive,
    TerminalWrite,
    TerminalRead,
    TerminalResize,
    TerminalClose,
    FilesList,
    FilesSearch,
    FilesStat,
    FilesRead,
    FilesWrite,
    ProcessStart,
    ProcessStatus,
    ProcessStop,
    BrowserBatch,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "encoding",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Data {
    Utf8(String),
    Hex(String),
}
impl Data {
    pub fn byte_len(&self) -> Result<usize> {
        match self {
            Self::Utf8(s) => {
                cap(s.len(), 4096)?;
                Ok(s.len())
            }
            Self::Hex(s) => {
                cap(s.len(), 8192)?;
                require(
                    s.len() % 2 == 0
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                )?;
                Ok(s.len() / 2)
            }
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WritePrecondition {
    Absent,
    Match { sha256: String },
}
dto!(ArtifactRef {
    artifact_id: RequestId,
    size: u64,
    sha256: String,
    media_type: String
});
fn hash(s: &str) -> Result<()> {
    require(
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
    )
}
wire!(ArtifactRef, self, {
    safe(self.size)?;
    if self.size > ARTIFACT_ITEM_BYTES {
        return Err(E::QuotaExceeded.into());
    }
    hash(&self.sha256)?;
    require(matches!(
        self.media_type.as_str(),
        "application/octet-stream" | "image/png" | "text/plain"
    ))
});
dto!(ArtifactGrant {
    grant_id: RequestId,
    actor_id: RequestId,
    agent_id: AgentId,
    job_id: JobId,
    lease: Lease,
    artifact: ArtifactRef
});
wire!(ArtifactGrant, self, {
    self.lease.validate()?;
    self.artifact.validate()
});
dto!(ArtifactReceipt {
    grant_id: RequestId,
    artifact: ArtifactRef
});
wire!(ArtifactReceipt, self, { self.artifact.validate() });
impl ArtifactReceipt {
    pub fn validate_for(&self, g: &ArtifactGrant) -> Result<()> {
        self.validate()?;
        g.validate()?;
        if self.grant_id != g.grant_id || self.artifact != g.artifact {
            return Err(E::Conflict.into());
        }
        Ok(())
    }
}
dto!(ProcessLimits {
    memory_bytes: u64,
    tasks: u32,
    cpu_millis_per_second: u32,
    runtime_ms: u64
});
wire!(ProcessLimits, self, {
    require(
        (1..=536_870_912).contains(&self.memory_bytes)
            && (1..=128).contains(&self.tasks)
            && (1..=1000).contains(&self.cpu_millis_per_second)
            && (1..=300_000).contains(&self.runtime_ms),
    )
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserAction {
    Navigate { url: String },
    Inspect,
    Screenshot,
    Click { selector: String },
    Fill { selector: String, text: String },
}
dto!(BrowserBatch { timeout_ms: u32, actions: Vec<BrowserAction> });
wire!(BrowserBatch, self, {
    require(
        (1..=15_000).contains(&self.timeout_ms)
            && !self.actions.is_empty()
            && matches!(self.actions.first(), Some(BrowserAction::Navigate { .. })),
    )?;
    cap(self.actions.len(), 16)?;
    let mut screenshots = 0;
    for a in &self.actions {
        match a {
            BrowserAction::Navigate { url } => {
                fixture_url(url)?;
            }
            BrowserAction::Click { selector } => {
                selector_ok(selector)?;
            }
            BrowserAction::Fill { selector, text } => {
                selector_ok(selector)?;
                cap(text.len(), 4096)?;
                require(!text.contains('\0'))?;
            }
            BrowserAction::Screenshot => screenshots += 1,
            BrowserAction::Inspect => {}
        }
    }
    cap(screenshots, 2)
});
fn selector_ok(s: &str) -> Result<()> {
    cap(s.len(), 512)?;
    require(!s.is_empty() && !s.contains('\0'))
}
// Wire shape only; D15 must additionally match the single locally approved
// fixture origin and enforce OS egress isolation.
fn fixture_url(url: &str) -> Result<()> {
    cap(url.len(), 2048)?;
    let tail = url.strip_prefix("http://127.0.0.1:").ok_or_else(invalid)?;
    let (port, path) = tail.split_once('/').ok_or_else(invalid)?;
    require(
        port.parse::<u16>()
            .is_ok_and(|p| p != 0 && p.to_string() == port)
            && !path.starts_with('/')
            && !path.contains("//")
            && !path.split('/').any(|s| s == "." || s == "..")
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b)),
    )
}
fn component_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p != "."
        && p != ".."
        && !p.starts_with(".llmd-stage-")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn path_ok(s: &str, root_ok: bool) -> Result<()> {
    if root_ok && s.is_empty() {
        return Ok(());
    }
    cap(s.len(), 512)?;
    require(s.split('/').count() <= 16 && s.split('/').all(component_ok))
}
fn size_ok(rows: u16, cols: u16) -> Result<()> {
    require((1..=500).contains(&rows) && (1..=500).contains(&cols))
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    Ping,
    Echo {
        text: String,
    },
    #[serde(rename = "system.status")]
    SystemStatus,
    TerminalOpen {
        profile_id: RequestId,
        rows: u16,
        cols: u16,
        ttl_ms: u64,
    },
    TerminalOpenLive {
        profile_id: RequestId,
        rows: u16,
        cols: u16,
    },
    TerminalWrite {
        session_id: RequestId,
        write_id: RequestId,
        data: Data,
    },
    TerminalRead {
        session_id: RequestId,
        cursor: u64,
        max_bytes: u16,
    },
    TerminalResize {
        session_id: RequestId,
        rows: u16,
        cols: u16,
    },
    TerminalClose {
        session_id: RequestId,
    },
    FilesList {
        root: RequestId,
        directory: String,
        limit: u16,
    },
    FilesSearch {
        root: RequestId,
        needle: String,
        limit: u16,
    },
    FilesStat {
        root: RequestId,
        path: String,
    },
    FilesRead {
        root: RequestId,
        path: String,
        offset: u64,
        length: u64,
        expected_sha256: Option<String>,
    },
    FilesWrite {
        root: RequestId,
        path: String,
        artifact_id: RequestId,
        precondition: WritePrecondition,
    },
    ProcessStart {
        profile_id: RequestId,
        limits: ProcessLimits,
    },
    ProcessStatus {
        process_id: RequestId,
    },
    ProcessStop {
        process_id: RequestId,
    },
    BrowserBatch(BrowserBatch),
}
impl Operation {
    pub fn kind(&self) -> OperationKind {
        use OperationKind as K;
        match self {
            Self::Ping => K::Ping,
            Self::Echo { .. } => K::Echo,
            Self::SystemStatus => K::SystemStatus,
            Self::TerminalOpen { .. } => K::TerminalOpen,
            Self::TerminalOpenLive { .. } => K::TerminalOpenLive,
            Self::TerminalWrite { .. } => K::TerminalWrite,
            Self::TerminalRead { .. } => K::TerminalRead,
            Self::TerminalResize { .. } => K::TerminalResize,
            Self::TerminalClose { .. } => K::TerminalClose,
            Self::FilesList { .. } => K::FilesList,
            Self::FilesSearch { .. } => K::FilesSearch,
            Self::FilesStat { .. } => K::FilesStat,
            Self::FilesRead { .. } => K::FilesRead,
            Self::FilesWrite { .. } => K::FilesWrite,
            Self::ProcessStart { .. } => K::ProcessStart,
            Self::ProcessStatus { .. } => K::ProcessStatus,
            Self::ProcessStop { .. } => K::ProcessStop,
            Self::BrowserBatch(_) => K::BrowserBatch,
        }
    }
}
wire!(Operation, self, {
    match self {
        Self::Echo { text } => cap(text.len(), MAX_ECHO_BYTES),
        Self::TerminalOpen {
            rows, cols, ttl_ms, ..
        } => {
            size_ok(*rows, *cols)?;
            require((1..=300_000).contains(ttl_ms))
        }
        Self::TerminalOpenLive { rows, cols, .. } => size_ok(*rows, *cols),
        Self::TerminalWrite { data, .. } => require(data.byte_len()? > 0),
        Self::TerminalRead {
            cursor, max_bytes, ..
        } => {
            safe(*cursor)?;
            require((4..=4096).contains(max_bytes))
        }
        Self::TerminalResize { rows, cols, .. } => size_ok(*rows, *cols),
        Self::FilesList {
            directory, limit, ..
        } => {
            path_ok(directory, true)?;
            require((1..=128).contains(limit))
        }
        Self::FilesSearch { needle, limit, .. } => {
            require(component_ok(needle) && (1..=128).contains(limit))
        }
        Self::FilesStat { path, .. } => path_ok(path, false),
        Self::FilesRead {
            path,
            offset,
            length,
            expected_sha256,
            ..
        } => {
            path_ok(path, false)?;
            safe(*offset)?;
            require(
                (1..=ARTIFACT_ITEM_BYTES).contains(length)
                    && offset.checked_add(*length).is_some_and(|n| n <= MAX_SAFE),
            )?;
            if let Some(h) = expected_sha256 {
                hash(h)?;
            }
            Ok(())
        }
        Self::FilesWrite {
            path, precondition, ..
        } => {
            path_ok(path, false)?;
            if let WritePrecondition::Match { sha256 } = precondition {
                hash(sha256)?;
            }
            Ok(())
        }
        Self::ProcessStart { limits, .. } => limits.validate(),
        Self::BrowserBatch(b) => b.validate(),
        _ => Ok(()),
    }
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopState {
    Running,
    StopRequested,
    Stopping,
    StoppedVerified,
    Unknown,
}
dto!(FileEntry {
    path: String,
    directory: bool,
    size: u64
});
dto!(TerminalRead {
    cursor: u64,
    next_cursor: u64,
    data: Data,
    eof: bool
});
wire!(TerminalRead, self, {
    safe(self.cursor)?;
    safe(self.next_cursor)?;
    require(self.cursor.checked_add(self.data.byte_len()? as u64) == Some(self.next_cursor))
});
dto!(ProcessStatus { process_id:RequestId, state:StopState, exit_code:Option<u32>, signal:Option<u32> });
wire!(ProcessStatus, self, {
    require(!(self.exit_code.is_some() && self.signal.is_some()) && (self.signal != Some(0)))
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum BrowserObservation {
    Navigated { url: String },
    Dom { text: String, truncated: bool },
    Screenshot(ArtifactRef),
    Clicked,
    Filled,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum OperationResult {
    Pong,
    Echo {
        text: String,
    },
    #[serde(rename = "system.status")]
    SystemStatus {
        accepting: bool,
        active_job_limit: u16,
    },
    TerminalOpened {
        session_id: RequestId,
        expires_at: u64,
    },
    TerminalOpenedLive {
        session_id: RequestId,
        #[serde(deserialize_with = "required_nullable_end")]
        policy_end_at: Option<u64>,
    },
    TerminalWritten {
        session_id: RequestId,
        write_id: RequestId,
        bytes: u16,
    },
    TerminalRead(TerminalRead),
    TerminalResized {
        session_id: RequestId,
        rows: u16,
        cols: u16,
    },
    TerminalClosed {
        session_id: RequestId,
        state: StopState,
    },
    FilesEntries {
        entries: Vec<FileEntry>,
    },
    FilesStat(FileEntry),
    FilesRead {
        offset: u64,
        artifact: ArtifactRef,
    },
    FilesWritten(ArtifactRef),
    ProcessStarted(ProcessStatus),
    ProcessStatus(ProcessStatus),
    ProcessStopped(ProcessStatus),
    BrowserBatch {
        observations: Vec<BrowserObservation>,
    },
}
// Missing policy_end_at is invalid; explicit JSON null is the unbounded mode.
fn required_nullable_end<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    Option::<u64>::deserialize(deserializer)
}

fn entry(e: &FileEntry) -> Result<()> {
    path_ok(&e.path, false)?;
    safe(e.size)
}
wire!(OperationResult, self, {
    match self {
        Self::Echo { text } => cap(text.len(), MAX_ECHO_BYTES),
        Self::SystemStatus {
            active_job_limit, ..
        } => require(*active_job_limit == 1),
        Self::TerminalOpened { expires_at, .. } => positive(*expires_at),
        Self::TerminalOpenedLive { policy_end_at, .. } => policy_end_at.map_or(Ok(()), positive),
        Self::TerminalWritten { bytes, .. } => require(*bytes <= 4096),
        Self::TerminalRead(r) => r.validate(),
        Self::TerminalResized { rows, cols, .. } => size_ok(*rows, *cols),
        Self::FilesEntries { entries } => {
            cap(entries.len(), 128)?;
            for e in entries {
                entry(e)?;
            }
            Ok(())
        }
        Self::FilesStat(e) => entry(e),
        Self::FilesRead { offset, artifact } => {
            safe(*offset)?;
            artifact.validate()?;
            require(
                offset
                    .checked_add(artifact.size)
                    .is_some_and(|n| n <= MAX_SAFE),
            )
        }
        Self::FilesWritten(a) => a.validate(),
        Self::ProcessStarted(p) | Self::ProcessStatus(p) | Self::ProcessStopped(p) => p.validate(),
        Self::BrowserBatch { observations } => {
            cap(observations.len(), 16)?;
            for o in observations {
                match o {
                    BrowserObservation::Navigated { url } => cap(url.len(), 2048)?,
                    BrowserObservation::Dom { text, .. } => cap(text.len(), MAX_OUTPUT_BYTES)?,
                    BrowserObservation::Screenshot(a) => {
                        a.validate()?;
                        require(a.media_type == "image/png")?;
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
});
impl OperationResult {
    pub fn validate_for(&self, op: &Operation) -> Result<()> {
        self.validate()?;
        op.validate()?;
        let ok = match (op, self) {
            (Operation::Ping, Self::Pong)
            | (Operation::SystemStatus, Self::SystemStatus { .. }) => true,
            (Operation::Echo { text: a }, Self::Echo { text: b }) => a == b,
            (Operation::TerminalOpen { .. }, Self::TerminalOpened { .. }) => true,
            (Operation::TerminalOpenLive { .. }, Self::TerminalOpenedLive { .. }) => true,
            (
                Operation::TerminalWrite {
                    session_id: a,
                    write_id: b,
                    data,
                },
                Self::TerminalWritten {
                    session_id: c,
                    write_id: d,
                    bytes,
                },
            ) => a == c && b == d && usize::from(*bytes) <= data.byte_len()?,
            (
                Operation::TerminalRead {
                    cursor, max_bytes, ..
                },
                Self::TerminalRead(r),
            ) => *cursor == r.cursor && r.data.byte_len()? <= usize::from(*max_bytes),
            (
                Operation::TerminalResize {
                    session_id: a,
                    rows: b,
                    cols: c,
                },
                Self::TerminalResized {
                    session_id: d,
                    rows: e,
                    cols: f,
                },
            ) => a == d && b == e && c == f,
            (
                Operation::TerminalClose { session_id: a },
                Self::TerminalClosed { session_id: b, .. },
            ) => a == b,
            (
                Operation::FilesList { limit, .. } | Operation::FilesSearch { limit, .. },
                Self::FilesEntries { entries },
            ) => entries.len() <= usize::from(*limit),
            (Operation::FilesStat { path, .. }, Self::FilesStat(e)) => path == &e.path,
            (
                Operation::FilesRead { offset, length, .. },
                Self::FilesRead {
                    offset: b,
                    artifact,
                },
            ) => offset == b && artifact.size <= *length,
            (Operation::FilesWrite { artifact_id, .. }, Self::FilesWritten(a)) => {
                artifact_id == &a.artifact_id
            }
            (Operation::ProcessStart { .. }, Self::ProcessStarted(_)) => true,
            (Operation::ProcessStatus { process_id }, Self::ProcessStatus(p))
            | (Operation::ProcessStop { process_id }, Self::ProcessStopped(p)) => {
                process_id == &p.process_id
            }
            (Operation::BrowserBatch(b), Self::BrowserBatch { observations }) => {
                b.actions.len() == observations.len()
                    && b.actions
                        .iter()
                        .zip(observations)
                        .all(|(a, o)| match (a, o) {
                            (
                                BrowserAction::Navigate { url: a },
                                BrowserObservation::Navigated { url: b },
                            ) => a == b,
                            (BrowserAction::Inspect, BrowserObservation::Dom { .. })
                            | (BrowserAction::Screenshot, BrowserObservation::Screenshot(_))
                            | (BrowserAction::Click { .. }, BrowserObservation::Clicked)
                            | (BrowserAction::Fill { .. }, BrowserObservation::Filled) => true,
                            _ => false,
                        })
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(E::Conflict.into())
        }
    }
}
dto!(Request {
    protocol_version: Version,
    request_id: RequestId,
    agent_id: AgentId,
    job_id: JobId,
    deadline: u64,
    operation: Operation
});
wire!(Request, self, {
    version(self.protocol_version)?;
    safe(self.deadline)?;
    self.operation.validate()
});
impl Request {
    pub fn validate_at(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now >= self.deadline {
            Err(E::Expired.into())
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Outcome {
    Success(OperationResult),
    Error(ProtocolError),
}
dto!(Response {
    protocol_version: Version,
    request_id: RequestId,
    agent_id: AgentId,
    job_id: JobId,
    outcome: Outcome
});
wire!(Response, self, {
    version(self.protocol_version)?;
    if let Outcome::Success(v) = &self.outcome {
        v.validate()?;
    }
    Ok(())
});
impl Response {
    pub fn validate_for(&self, r: &Request) -> Result<()> {
        self.validate()?;
        r.validate()?;
        if self.request_id != r.request_id || self.agent_id != r.agent_id || self.job_id != r.job_id
        {
            return Err(E::Conflict.into());
        }
        if let Outcome::Success(v) = &self.outcome {
            v.validate_for(&r.operation)?;
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRequest<T> {
    pub protocol_version: Version,
    pub request_id: RequestId,
    pub agent_id: AgentId,
    pub deadline: u64,
    pub payload: T,
}
impl<T: Wire> Wire for DeviceRequest<T> {
    fn validate(&self) -> Result<()> {
        version(self.protocol_version)?;
        safe(self.deadline)?;
        self.payload.validate()
    }
}
impl<T: Wire> DeviceRequest<T> {
    pub fn validate_at(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now >= self.deadline {
            Err(E::Expired.into())
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceResponse<T> {
    pub protocol_version: Version,
    pub request_id: RequestId,
    pub agent_id: AgentId,
    pub payload: T,
}
impl<T: Wire> Wire for DeviceResponse<T> {
    fn validate(&self) -> Result<()> {
        version(self.protocol_version)?;
        self.payload.validate()
    }
}
impl<T: Wire> DeviceResponse<T> {
    pub fn validate_for<U: Wire>(&self, r: &DeviceRequest<U>) -> Result<()> {
        self.validate()?;
        r.validate()?;
        if self.request_id != r.request_id || self.agent_id != r.agent_id {
            Err(E::Conflict.into())
        } else {
            Ok(())
        }
    }
}
dto!(Heartbeat { capabilities:Vec<OperationKind>, accepting:bool });
wire!(Heartbeat, self, {
    let set: HashSet<_> = self.capabilities.iter().collect();
    require(set.len() == self.capabilities.len())
});
dto!(HeartbeatAck { server_time:u64, cancel_jobs:Vec<JobId> });
wire!(HeartbeatAck, self, {
    safe(self.server_time)?;
    cap(self.cancel_jobs.len(), 1)
});
pub fn heartbeat_fresh(elapsed_ms: u64, accepting: bool) -> bool {
    accepting && elapsed_ms < HEARTBEAT_FRESH_MS
}
dto!(Claim { limit: u16 });
wire!(Claim, self, {
    if self.limit == 1 {
        Ok(())
    } else {
        Err(E::QuotaExceeded.into())
    }
});
dto!(Lease {
    lease_id: LeaseId,
    fencing_token: u64,
    expires_at: u64
});
wire!(Lease, self, {
    positive(self.fencing_token)?;
    positive(self.expires_at)
});
impl Lease {
    pub fn validate_at(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now >= self.expires_at {
            Err(E::Expired.into())
        } else {
            Ok(())
        }
    }
}
dto!(LeasedJob {
    request: Request,
    lease: Lease
});
wire!(LeasedJob, self, {
    self.request.validate()?;
    self.lease.validate()?;
    require(self.lease.expires_at <= self.request.deadline)
});
dto!(Claimed { jobs:Vec<LeasedJob> });
wire!(Claimed, self, {
    cap(self.jobs.len(), 1)?;
    for j in &self.jobs {
        j.validate()?;
    }
    Ok(())
});
impl Claimed {
    pub fn validate_for(&self, agent: &AgentId, now: u64) -> Result<()> {
        self.validate()?;
        for j in &self.jobs {
            if &j.request.agent_id != agent {
                return Err(E::Forbidden.into());
            }
            j.request.validate_at(now)?;
            j.lease.validate_at(now)?;
        }
        Ok(())
    }
}
dto!(OutputChunk {
    seq: u64,
    stream: Stream,
    text: String,
    truncated: bool
});
wire!(OutputChunk, self, {
    positive(self.seq)?;
    cap(self.text.len(), MAX_OUTPUT_BYTES)
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EventBody {
    State(JobState),
    Output(OutputChunk),
    CancelObserved,
}
dto!(JobEvent {
    job_id: JobId,
    lease: Lease,
    seq: u64,
    timestamp: u64,
    body: EventBody
});
wire!(JobEvent, self, {
    self.lease.validate()?;
    positive(self.seq)?;
    safe(self.timestamp)?;
    match &self.body {
        EventBody::State(s) => require(*s == JobState::Running),
        EventBody::Output(c) => c.validate(),
        EventBody::CancelObserved => Ok(()),
    }
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CompletionBody {
    Succeeded(OperationResult),
    Failed(ProtocolError),
    Cancelled,
    TimedOut,
    UnknownOutcome,
}
dto!(Completion {
    job_id: JobId,
    lease: Lease,
    timestamp: u64,
    body: CompletionBody
});
wire!(Completion, self, {
    self.lease.validate()?;
    safe(self.timestamp)?;
    if let CompletionBody::Succeeded(v) = &self.body {
        v.validate()?;
    }
    Ok(())
});
impl Completion {
    pub fn validate_for(&self, j: &LeasedJob) -> Result<()> {
        self.validate()?;
        j.validate()?;
        if self.job_id != j.request.job_id || self.lease != j.lease {
            return Err(E::Conflict.into());
        }
        if let CompletionBody::Succeeded(v) = &self.body {
            v.validate_for(&j.request.operation)?;
        }
        Ok(())
    }
}
dto!(Ack { accepted: bool });
wire!(Ack, self, { require(self.accepted) });
dto!(Renew {
    job_id: JobId,
    old_lease: Lease,
    requested_expires_at: u64
});
wire!(Renew, self, {
    self.old_lease.validate()?;
    safe(self.requested_expires_at)?;
    require(self.requested_expires_at > self.old_lease.expires_at)
});
dto!(RenewGrant {
    job_id: JobId,
    old_lease: Lease,
    approved_expires_at: u64
});
wire!(RenewGrant, self, {
    self.old_lease.validate()?;
    safe(self.approved_expires_at)?;
    require(self.approved_expires_at > self.old_lease.expires_at)
});
impl RenewGrant {
    pub fn validate_for(&self, r: &Renew) -> Result<()> {
        self.validate()?;
        r.validate()?;
        if self.job_id != r.job_id
            || self.old_lease != r.old_lease
            || self.approved_expires_at > r.requested_expires_at
        {
            return Err(E::Conflict.into());
        }
        Ok(())
    }
    pub fn validate_bound(
        &self,
        r: &Renew,
        j: &LeasedJob,
        server_now: u64,
        max_expiry: u64,
    ) -> Result<Lease> {
        self.validate_for(r)?;
        j.validate()?;
        self.old_lease.validate_at(server_now)?;
        if j.request.job_id != self.job_id
            || j.lease != self.old_lease
            || self.approved_expires_at > j.request.deadline.min(max_expiry)
        {
            return Err(E::Conflict.into());
        }
        Ok(Lease {
            expires_at: self.approved_expires_at,
            ..self.old_lease.clone()
        })
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileOutcome {
    UnknownOutcome,
}
dto!(Reconcile {
    job_id: JobId,
    historical_lease: Lease,
    outcome: ReconcileOutcome,
    reconciliation_id: RequestId
});
wire!(Reconcile, self, { self.historical_lease.validate() });
dto!(ReconcileAck {
    job_id: JobId,
    historical_lease: Lease,
    reconciliation_id: RequestId,
    accepted: bool
});
wire!(ReconcileAck, self, {
    self.historical_lease.validate()?;
    require(self.accepted)
});
impl ReconcileAck {
    pub fn validate_for(&self, r: &Reconcile) -> Result<()> {
        self.validate()?;
        r.validate()?;
        if self.job_id != r.job_id
            || self.historical_lease != r.historical_lease
            || self.reconciliation_id != r.reconciliation_id
        {
            Err(E::Conflict.into())
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "route",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Mutation {
    Heartbeat(Heartbeat),
    Claim(Claim),
    Events(JobEvent),
    Complete(Completion),
    Renew(Renew),
    Reconcile(Reconcile),
}
impl Mutation {
    pub fn route(&self) -> Route {
        match self {
            Self::Heartbeat(_) => Route::Heartbeat,
            Self::Claim(_) => Route::Claim,
            Self::Events(_) => Route::Events,
            Self::Complete(_) => Route::Complete,
            Self::Renew(_) => Route::Renew,
            Self::Reconcile(_) => Route::Reconcile,
        }
    }
    pub fn scope(&self) -> Option<(&JobId, &Lease)> {
        match self {
            Self::Events(v) => Some((&v.job_id, &v.lease)),
            Self::Complete(v) => Some((&v.job_id, &v.lease)),
            Self::Renew(v) => Some((&v.job_id, &v.old_lease)),
            Self::Reconcile(v) => Some((&v.job_id, &v.historical_lease)),
            _ => None,
        }
    }
}
wire!(Mutation, self, {
    match self {
        Self::Heartbeat(v) => v.validate(),
        Self::Claim(v) => v.validate(),
        Self::Events(v) => v.validate(),
        Self::Complete(v) => v.validate(),
        Self::Renew(v) => v.validate(),
        Self::Reconcile(v) => v.validate(),
    }
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "route",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum MutationReply {
    Heartbeat(HeartbeatAck),
    Claim(Claimed),
    Events(Ack),
    Complete(Ack),
    Renew(RenewGrant),
    Reconcile(ReconcileAck),
}
wire!(MutationReply, self, {
    match self {
        Self::Heartbeat(v) => v.validate(),
        Self::Claim(v) => v.validate(),
        Self::Events(v) | Self::Complete(v) => v.validate(),
        Self::Renew(v) => v.validate(),
        Self::Reconcile(v) => v.validate(),
    }
});
dto!(ReceiptQuery { route:Route,original_request_id:RequestId,job_id:Option<JobId>,lease:Option<Lease> });
wire!(ReceiptQuery, self, {
    require(self.route.mutation() && self.job_id.is_some() == self.lease.is_some())?;
    let needs_scope = matches!(
        self.route,
        Route::Events | Route::Complete | Route::Renew | Route::Reconcile
    );
    require(needs_scope == self.job_id.is_some())?;
    if let Some(l) = &self.lease {
        l.validate()?;
    }
    Ok(())
});
dto!(Receipt { original:DeviceRequest<Mutation>,reply:DeviceResponse<MutationReply> });
wire!(Receipt, self, {
    self.reply.validate_for(&self.original)?;
    match (&self.original.payload, &self.reply.payload) {
        (Mutation::Heartbeat(_), MutationReply::Heartbeat(_))
        | (Mutation::Events(_), MutationReply::Events(_))
        | (Mutation::Complete(_), MutationReply::Complete(_)) => Ok(()),
        (Mutation::Claim(_), MutationReply::Claim(c)) => {
            for j in &c.jobs {
                if j.request.agent_id != self.original.agent_id {
                    return Err(E::Conflict.into());
                }
            }
            Ok(())
        }
        (Mutation::Renew(r), MutationReply::Renew(g)) => g.validate_for(r),
        (Mutation::Reconcile(r), MutationReply::Reconcile(a)) => a.validate_for(r),
        _ => Err(E::Conflict.into()),
    }
});
impl Receipt {
    pub fn validate_query(&self, r: &DeviceRequest<ReceiptQuery>) -> Result<()> {
        self.validate()?;
        r.validate()?;
        if self.original.agent_id != r.agent_id
            || self.original.request_id != r.payload.original_request_id
            || self.original.payload.route() != r.payload.route
            || self.original.payload.scope()
                != r.payload.job_id.as_ref().zip(r.payload.lease.as_ref())
        {
            return Err(E::Conflict.into());
        }
        Ok(())
    }
    pub fn validate_original(&self, original: &DeviceRequest<Mutation>) -> Result<()> {
        self.validate()?;
        original.validate()?;
        if &self.original != original {
            Err(E::Conflict.into())
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "status",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ReceiptLookup {
    Found(Box<Receipt>),
    Missing,
}
wire!(ReceiptLookup, self, {
    if let Self::Found(r) = self {
        r.validate()?;
    }
    Ok(())
});
dto!(ErrorBody { code: E });
wire!(ErrorBody, self, { Ok(()) });
pub fn error_matches_status(status: u16, code: E) -> bool {
    matches!(
        (status, code),
        (400, E::InvalidRequest | E::UnsupportedVersion)
            | (401, E::Unauthorized)
            | (403, E::Forbidden)
            | (409, E::Conflict)
            | (410, E::Expired)
            | (413 | 429, E::QuotaExceeded)
    )
}
/// Semantic replay includes route and all original values including deadline.
pub fn same_mutation(a: &DeviceRequest<Mutation>, b: &DeviceRequest<Mutation>) -> bool {
    a == b
}
/// Pure order classifier; callers must durably store exact prior event and cursors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceDecision {
    New,
    Replay,
}
pub fn classify_event(
    event: &JobEvent,
    prior_same_seq: Option<&JobEvent>,
    last_event: u64,
    last_stream: u64,
) -> Result<SequenceDecision> {
    event.validate()?;
    if let Some(p) = prior_same_seq {
        return if p == event {
            Ok(SequenceDecision::Replay)
        } else {
            Err(E::Conflict.into())
        };
    }
    if event.seq <= last_event || matches!(&event.body,EventBody::Output(c) if c.seq<=last_stream) {
        return Err(E::Conflict.into());
    }
    Ok(SequenceDecision::New)
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Connected,
    Disconnected,
    Unknown,
}
dto!(ScopeIdentity {
    agent_id: AgentId,
    job_id: JobId,
    lease_id: LeaseId,
    fencing_token: u64,
    generation: RequestId
});
wire!(ScopeIdentity, self, { positive(self.fencing_token) });
impl ScopeIdentity {
    pub fn validate_job(&self, job: &LeasedJob) -> Result<()> {
        self.validate()?;
        job.validate()?;
        if self.agent_id != job.request.agent_id
            || self.job_id != job.request.job_id
            || self.lease_id != job.lease.lease_id
            || self.fencing_token != job.lease.fencing_token
        {
            return Err(E::Conflict.into());
        }
        Ok(())
    }
}
dto!(ActiveJob {
    scope: ScopeIdentity,
    state: JobState
});
wire!(ActiveJob, self, {
    self.scope.validate()?;
    require(matches!(self.state, JobState::Leased | JobState::Running))
});
dto!(OperatorStatus { observed_at:u64,link:Link,accepting:Option<bool>,queued:u32,active_job:Option<ActiveJob>,stop_state:StopState,stop_job:Option<ScopeIdentity> });
wire!(OperatorStatus, self, {
    safe(self.observed_at)?;
    if let Some(job) = &self.active_job {
        job.validate()?;
    }
    if let Some(scope) = &self.stop_job {
        scope.validate()?;
    }
    if self.link != Link::Connected {
        require(self.accepting.is_none() && self.stop_state == StopState::Unknown)?;
    }
    if self.stop_state == StopState::StoppedVerified {
        let scope = self.stop_job.as_ref().ok_or_else(invalid)?;
        require(self.active_job.as_ref().is_none_or(|j| &j.scope != scope))?;
    }
    Ok(())
});
impl OperatorStatus {
    pub fn fresh(&self, now: u64) -> bool {
        self.link == Link::Connected
            && now
                .checked_sub(self.observed_at)
                .is_some_and(|age| age < 15_000)
    }
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum OperatorAction {
    Disable,
    Stop {
        job_id: JobId,
        lease_id: LeaseId,
        fencing_token: u64,
        generation: RequestId,
    },
}
wire!(OperatorAction, self, {
    if let Self::Stop { fencing_token, .. } = self {
        positive(*fencing_token)?;
    }
    Ok(())
});
dto!(OperatorRequest {
    request_id: RequestId,
    actor_id: RequestId,
    agent_id: AgentId,
    deadline: u64,
    action: OperatorAction
});
wire!(OperatorRequest, self, {
    safe(self.deadline)?;
    self.action.validate()
});
dto!(OperatorReceipt {
    request_id: RequestId,
    actor_id: RequestId,
    agent_id: AgentId,
    requested: OperatorAction,
    accepted: bool
});
wire!(OperatorReceipt, self, {
    self.requested.validate()?;
    require(self.accepted)
});
impl OperatorReceipt {
    pub fn validate_for(&self, r: &OperatorRequest) -> Result<()> {
        self.validate()?;
        r.validate()?;
        if self.request_id != r.request_id
            || self.actor_id != r.actor_id
            || self.agent_id != r.agent_id
            || self.requested != r.action
        {
            Err(E::Conflict.into())
        } else {
            Ok(())
        }
    }
}
