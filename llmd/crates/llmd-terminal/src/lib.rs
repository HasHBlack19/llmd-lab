//! Synthetic PTY session core; deliberately no OS process or remote execution backend.
use llmd_agent::{BoxFuture, Clock, ExecutionContext, Module, OutputSink};
use llmd_protocol::{encode, AgentId, DeviceResponse, ErrorCode, Result, Timestamp, VERSION};
use llmd_security::Control;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Mutex, MutexGuard},
};

pub const MAX_SESSIONS: usize = 4;
pub const MAX_IO: usize = 4096;
pub const MAX_INPUT: usize = 16 * 1024;
pub const MAX_OUTPUT: usize = 64 * 1024;
pub const MAX_TTL_MS: u64 = 300_000;
const MAX_CLOSED: usize = 64;
const MAX_SAFE_ID: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Size {
    pub rows: u16,
    pub cols: u16,
}

impl Size {
    fn validate(self) -> Result<()> {
        if (1..=500).contains(&self.rows) && (1..=500).contains(&self.cols) {
            Ok(())
        } else {
            Err(ErrorCode::InvalidRequest.into())
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum TerminalInput {
    Open {
        size: Size,
        ttl_ms: u64,
    },
    Write {
        session: SessionId,
        bytes: Vec<u8>,
    },
    Read {
        session: SessionId,
        cursor: u64,
        max_bytes: u16,
    },
    Resize {
        session: SessionId,
        size: Size,
    },
    Close {
        session: SessionId,
    },
}

impl TerminalInput {
    fn session(&self) -> Option<SessionId> {
        match self {
            Self::Open { .. } => None,
            Self::Write { session, .. }
            | Self::Read { session, .. }
            | Self::Resize { session, .. }
            | Self::Close { session } => Some(*session),
        }
    }
}

/// Binary fallback is reversible; cursor units always refer to raw bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "encoding", content = "data", rename_all = "snake_case")]
pub enum Data {
    Utf8(String),
    Hex(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResult {
    pub cursor: u64,
    pub next_cursor: u64,
    pub data: Data,
    pub eof: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum TerminalOutput {
    Opened {
        session: SessionId,
        expires_at: Timestamp,
    },
    Written {
        bytes: usize,
    },
    Read(ReadResult),
    Resized {
        size: Size,
    },
    Closed {
        already_closed: bool,
    },
}

/// Explicit test fake: buffers are the entire backing resource. No shell,
/// PTY fd, process ID, process launch, or external I/O is present.
struct Fixture {
    owner: AgentId,
    size: Size,
    expires_at: Timestamp,
    input: VecDeque<u8>,
    output: VecDeque<u8>,
    eof: bool,
    base: u64,
    issued: Option<ReadResult>,
}

impl Fixture {
    fn read(&mut self, cursor: u64, max_bytes: u16) -> Result<ReadResult> {
        let limit = usize::from(max_bytes);
        if !(4..=MAX_IO).contains(&limit) {
            return Err(ErrorCode::InvalidRequest.into());
        }
        if let Some(previous) = &self.issued {
            if cursor == previous.cursor {
                // A retry is identical regardless of later input or read limit.
                if previous.next_cursor - previous.cursor > u64::from(max_bytes) {
                    return Err(ErrorCode::Conflict.into());
                }
                return Ok(previous.clone());
            }
            if cursor != previous.next_cursor {
                return Err(ErrorCode::Conflict.into());
            }
            let consumed = (previous.next_cursor - self.base) as usize;
            drop(self.output.drain(..consumed));
            self.base = cursor;
            self.issued = None;
        }
        if cursor != self.base {
            return Err(ErrorCode::Conflict.into());
        }
        let bytes: Vec<u8> = self.output.iter().take(limit).copied().collect();
        let (count, data) = match std::str::from_utf8(&bytes) {
            Ok(text) => (bytes.len(), Data::Utf8(text.to_owned())),
            Err(error) if error.valid_up_to() > 0 => {
                let n = error.valid_up_to();
                let text = std::str::from_utf8(&bytes[..n]).map_err(|_| ErrorCode::Internal)?;
                (n, Data::Utf8(text.to_owned()))
            }
            Err(error) if error.error_len().is_none() && !self.eof => {
                // Keep a partial code point until its continuation or EOF.
                (0, Data::Utf8(String::new()))
            }
            Err(_) => (bytes.len(), Data::Hex(hex(&bytes))),
        };
        let next_cursor = cursor
            .checked_add(count as u64)
            .filter(|next| *next <= MAX_SAFE_ID)
            .ok_or(ErrorCode::QuotaExceeded)?;
        let result = ReadResult {
            cursor,
            next_cursor,
            data,
            eof: self.eof && count == self.output.len(),
        };
        if count != 0 {
            self.issued = Some(result.clone());
        }
        Ok(result)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

#[derive(Default)]
struct State {
    active: BTreeMap<SessionId, Fixture>,
    closed: VecDeque<(SessionId, AgentId)>,
    last_id: u64,
    last_now: Timestamp,
    shutdown: bool,
}

impl State {
    fn close(&mut self, id: SessionId) {
        if let Some(session) = self.active.remove(&id) {
            if self.closed.len() == MAX_CLOSED {
                self.closed.pop_front();
            }
            self.closed.push_back((id, session.owner));
        }
    }

    fn close_all(&mut self) {
        let ids: Vec<_> = self.active.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
    }

    fn maintain(&mut self, now: Timestamp, accepting: bool) -> Result<()> {
        if self.shutdown || !accepting {
            self.close_all();
            return Err(ErrorCode::Forbidden.into());
        }
        if now < self.last_now {
            self.close_all();
            return Err(ErrorCode::Unavailable.into());
        }
        self.last_now = now;
        let expired: Vec<_> = self
            .active
            .iter()
            .filter_map(|(&id, s)| (now >= s.expires_at).then_some(id))
            .collect();
        for id in expired {
            self.close(id);
        }
        Ok(())
    }

    fn owned(&self, id: SessionId, owner: &AgentId) -> bool {
        self.active.get(&id).is_some_and(|s| &s.owner == owner)
    }

    fn get(&mut self, id: SessionId, owner: &AgentId) -> Result<&mut Fixture> {
        self.active
            .get_mut(&id)
            .filter(|s| &s.owner == owner)
            .ok_or_else(|| ErrorCode::InvalidRequest.into())
    }
}

/// Only construct for synthetic fixtures. The scheduler must not route remote
/// requests here. Clock and control must be the same trusted sources as context.
pub struct Terminal<C> {
    clock: C,
    control: Control,
    state: Mutex<State>,
}

impl<C: Clock> Terminal<C> {
    pub fn new_fixture(clock: C, control: Control) -> Self {
        Self {
            clock,
            control,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| ErrorCode::Internal.into())
    }

    /// Call from an independent local timer in a future scheduler, even when
    /// there are no jobs. No background thread is created by this crate.
    pub fn sweep(&self) -> Result<()> {
        self.lock()?
            .maintain(self.clock.now(), self.control.accepting())
    }

    pub fn shutdown(&self) -> Result<()> {
        let mut state = self.lock()?;
        state.shutdown = true;
        state.close_all();
        Ok(())
    }

    /// Trusted local fixture harness only; all-or-nothing bounded output feed.
    pub fn fixture_output(&self, id: SessionId, bytes: &[u8]) -> Result<()> {
        let mut state = self.lock()?;
        state.maintain(self.clock.now(), self.control.accepting())?;
        let s = state.active.get_mut(&id).ok_or(ErrorCode::InvalidRequest)?;
        if s.eof {
            return Err(ErrorCode::Conflict.into());
        }
        if bytes.len() > MAX_OUTPUT - s.output.len() {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        s.output.extend(bytes.iter().copied());
        Ok(())
    }

    pub fn fixture_eof(&self, id: SessionId) -> Result<()> {
        let mut state = self.lock()?;
        state.maintain(self.clock.now(), self.control.accepting())?;
        state
            .active
            .get_mut(&id)
            .ok_or(ErrorCode::InvalidRequest)?
            .eof = true;
        Ok(())
    }

    pub fn fixture_take_input(&self, id: SessionId, limit: usize) -> Result<Vec<u8>> {
        if !(1..=MAX_IO).contains(&limit) {
            return Err(ErrorCode::InvalidRequest.into());
        }
        let mut state = self.lock()?;
        state.maintain(self.clock.now(), self.control.accepting())?;
        let s = state.active.get_mut(&id).ok_or(ErrorCode::InvalidRequest)?;
        let n = limit.min(s.input.len());
        Ok(s.input.drain(..n).collect())
    }

    fn apply(
        &self,
        context: &ExecutionContext<'_>,
        input: TerminalInput,
    ) -> Result<TerminalOutput> {
        // No await while locked; all fixture operations are bounded and synchronous.
        let mut state = self.lock()?;
        let now = self.clock.now();
        state.maintain(now, self.control.accepting())?;
        let owner = context.agent_id();
        let target = input.session();
        if let Err(error) = context.checkpoint() {
            if let Some(id) = target.filter(|id| state.owned(*id, owner)) {
                state.close(id);
            }
            return Err(error);
        }
        let result = match input {
            TerminalInput::Open { size, ttl_ms } => {
                size.validate()?;
                if !(1..=MAX_TTL_MS).contains(&ttl_ms) {
                    return Err(ErrorCode::InvalidRequest.into());
                }
                if state.active.len() == MAX_SESSIONS {
                    return Err(ErrorCode::QuotaExceeded.into());
                }
                let expires_at = now.checked_add(ttl_ms).ok_or(ErrorCode::InvalidRequest)?;
                let id = state
                    .last_id
                    .checked_add(1)
                    .filter(|id| *id <= MAX_SAFE_ID)
                    .ok_or(ErrorCode::QuotaExceeded)?;
                state.last_id = id;
                let session = SessionId(id);
                state.active.insert(
                    session,
                    Fixture {
                        owner: owner.clone(),
                        size,
                        expires_at,
                        input: VecDeque::new(),
                        output: VecDeque::new(),
                        eof: false,
                        base: 0,
                        issued: None,
                    },
                );
                TerminalOutput::Opened {
                    session,
                    expires_at,
                }
            }
            TerminalInput::Write { session, bytes } => {
                let s = state.get(session, owner)?;
                if s.eof {
                    return Err(ErrorCode::Conflict.into());
                }
                if bytes.is_empty() {
                    return Err(ErrorCode::InvalidRequest.into());
                }
                if bytes.len() > MAX_IO || bytes.len() > MAX_INPUT - s.input.len() {
                    return Err(ErrorCode::QuotaExceeded.into());
                }
                let len = bytes.len();
                s.input.extend(bytes);
                TerminalOutput::Written { bytes: len }
            }
            TerminalInput::Read {
                session,
                cursor,
                max_bytes,
            } => TerminalOutput::Read(state.get(session, owner)?.read(cursor, max_bytes)?),
            TerminalInput::Resize { session, size } => {
                size.validate()?;
                let s = state.get(session, owner)?;
                if s.eof {
                    return Err(ErrorCode::Conflict.into());
                }
                s.size = size;
                TerminalOutput::Resized { size: s.size }
            }
            TerminalInput::Close { session } => {
                let already_closed = if state.owned(session, owner) {
                    state.close(session);
                    false
                } else if state
                    .closed
                    .iter()
                    .any(|(id, agent)| *id == session && agent == owner)
                {
                    true
                } else {
                    return Err(ErrorCode::InvalidRequest.into());
                };
                TerminalOutput::Closed { already_closed }
            }
        };
        // Exact serialization of the local typed response envelope, not an
        // estimate based on decoded UTF-8. No new wire operation is registered.
        let new_target = match &result {
            TerminalOutput::Opened { session, .. } => Some(*session),
            _ => target,
        };
        let checked = encode(&DeviceResponse {
            protocol_version: VERSION,
            request_id: context.request_id().clone(),
            agent_id: owner.clone(),
            payload: &result,
        })
        .and_then(|_| context.checkpoint());
        if let Err(error) = checked {
            if let Some(id) = new_target.filter(|id| state.owned(*id, owner)) {
                state.close(id);
            }
            return Err(error);
        }
        state.maintain(self.clock.now(), self.control.accepting())?;
        if let Some(id) = new_target {
            if !matches!(&result, TerminalOutput::Closed { .. }) && !state.owned(id, owner) {
                return Err(ErrorCode::Expired.into());
            }
        }
        Ok(result)
    }
}

impl<C: Clock> Module for Terminal<C> {
    type Input = TerminalInput;
    type Output = TerminalOutput;

    fn execute<'a>(
        &'a self,
        context: &'a ExecutionContext<'a>,
        input: Self::Input,
        _output: &'a dyn OutputSink,
    ) -> BoxFuture<'a, Self::Output> {
        // Read output is a replayable typed result, not a job-scoped push.
        Box::pin(async move { self.apply(context, input) })
    }
}

#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
pub mod linux_pty;
