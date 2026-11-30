//! S2 session adapter: authority is exclusively the frozen local session ABI.
use super::Master;
use crate::{hex, MAX_IO, MAX_OUTPUT};
use llmd_agent::{
    scheduler::session_runtime::SessionRoute,
    session::{
        Followup, OperationPermit, SessionAdmission, SessionBinding, SessionGrant, SessionLifetime,
        SessionState, SessionStore,
    },
    v2::AuthorizedIntent,
    BoxFuture,
};
use llmd_protocol::{v2 as w, ErrorCode, RequestId, Result};
use rustix::io::{self, Errno};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Mutex,
};

const WRITE_LIMIT: usize = 64;

/// An owned, bounded, nonblocking terminal channel. Implementations are trusted
/// local provider adapters, not wire-selected objects. No retries inside writes.
pub trait SessionIo: Send {
    fn read(&mut self, destination: &mut [u8]) -> Result<ReadStatus>;
    fn write_once(&mut self, bytes: &[u8]) -> Result<usize>;
    fn resize(&mut self, rows: u16, cols: u16) -> Result<()>;

    /// Positive results must attest the actual inner-terminal effect, not
    /// outer relay acceptance. The raw Master deliberately inherits denial.
    fn confirmed_effect<'a>(
        &'a mut self,
        _permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        Box::pin(async { Err(ErrorCode::Unavailable.into()) })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadStatus {
    Bytes(usize),
    Pending,
    Eof,
}

impl SessionIo for Master {
    fn read(&mut self, destination: &mut [u8]) -> Result<ReadStatus> {
        match io::read(&self.fd, destination) {
            Ok(0) | Err(Errno::IO) => Ok(ReadStatus::Eof),
            Ok(n) => Ok(ReadStatus::Bytes(n)),
            Err(Errno::AGAIN | Errno::INTR) => Ok(ReadStatus::Pending),
            Err(_) => Err(ErrorCode::UnknownOutcome.into()),
        }
    }

    fn write_once(&mut self, bytes: &[u8]) -> Result<usize> {
        Master::write(self, bytes)
    }

    fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        Master::resize(self, rows, cols)
    }
}

/// Returned by the trusted provider after exactly one attempted start. The
/// provider must attest the exclusive owned I/O and exact original scope.
pub struct BoundIo<I> {
    pub binding: SessionBinding,
    pub io: I,
}

/// Composition seam for D12. No default provider, ambient launch or fallback.
/// prepare has no child effects; start requires an armed watchdog and durable
/// start attempt, rechecks authority and enforces single start internally.
/// The provider must serialize against its independent watchdog and ensure the
/// initial requested dimensions before launch. Independent stop uses the
/// watchdog in SessionGrant, not an I/O result or descriptor drop.
pub trait TerminalSessionProvider: Send + Sync {
    type Io: SessionIo;
    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()>;
    fn start<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, BoundIo<Self::Io>>;
}

#[derive(Default)]
struct RawBuffer {
    bytes: VecDeque<u8>,
    base: u64,
    issued: Option<w::TerminalRead>,
    eof: bool,
}

impl RawBuffer {
    fn read(
        &mut self,
        io: &mut impl SessionIo,
        cursor: u64,
        max_bytes: u16,
    ) -> Result<w::TerminalRead> {
        let limit = usize::from(max_bytes);
        if !(4..=MAX_IO).contains(&limit) || cursor > w::MAX_SAFE {
            return Err(ErrorCode::InvalidRequest.into());
        }
        if let Some(old) = &self.issued {
            if cursor == old.cursor {
                if old.next_cursor - old.cursor > u64::from(max_bytes) {
                    return Err(ErrorCode::Conflict.into());
                }
                return Ok(old.clone());
            }
            if cursor != old.next_cursor {
                return Err(ErrorCode::Conflict.into());
            }
            let consumed = (old.next_cursor - self.base) as usize;
            drop(self.bytes.drain(..consumed));
            self.base = cursor;
            self.issued = None;
        }
        if cursor != self.base {
            return Err(ErrorCode::Conflict.into());
        }
        // Backpressure, not eviction. Only read into available capacity.
        if !self.eof && self.bytes.len() < MAX_OUTPUT {
            let mut scratch = [0; MAX_IO];
            let capacity = MAX_IO.min(MAX_OUTPUT - self.bytes.len());
            match io.read(&mut scratch[..capacity])? {
                ReadStatus::Bytes(n) if (1..=capacity).contains(&n) => {
                    self.bytes.extend(&scratch[..n]);
                }
                ReadStatus::Pending => (),
                ReadStatus::Eof => self.eof = true,
                ReadStatus::Bytes(_) => return Err(ErrorCode::UnknownOutcome.into()),
            }
        }
        let bytes: Vec<u8> = self.bytes.iter().take(limit).copied().collect();
        let next_cursor = cursor
            .checked_add(bytes.len() as u64)
            .filter(|next| *next <= w::MAX_SAFE)
            .ok_or(ErrorCode::QuotaExceeded)?;
        // Split UTF-8 is hex, never discarded or silently delayed.
        let data = match std::str::from_utf8(&bytes) {
            Ok(text) => w::Data::Utf8(text.to_owned()),
            Err(_) => w::Data::Hex(hex(&bytes)),
        };
        let result = w::TerminalRead {
            cursor,
            next_cursor,
            data,
            eof: self.eof && bytes.len() == self.bytes.len(),
        };
        if !bytes.is_empty() {
            self.issued = Some(result.clone());
        }
        Ok(result)
    }
}

fn decode(data: &w::Data) -> Result<Vec<u8>> {
    let len = data.byte_len()?;
    if len == 0 || len > MAX_IO {
        return Err(ErrorCode::InvalidRequest.into());
    }
    match data {
        w::Data::Utf8(text) => Ok(text.as_bytes().to_vec()),
        w::Data::Hex(text) => text
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let digits = std::str::from_utf8(pair).map_err(|_| ErrorCode::InvalidRequest)?;
                u8::from_str_radix(digits, 16).map_err(|_| ErrorCode::InvalidRequest.into())
            })
            .collect(),
    }
}

#[derive(Default)]
struct IoState {
    output: RawBuffer,
    attempted: HashMap<RequestId, Vec<u8>>,
}

impl IoState {
    fn effect(
        &mut self,
        io: &mut impl SessionIo,
        operation: &w::Operation,
    ) -> Result<w::OperationResult> {
        match operation {
            w::Operation::TerminalWrite {
                session_id,
                write_id,
                data,
            } => {
                let bytes = decode(data)?;
                // Durable replay is handled by SessionStore. A second Fresh for
                // an already attempted ID is a broken invariant, never a retry.
                if let Some(old) = self.attempted.get(write_id) {
                    return Err(if old == &bytes {
                        ErrorCode::UnknownOutcome
                    } else {
                        ErrorCode::Conflict
                    }
                    .into());
                }
                if self.attempted.len() >= WRITE_LIMIT {
                    return Err(ErrorCode::QuotaExceeded.into());
                }
                if self.output.eof {
                    return Err(ErrorCode::Conflict.into());
                }
                self.attempted.insert(write_id.clone(), bytes.clone());
                if io.write_once(&bytes)? != bytes.len() {
                    return Err(ErrorCode::UnknownOutcome.into());
                }
                Ok(w::OperationResult::TerminalWritten {
                    session_id: session_id.clone(),
                    write_id: write_id.clone(),
                    bytes: bytes.len() as u16,
                })
            }
            w::Operation::TerminalRead {
                cursor, max_bytes, ..
            } => Ok(w::OperationResult::TerminalRead(
                self.output.read(io, *cursor, *max_bytes)?,
            )),
            w::Operation::TerminalResize {
                session_id,
                rows,
                cols,
            } => {
                crate::Size {
                    rows: *rows,
                    cols: *cols,
                }
                .validate()?;
                if self.output.eof {
                    return Err(ErrorCode::Conflict.into());
                }
                io.resize(*rows, *cols)?;
                Ok(w::OperationResult::TerminalResized {
                    session_id: session_id.clone(),
                    rows: *rows,
                    cols: *cols,
                })
            }
            _ => Err(ErrorCode::Forbidden.into()),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Busy,
    PendingAck,
    Live,
    Blocked,
}

struct Active<'a, I> {
    grant: SessionGrant<'a>,
    io: Option<I>,
    state: IoState,
    phase: Phase,
}

/// One serialized local session. Dropping a pending future leaves the slot Busy,
/// never reusable. The independent provider watchdog and durable recovery remain
/// mandatory for process death or a dropped reservation future.
pub struct SessionRuntime<'a, P: TerminalSessionProvider> {
    provider: P,
    active: Option<Active<'a, P::Io>>,
}

impl<'a, P: TerminalSessionProvider> SessionRuntime<'a, P> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            active: None,
        }
    }

    pub fn binding(&self) -> Option<&SessionBinding> {
        self.active.as_ref().map(|slot| slot.grant.binding())
    }

    /// Scheduler supplies the exact completion envelope after trusted start.
    /// Returned TerminalOpened is pending durable receipt, not live permission.
    pub async fn open(
        &mut self,
        admission: &SessionAdmission<'a>,
        intent: &AuthorizedIntent<'_>,
        completion: impl FnOnce(&SessionBinding) -> Result<w::DeviceRequest<w::Mutation>>,
    ) -> Result<w::OperationResult> {
        if self.active.is_some() {
            return Err(ErrorCode::Conflict.into());
        }
        // The raw legacy runtime is bounded only. Live I/O must be mediated.
        if matches!(
            intent.job().request.operation,
            w::Operation::TerminalOpenLive { .. }
        ) {
            return Err(ErrorCode::Forbidden.into());
        }
        let grant = admission.reserve(intent).await?;
        self.active = Some(Active {
            grant,
            io: None,
            state: IoState::default(),
            phase: Phase::Busy,
        });
        let slot = self.active.as_mut().ok_or(ErrorCode::Internal)?;
        let result: Result<_> = async {
            self.provider.prepare(intent, slot.grant.binding()).await?;
            slot.grant.prepared(intent).await?;
            slot.grant.begin_start(intent).await?;
            slot.grant.check_start(intent).await?;
            let started = self.provider.start(intent, slot.grant.binding()).await?;
            if &started.binding != slot.grant.binding() {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            slot.io = Some(started.io);
            let envelope = completion(slot.grant.binding())?;
            slot.grant.binding().check_completion(&envelope)?;
            Ok(envelope)
        }
        .await;
        let envelope = match result {
            Ok(envelope) => envelope,
            Err(_) => {
                let _ = self.stop().await;
                return Err(ErrorCode::UnknownOutcome.into());
            }
        };
        let slot = self.active.as_mut().ok_or(ErrorCode::Internal)?;
        // handoff itself attempts scoped stop on failure.
        if slot.grant.handoff(intent, envelope).await.is_err() {
            slot.io = None;
            slot.phase = Phase::Blocked;
            return Err(ErrorCode::UnknownOutcome.into());
        }
        slot.phase = Phase::PendingAck;
        Ok(slot.grant.binding().opened_result())
    }

    /// Exact authenticated receipt + current watchdog/policy through the ABI.
    pub async fn activate(&mut self) -> Result<()> {
        let slot = self.active.as_mut().ok_or(ErrorCode::Unavailable)?;
        if slot.phase != Phase::PendingAck {
            return Err(ErrorCode::Conflict.into());
        }
        slot.phase = Phase::Busy;
        if let Err(error) = slot.grant.activate().await {
            slot.io = None;
            slot.phase = Phase::Blocked;
            return Err(error);
        }
        slot.phase = Phase::Live;
        Ok(())
    }

    /// Cleanup needs no live intent. Retain the occupied slot on unknown proof.
    pub async fn stop(&mut self) -> Result<()> {
        let slot = self.active.as_mut().ok_or(ErrorCode::Unavailable)?;
        slot.phase = Phase::Blocked;
        slot.io = None;
        slot.grant.stop().await?;
        self.active = None;
        Ok(())
    }

    pub async fn apply(&mut self, intent: &AuthorizedIntent<'_>) -> Result<w::OperationResult> {
        let slot = self.active.as_mut().ok_or(ErrorCode::Unavailable)?;
        if slot.phase != Phase::Live {
            return Err(ErrorCode::Conflict.into());
        }
        slot.grant
            .binding()
            .check_followup(intent.actor(), intent.job())?;
        slot.phase = Phase::Busy;
        let outcome = run_operation(&mut slot.grant, &mut slot.io, &mut slot.state, intent).await;
        match outcome {
            Action::Completed(result) => {
                slot.phase = Phase::Live;
                Ok(result)
            }
            Action::Closed(result) => {
                self.active = None;
                intent.checkpoint()?;
                Ok(result)
            }
            Action::Blocked => {
                slot.io = None;
                slot.phase = Phase::Blocked;
                Err(ErrorCode::UnknownOutcome.into())
            }
            Action::Conflict => {
                // A trusted store conflict occurs before a new permit is issued.
                // Still stop conservatively; only expose Conflict after proof.
                self.stop().await?;
                Err(ErrorCode::Conflict.into())
            }
            Action::Stop => {
                let _ = self.stop().await;
                Err(ErrorCode::UnknownOutcome.into())
            }
        }
    }
}

enum Action {
    Completed(w::OperationResult),
    Closed(w::OperationResult),
    Blocked,
    Conflict,
    Stop,
}

async fn run_operation(
    grant: &mut SessionGrant<'_>,
    io: &mut Option<impl SessionIo>,
    state: &mut IoState,
    intent: &AuthorizedIntent<'_>,
) -> Action {
    let mut permit = match grant.begin_operation(intent).await {
        Ok(Followup::Fresh(permit)) => permit,
        Ok(Followup::Replay(result)) => {
            // A live session cannot be cleared based on a replayed close DTO.
            // Historical close reconciliation belongs to durable scheduler/store.
            return if matches!(result, w::OperationResult::TerminalClosed { .. })
                || intent.checkpoint().is_err()
            {
                Action::Stop
            } else {
                Action::Completed(result)
            };
        }
        Ok(Followup::Unknown) => return Action::Blocked,
        Err(error) if error.code == ErrorCode::Conflict => return Action::Conflict,
        Err(_) => return Action::Stop,
    };
    if permit.checkpoint().await.is_err() {
        return ambiguous(permit, io).await;
    }
    if matches!(
        &permit.job().request.operation,
        w::Operation::TerminalClose { .. }
    ) {
        let session_id = permit.binding().session_id.clone();
        *io = None;
        return if permit.close().await.is_ok() {
            Action::Closed(w::OperationResult::TerminalClosed {
                session_id,
                state: w::StopState::StoppedVerified,
            })
        } else {
            Action::Blocked
        };
    }
    let result = match io.as_mut() {
        Some(channel) => state.effect(channel, &permit.job().request.operation),
        None => Err(ErrorCode::Unavailable.into()),
    };
    let Ok(result) = result else {
        return ambiguous(permit, io).await;
    };
    if permit.checkpoint().await.is_err() {
        return ambiguous(permit, io).await;
    }
    if permit.finish(result.clone()).await.is_err() {
        return Action::Stop;
    }
    // No ordinary late success even if the store finished just before expiry.
    if intent.checkpoint().is_err() {
        return Action::Stop;
    }
    Action::Completed(result)
}

async fn ambiguous(permit: OperationPermit<'_, '_, '_>, io: &mut Option<impl SessionIo>) -> Action {
    *io = None;
    let _ = permit.ambiguous().await;
    Action::Blocked
}

const ACTION_LIMIT: usize = 256;

#[derive(Default)]
struct ConfirmedState {
    durable_replay: bool,
    writes: HashSet<RequestId>,
    last_read: Option<w::TerminalRead>,
}

impl ConfirmedState {
    fn before(&mut self, op: &w::Operation) -> Result<()> {
        use w::Wire;
        op.validate()?;
        match op {
            w::Operation::TerminalWrite { write_id, data, .. } => {
                decode(data)?;
                if self.last_read.as_ref().is_some_and(|r| r.eof)
                    || (!self.durable_replay
                        && (self.writes.len() >= WRITE_LIMIT
                            || !self.writes.insert(write_id.clone())))
                {
                    return Err(ErrorCode::UnknownOutcome.into());
                }
            }
            w::Operation::TerminalRead { cursor, .. } => {
                if let Some(last) = &self.last_read {
                    if *cursor != last.cursor && *cursor != last.next_cursor {
                        return Err(ErrorCode::Conflict.into());
                    }
                } else if *cursor != 0 {
                    return Err(ErrorCode::Conflict.into());
                }
            }
            w::Operation::TerminalResize { .. } => {
                if self.last_read.as_ref().is_some_and(|r| r.eof) {
                    return Err(ErrorCode::Conflict.into());
                }
            }
            _ => return Err(ErrorCode::Forbidden.into()),
        }
        Ok(())
    }

    fn confirm(&mut self, op: &w::Operation, result: &w::OperationResult) -> Result<()> {
        // Wire validation checks kind, exact IDs/dimensions/cursor, bounded
        // reversible bytes and safe cursor arithmetic, but allows partial writes.
        result.validate_for(op)?;
        match (op, result) {
            (
                w::Operation::TerminalWrite { data, .. },
                w::OperationResult::TerminalWritten { bytes, .. },
            ) if usize::from(*bytes) != data.byte_len()? => {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            (w::Operation::TerminalRead { .. }, w::OperationResult::TerminalRead(read)) => {
                if let Some(last) = &self.last_read {
                    if read.cursor == last.cursor
                        && (last.next_cursor != last.cursor || last.eof)
                        && read != last
                    {
                        return Err(ErrorCode::UnknownOutcome.into());
                    }
                    if last.eof && (read.next_cursor != last.next_cursor || !read.eof) {
                        return Err(ErrorCode::UnknownOutcome.into());
                    }
                }
                self.last_read = Some(read.clone());
            }
            _ => (),
        }
        Ok(())
    }
}

struct RouteSlot<I> {
    binding: SessionBinding,
    prepared: bool,
    launched: bool,
    discarded: bool,
    channel: Option<(I, ConfirmedState)>,
    attempts: HashSet<RequestId>,
}

/// Scheduler-owned lifecycle route. Only a borrowed fresh permit authorizes
/// I/O. The provider must independently enforce watchdog and stop at effect time.
/// The legacy standalone runtime remains for compatibility, not composition.
pub struct BorrowedSessionRoute<P: TerminalSessionProvider> {
    provider: P,
    slot: Mutex<Option<RouteSlot<P::Io>>>,
}

impl<P: TerminalSessionProvider> BorrowedSessionRoute<P> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            slot: Mutex::new(None),
        }
    }

    /// Release local resources only. This does not stop a scope, publish
    /// completion, or prove cleanup. A different scope is never affected.
    pub fn discard_io(&self, binding: &SessionBinding) -> Result<()> {
        let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
        let slot = guard.as_mut().ok_or(ErrorCode::Unavailable)?;
        if &slot.binding != binding {
            return Err(ErrorCode::Forbidden.into());
        }
        slot.channel = None;
        slot.launched = true;
        slot.discarded = true;
        Ok(())
    }

    /// Trusted integrator calls after scheduler/watchdog verified stop.
    /// Read the same durable authority, never accept a caller-supplied proof.
    /// Until this succeeds, even a discarded channel occupies the slot.
    pub async fn release_stopped(
        &self,
        binding: &SessionBinding,
        store: &dyn SessionStore,
    ) -> Result<()> {
        let record = store.lookup(binding).await?;
        record.validate()?;
        if &record.binding != binding || record.state != SessionState::StoppedVerified {
            return Err(ErrorCode::Conflict.into());
        }
        let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
        if !guard.as_ref().is_some_and(|slot| &slot.binding == binding) {
            return Err(ErrorCode::Forbidden.into());
        }
        *guard = None;
        Ok(())
    }

    fn exact(&self, binding: &SessionBinding) -> Result<()> {
        let guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
        if !guard.as_ref().is_some_and(|slot| &slot.binding == binding) {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(())
    }
}

impl<P: TerminalSessionProvider> SessionRoute for BorrowedSessionRoute<P> {
    fn prepare<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            intent.checkpoint()?;
            binding.validate()?;
            if &binding.opening != intent.job() || &binding.actor != intent.actor() {
                return Err(ErrorCode::Forbidden.into());
            }
            {
                let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
                if guard.is_some() {
                    return Err(ErrorCode::Conflict.into());
                }
                *guard = Some(RouteSlot {
                    binding: binding.clone(),
                    prepared: false,
                    launched: false,
                    discarded: false,
                    channel: None,
                    attempts: HashSet::new(),
                });
            }
            self.provider.prepare(intent, binding).await?;
            intent.checkpoint()?;
            let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
            let slot = guard.as_mut().ok_or(ErrorCode::Unavailable)?;
            if &slot.binding != binding || slot.launched {
                return Err(ErrorCode::Conflict.into());
            }
            slot.prepared = true;
            Ok(())
        })
    }

    fn launch<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'_>,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            intent.checkpoint()?;
            binding.validate()?;
            if &binding.opening != intent.job() || &binding.actor != intent.actor() {
                return Err(ErrorCode::Forbidden.into());
            }
            {
                let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
                let slot = guard.as_mut().ok_or(ErrorCode::Unavailable)?;
                if &slot.binding != binding || !slot.prepared || slot.launched {
                    return Err(ErrorCode::Conflict.into());
                }
                // Sticky before awaiting provider: never retry a lost launch.
                slot.launched = true;
                slot.prepared = false;
            }
            let started = self.provider.start(intent, binding).await?;
            if &started.binding != binding || intent.checkpoint().is_err() {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
            let slot = guard.as_mut().ok_or(ErrorCode::Unavailable)?;
            if &slot.binding != binding || slot.discarded || slot.channel.is_some() {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            slot.channel = Some((
                started.io,
                ConfirmedState {
                    durable_replay: matches!(binding.lifetime, SessionLifetime::Live { .. }),
                    ..ConfirmedState::default()
                },
            ));
            Ok(())
        })
    }

    fn release_stopped<'a>(
        &'a self,
        binding: &'a SessionBinding,
        store: &'a dyn SessionStore,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move { BorrowedSessionRoute::release_stopped(self, binding, store).await })
    }

    fn action<'a>(
        &'a self,
        permit: &'a mut OperationPermit<'_, '_, '_>,
    ) -> BoxFuture<'a, w::OperationResult> {
        Box::pin(async move {
            let binding = permit.binding().clone();
            self.exact(&binding)?;
            if !matches!(
                &permit.job().request.operation,
                w::Operation::TerminalRead { .. }
                    | w::Operation::TerminalWrite { .. }
                    | w::Operation::TerminalResize { .. }
            ) {
                return Err(ErrorCode::Forbidden.into());
            }
            if permit.begin_mediated_effect().await.is_err() {
                self.discard_io(&binding)?;
                return Err(ErrorCode::UnknownOutcome.into());
            }
            let (mut io, mut state) = {
                let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
                let slot = guard.as_mut().ok_or(ErrorCode::Unavailable)?;
                if slot.binding != binding {
                    return Err(ErrorCode::Forbidden.into());
                }
                let key = permit.job().request.request_id.clone();
                // Live request/write identity is retained transactionally by SessionStore;
                // the permit itself is single-use. Keep legacy bounded guards unchanged.
                if !matches!(binding.lifetime, SessionLifetime::Live { .. })
                    && (slot.attempts.len() >= ACTION_LIMIT || !slot.attempts.insert(key))
                {
                    slot.channel = None;
                    slot.discarded = true;
                    return Err(ErrorCode::UnknownOutcome.into());
                }
                slot.channel.take().ok_or(ErrorCode::UnknownOutcome)?
            };
            // No mutex held across await. On failure or dropped future the
            // channel stays absent; the scheduler must drive scoped cleanup.
            let operation = permit.job().request.operation.clone();
            let outcome: Result<w::OperationResult> = async {
                state.before(&operation)?;
                let result = io.confirmed_effect(permit).await?;
                state.confirm(&operation, &result)?;
                permit.checkpoint().await?;
                Ok(result)
            }
            .await;
            let result = match outcome {
                Ok(result) => result,
                Err(_) => {
                    self.discard_io(&binding)?;
                    return Err(ErrorCode::UnknownOutcome.into());
                }
            };
            let mut guard = self.slot.lock().map_err(|_| ErrorCode::Unavailable)?;
            let slot = guard.as_mut().ok_or(ErrorCode::Unavailable)?;
            if slot.binding != binding || slot.discarded || slot.channel.is_some() {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            slot.channel = Some((io, state));
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests;
