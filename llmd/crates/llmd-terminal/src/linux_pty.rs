//! Owned Linux PTY master and bounded session state. No ambient child launcher.
use super::{Data, Fixture, Size, MAX_IO, MAX_OUTPUT, MAX_TTL_MS};
use llmd_agent::v2::{AuthorizedIntent, ContainmentV2, DurableStoreV2};
use llmd_protocol::{v2 as w, ErrorCode, RequestId, Result};
use rustix::{
    fd::OwnedFd,
    fs::{fcntl_getfl, fcntl_setfl, OFlags},
    io::{self, Errno},
    termios::{tcgetwinsize, tcsetwinsize, Winsize},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

const MAX_WRITES: usize = 64;

fn unavailable(_: Errno) -> llmd_protocol::ProtocolError {
    ErrorCode::Unavailable.into()
}

/// The provider transfers the exclusive master FD; no path or wire FD lookup.
/// Provider must attest master identity and prevent external descriptor aliases.
pub struct Master {
    fd: OwnedFd,
}

impl Master {
    pub fn from_owned(fd: OwnedFd) -> Result<Self> {
        // TIOCGPTN via ptsname rejects a slave or an unrelated tty.
        rustix::pty::ptsname(&fd, Vec::new()).map_err(unavailable)?;
        tcgetwinsize(&fd).map_err(unavailable)?;
        let flags = fcntl_getfl(&fd).map_err(unavailable)?;
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK).map_err(unavailable)?;
        io::fcntl_setfd(&fd, io::FdFlags::CLOEXEC).map_err(unavailable)?;
        Ok(Self { fd })
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        Size { rows, cols }.validate()?;
        tcsetwinsize(
            &self.fd,
            Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .map_err(unavailable)
    }

    fn write(&self, bytes: &[u8]) -> Result<usize> {
        match io::write(&self.fd, bytes) {
            Ok(n) => Ok(n),
            Err(Errno::AGAIN | Errno::INTR) => Ok(0),
            Err(_) => Err(ErrorCode::UnknownOutcome.into()),
        }
    }

    fn pump(&self, buffer: &mut Fixture) -> Result<()> {
        if buffer.eof || buffer.output.len() == MAX_OUTPUT {
            return Ok(());
        }
        let mut bytes = [0_u8; MAX_IO];
        let limit = bytes.len().min(MAX_OUTPUT - buffer.output.len());
        match io::read(&self.fd, &mut bytes[..limit]) {
            Ok(0) | Err(Errno::IO) => buffer.eof = true,
            Ok(n) => buffer.output.extend(&bytes[..n]),
            Err(Errno::AGAIN | Errno::INTR) => (),
            Err(e) => return Err(unavailable(e)),
        }
        Ok(())
    }
}

struct WriteReceipt {
    data: w::Data,
    // None is an ambiguous attempt. Never repeat it.
    count: Option<u16>,
}

struct Session<H> {
    id: RequestId,
    actor: RequestId,
    generation: RequestId,
    handle: H,
    master: Option<Master>,
    buffer: Fixture,
    writes: HashMap<RequestId, WriteReceipt>,
    started: Instant,
    budget: Duration,
    stopping: bool,
}

impl<H> Session<H> {
    fn expired(&self, now: u64) -> bool {
        now >= self.buffer.expires_at || self.started.elapsed() >= self.budget
    }

    fn owned(&self, intent: &AuthorizedIntent<'_>, id: &RequestId, generation: &RequestId) -> bool {
        &self.id == id
            && &self.actor == intent.actor()
            && self.buffer.owner == intent.job().request.agent_id
            && &self.generation == generation
    }

    fn write_once(&mut self, id: RequestId, data: w::Data) -> Result<u16> {
        let length = data.byte_len()?;
        if length == 0 {
            return Err(ErrorCode::InvalidRequest.into());
        }
        if let Some(old) = self.writes.get(&id) {
            if old.data != data {
                return Err(ErrorCode::Conflict.into());
            }
            return old.count.ok_or_else(|| ErrorCode::UnknownOutcome.into());
        }
        if self.writes.len() >= MAX_WRITES {
            return Err(ErrorCode::QuotaExceeded.into());
        }
        if self.buffer.eof {
            return Err(ErrorCode::Conflict.into());
        }
        let bytes = match &data {
            w::Data::Utf8(s) => s.as_bytes().to_vec(),
            w::Data::Hex(s) => s
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| {
                    let text = std::str::from_utf8(pair).map_err(|_| ErrorCode::InvalidRequest)?;
                    u8::from_str_radix(text, 16).map_err(|_| ErrorCode::InvalidRequest)
                })
                .collect::<std::result::Result<Vec<_>, _>>()?,
        };
        self.writes
            .insert(id.clone(), WriteReceipt { data, count: None });
        let count = self
            .master
            .as_ref()
            .ok_or(ErrorCode::Unavailable)?
            .write(&bytes)? as u16;
        self.writes.get_mut(&id).ok_or(ErrorCode::Internal)?.count = Some(count);
        Ok(count)
    }
}

/// Serialized trusted scheduler adapter. The provider is responsible for independent
/// watchdog, scope sealing, reaping and crash recovery. No fallback execution.
/// A scope remains occupied until the provider reports StoppedVerified.
pub struct TerminalRuntime<P: ContainmentV2> {
    provider: P,
    generation: RequestId,
    session: Option<Session<P::Handle>>,
    last_now: u64,
}

impl<P: ContainmentV2> TerminalRuntime<P> {
    pub fn new(provider: P, generation: RequestId) -> Self {
        Self {
            provider,
            generation,
            session: None,
            last_now: 0,
        }
    }

    /// Trusted local profile resolution supplies spec; never derive executable
    /// or descriptors from wire. now is the scheduler's trusted wall clock.
    pub async fn open(
        &mut self,
        intent: &AuthorizedIntent<'_>,
        store: &dyn DurableStoreV2,
        spec: P::Spec,
        now: u64,
        extract_master: impl FnOnce(P::OwnedIo) -> Result<OwnedFd>,
    ) -> Result<w::OperationResult> {
        intent.checkpoint()?;
        let w::Operation::TerminalOpen {
            rows, cols, ttl_ms, ..
        } = &intent.job().request.operation
        else {
            return Err(ErrorCode::Forbidden.into());
        };
        let size = Size {
            rows: *rows,
            cols: *cols,
        };
        size.validate()?;
        if !(1..=MAX_TTL_MS).contains(ttl_ms) || now < self.last_now {
            return Err(ErrorCode::Expired.into());
        }
        if self.session.is_some() {
            return Err(ErrorCode::Conflict.into());
        }
        self.last_now = now;
        let expires_at = now.saturating_add(*ttl_ms).min(intent.deadline());
        let budget = expires_at
            .checked_sub(now)
            .filter(|n| *n > 0)
            .ok_or(ErrorCode::Expired)?;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| ErrorCode::Unavailable)?;
        let id = RequestId::new(super::hex(&random))?;
        let started = Instant::now();
        let prepared = self.provider.prepare(intent, spec).await?;
        let identity = prepared.identity;
        self.session = Some(Session {
            id: id.clone(),
            actor: intent.actor().clone(),
            generation: self.generation.clone(),
            handle: prepared.handle,
            master: None,
            buffer: Fixture {
                owner: intent.job().request.agent_id.clone(),
                size,
                expires_at,
                input: Default::default(),
                output: Default::default(),
                eof: false,
                base: 0,
                issued: None,
            },
            writes: HashMap::new(),
            started,
            budget: Duration::from_millis(budget),
            stopping: true,
        });
        // Keep the recovery handle even on errors or a dropped future.
        let result = async {
            identity.validate_job(intent.job())?;
            store.record_scope(identity).await?;
            intent.checkpoint()?;
            let s = self.session.as_mut().ok_or(ErrorCode::Internal)?;
            if s.expired(now) {
                return Err(ErrorCode::Expired.into());
            }
            self.provider.start(intent, &s.handle).await?;
            intent.checkpoint()?;
            let owned = self.provider.take_io(&s.handle).await?;
            let master = Master::from_owned(extract_master(owned)?)?;
            intent.checkpoint()?;
            if s.expired(now) {
                return Err(ErrorCode::Expired.into());
            }
            master.resize(size.rows, size.cols)?;
            intent.checkpoint()?;
            if s.expired(now) {
                return Err(ErrorCode::Expired.into());
            }
            s.master = Some(master);
            s.stopping = false;
            Ok(w::OperationResult::TerminalOpened {
                session_id: id,
                expires_at,
            })
        }
        .await;
        if result.is_err() {
            let _ = self.stop().await;
            return Err(ErrorCode::UnknownOutcome.into());
        }
        result
    }

    /// Independent scheduler timer invokes this even without a terminal request.
    /// Clock rollback, disable or expiry closes I/O and requests whole-scope stop.
    pub async fn sweep(&mut self, now: u64, accepting: bool) -> Result<Option<w::StopState>> {
        let rollback = now < self.last_now;
        self.last_now = self.last_now.max(now);
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.stopping || s.expired(now) || rollback || !accepting)
        {
            return self.stop().await.map(Some);
        }
        Ok(None)
    }

    /// Local trusted shutdown; no live intent required. Unknown is sticky until
    /// verified cleanup; dropping a descriptor or observing EOF is not stop proof.
    pub async fn stop(&mut self) -> Result<w::StopState> {
        let s = self.session.as_mut().ok_or(ErrorCode::InvalidRequest)?;
        s.stopping = true;
        drop(s.master.take());
        let state = self
            .provider
            .stop(&s.handle)
            .await
            .unwrap_or(w::StopState::Unknown);
        if state == w::StopState::StoppedVerified {
            self.session = None;
        }
        Ok(if state == w::StopState::Running {
            w::StopState::Unknown
        } else {
            state
        })
    }

    pub async fn apply(
        &mut self,
        intent: &AuthorizedIntent<'_>,
        now: u64,
    ) -> Result<w::OperationResult> {
        let op = &intent.job().request.operation;
        let id = match op {
            w::Operation::TerminalWrite { session_id, .. }
            | w::Operation::TerminalRead { session_id, .. }
            | w::Operation::TerminalResize { session_id, .. }
            | w::Operation::TerminalClose { session_id } => session_id,
            _ => return Err(ErrorCode::Forbidden.into()),
        };
        if !self
            .session
            .as_ref()
            .is_some_and(|s| s.owned(intent, id, &self.generation))
        {
            return Err(ErrorCode::Forbidden.into());
        }
        if let Err(e) = intent.checkpoint() {
            return if matches!(self.stop().await, Ok(w::StopState::StoppedVerified)) {
                Err(e)
            } else {
                Err(ErrorCode::UnknownOutcome.into())
            };
        }
        if let Some(state) = self.sweep(now, true).await? {
            return if state == w::StopState::StoppedVerified {
                Err(ErrorCode::Expired.into())
            } else {
                Err(ErrorCode::UnknownOutcome.into())
            };
        }
        if matches!(op, w::Operation::TerminalClose { .. }) {
            let state = self.stop().await?;
            return Ok(w::OperationResult::TerminalClosed {
                session_id: id.clone(),
                state,
            });
        }
        let s = self.session.as_mut().ok_or(ErrorCode::Unavailable)?;
        let result = (|| -> Result<w::OperationResult> {
            Ok(match op {
                w::Operation::TerminalWrite { write_id, data, .. } => {
                    let bytes = s.write_once(write_id.clone(), data.clone())?;
                    w::OperationResult::TerminalWritten {
                        session_id: id.clone(),
                        write_id: write_id.clone(),
                        bytes,
                    }
                }
                w::Operation::TerminalRead {
                    cursor, max_bytes, ..
                } => {
                    s.master
                        .as_ref()
                        .ok_or(ErrorCode::Unavailable)?
                        .pump(&mut s.buffer)?;
                    let r = s.buffer.read(*cursor, *max_bytes)?;
                    w::OperationResult::TerminalRead(w::TerminalRead {
                        cursor: r.cursor,
                        next_cursor: r.next_cursor,
                        data: match r.data {
                            Data::Utf8(s) => w::Data::Utf8(s),
                            Data::Hex(s) => w::Data::Hex(s),
                        },
                        eof: r.eof,
                    })
                }
                w::Operation::TerminalResize { rows, cols, .. } => {
                    if s.buffer.eof {
                        return Err(ErrorCode::Conflict.into());
                    }
                    s.master
                        .as_ref()
                        .ok_or(ErrorCode::Unavailable)?
                        .resize(*rows, *cols)?;
                    w::OperationResult::TerminalResized {
                        session_id: id.clone(),
                        rows: *rows,
                        cols: *cols,
                    }
                }
                _ => return Err(ErrorCode::Forbidden.into()),
            })
        })();
        if result
            .as_ref()
            .is_err_and(|e| matches!(e.code, ErrorCode::UnknownOutcome | ErrorCode::Unavailable))
        {
            let _ = self.stop().await;
            return Err(ErrorCode::UnknownOutcome.into());
        }
        if intent.checkpoint().is_err() || s.expired(now) {
            let _ = self.stop().await;
            return Err(ErrorCode::UnknownOutcome.into());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::{
        pty::{ioctl_tiocgptpeer, openpt, unlockpt, OpenptFlags},
        termios::{tcgetattr, tcsetattr, OptionalActions},
    };

    fn pair() -> (Master, OwnedFd) {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = openpt(flags).unwrap();
        unlockpt(&master).unwrap();
        let slave = ioctl_tiocgptpeer(&master, flags).unwrap();
        let mut attrs = tcgetattr(&slave).unwrap();
        attrs.make_raw();
        tcsetattr(&slave, OptionalActions::Now, &attrs).unwrap();
        (Master::from_owned(master).unwrap(), slave)
    }

    fn buffer() -> Fixture {
        Fixture {
            owner: llmd_protocol::AgentId::new("fixture").unwrap(),
            size: Size { rows: 24, cols: 80 },
            expires_at: 1000,
            input: Default::default(),
            output: Default::default(),
            eof: false,
            base: 0,
            issued: None,
        }
    }

    #[test]
    fn kernel_pty_resize_and_bounded_io() {
        let (master, slave) = pair();
        master.resize(31, 91).unwrap();
        let size = tcgetwinsize(&slave).unwrap();
        assert_eq!((size.ws_row, size.ws_col), (31, 91));
        assert_eq!(master.write(b"abc").unwrap(), 3);
        let mut bytes = [0; 3];
        // Slave nonblocking too, so failure never hangs CI.
        fcntl_setfl(&slave, fcntl_getfl(&slave).unwrap() | OFlags::NONBLOCK).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match io::read(&slave, &mut bytes) {
                Ok(n) => {
                    assert_eq!(n, 3);
                    break;
                }
                Err(Errno::AGAIN) if Instant::now() < deadline => std::thread::yield_now(),
                other => panic!("slave read: {other:?}"),
            }
        }
        assert_eq!(&bytes, b"abc");
        assert_eq!(io::write(&slave, b"xyz").unwrap(), 3);
        let mut b = buffer();
        let deadline = Instant::now() + Duration::from_secs(1);
        while b.output.len() < 3 && Instant::now() < deadline {
            master.pump(&mut b).unwrap();
            std::thread::yield_now();
        }
        assert_eq!(b.read(0, 4).unwrap().data, Data::Utf8("xyz".into()));
        drop(slave);
        master.pump(&mut b).unwrap();
        assert!(b.eof);
    }

    #[test]
    fn actual_kernel_backpressure() {
        let (master, slave) = pair();
        fcntl_setfl(&slave, fcntl_getfl(&slave).unwrap() | OFlags::NONBLOCK).unwrap();
        let block = [b'x'; MAX_IO];
        let mut total = 0;
        let mut blocked = false;
        for _ in 0..256 {
            let n = master.write(&block).unwrap();
            total += n;
            assert!(n <= MAX_IO);
            if n == 0 {
                blocked = true;
                break;
            }
        }
        assert!(blocked && total > 0);
        let mut b = buffer();
        for _ in 0..256 {
            match io::write(&slave, &block) {
                Ok(_) | Err(Errno::AGAIN) => (),
                other => panic!("slave write: {other:?}"),
            }
            master.pump(&mut b).unwrap();
            assert!(b.output.len() <= MAX_OUTPUT);
            if b.output.len() == MAX_OUTPUT {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(b.output.len(), MAX_OUTPUT);
        let first = b.read(0, 4).unwrap();
        master.pump(&mut b).unwrap();
        assert_eq!(b.output.len(), MAX_OUTPUT);
        assert_eq!(b.read(0, 4).unwrap(), first);
    }

    #[test]
    fn actual_kernel_split_utf8_and_eof() {
        let (master, slave) = pair();
        let bytes = "🦀".as_bytes();
        let mut b = buffer();
        for (part, length) in [(&bytes[..2], 2), (&bytes[2..], 4)] {
            assert_eq!(io::write(&slave, part).unwrap(), part.len());
            let deadline = Instant::now() + Duration::from_secs(1);
            while b.output.len() < length && Instant::now() < deadline {
                master.pump(&mut b).unwrap();
                std::thread::yield_now();
            }
            assert_eq!(b.output.len(), length);
            let r = b.read(0, 4).unwrap();
            if length == 2 {
                assert_eq!(r.next_cursor, 0);
            } else {
                assert_eq!(r.data, Data::Utf8("🦀".into()));
                assert_eq!(r.next_cursor, 4);
            }
        }
        drop(slave);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !b.eof && Instant::now() < deadline {
            master.pump(&mut b).unwrap();
            std::thread::yield_now();
        }
        assert!(b.read(4, 4).unwrap().eof);
    }

    #[test]
    fn owned_master_closes_and_rejects_slave() {
        for _ in 0..16 {
            let (master, slave) = pair();
            assert!(io::fcntl_getfd(&master.fd)
                .unwrap()
                .contains(io::FdFlags::CLOEXEC));
            assert!(fcntl_getfl(&master.fd).unwrap().contains(OFlags::NONBLOCK));
            assert!(Master::from_owned(slave).is_err());
            let mut b = buffer();
            let deadline = Instant::now() + Duration::from_secs(1);
            while !b.eof && Instant::now() < deadline {
                master.pump(&mut b).unwrap();
                std::thread::yield_now();
            }
            assert!(b.eof);
        }
    }

    #[test]
    fn full_buffer_is_not_drained_or_overwritten() {
        let (master, _slave) = pair();
        let mut b = buffer();
        b.output.resize(MAX_OUTPUT, b'x');
        master.pump(&mut b).unwrap();
        assert_eq!(b.output.len(), MAX_OUTPUT);
        assert_eq!(b.read(0, 4).unwrap().data, Data::Utf8("xxxx".into()));
    }

    #[test]
    fn write_id_is_not_replayed() {
        let (master, _slave) = pair();
        let id = RequestId::new("w").unwrap();
        let mut s = Session {
            id: id.clone(),
            actor: id.clone(),
            generation: id.clone(),
            handle: (),
            master: Some(master),
            buffer: buffer(),
            writes: HashMap::new(),
            started: Instant::now(),
            budget: Duration::from_secs(1),
            stopping: false,
        };
        let data = w::Data::Utf8("hello".into());
        assert_eq!(s.write_once(id.clone(), data.clone()).unwrap(), 5);
        drop(s.master.take());
        assert_eq!(s.write_once(id.clone(), data).unwrap(), 5);
        assert_eq!(
            s.write_once(id, w::Data::Utf8("other".into()))
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }
}

#[cfg(test)]
mod lifecycle;

/// Independent S2 session lifecycle; no production provider is selected here.
pub mod session_adapter;
