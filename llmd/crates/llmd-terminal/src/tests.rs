use super::*;
use llmd_protocol::{JobId, Operation, OutputChunk, Request, RequestId, MAX_JSON_BYTES};
use llmd_security::Cancellation;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll, Waker},
};

#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        self.0.load(Ordering::SeqCst)
    }
}

struct UnusedSink;
impl OutputSink for UnusedSink {
    fn emit(&self, _: OutputChunk) -> BoxFuture<'_, ()> {
        panic!("cursor-based reads must not emit duplicate job output");
    }
}

struct Harness {
    terminal: Terminal<TestClock>,
    clock: TestClock,
    control: Control,
    cancellation: Cancellation,
    request: Request,
}

impl Harness {
    fn new() -> Self {
        let clock = TestClock(Arc::new(AtomicU64::new(100)));
        let control = Control::enabled_for_offline();
        Self {
            terminal: Terminal::new_fixture(clock.clone(), control.clone()),
            clock,
            control,
            cancellation: Cancellation::default(),
            request: Request {
                protocol_version: VERSION,
                request_id: RequestId::new("r").unwrap(),
                agent_id: AgentId::new("a").unwrap(),
                job_id: JobId::new("j").unwrap(),
                deadline: 10_000,
                operation: Operation::Ping,
            },
        }
    }

    fn now(&self, now: u64) {
        self.clock.0.store(now, Ordering::SeqCst);
    }

    fn run(&self, input: TerminalInput) -> Result<TerminalOutput> {
        self.run_as(&self.request, input)
    }

    fn run_as(&self, request: &Request, input: TerminalInput) -> Result<TerminalOutput> {
        let ctx = ExecutionContext::for_offline_fixture(
            request,
            &self.clock,
            &self.control,
            &self.cancellation,
        );
        let mut future = self.terminal.execute(&ctx, input, &UnusedSink);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("synthetic module must complete synchronously"),
        }
    }

    fn open(&self, ttl_ms: u64) -> SessionId {
        match self
            .run(TerminalInput::Open {
                size: size(),
                ttl_ms,
            })
            .unwrap()
        {
            TerminalOutput::Opened { session, .. } => session,
            _ => panic!("not opened"),
        }
    }

    fn read(&self, session: SessionId, cursor: u64, max_bytes: u16) -> ReadResult {
        match self
            .run(TerminalInput::Read {
                session,
                cursor,
                max_bytes,
            })
            .unwrap()
        {
            TerminalOutput::Read(result) => result,
            _ => panic!("not read"),
        }
    }

    fn close(&self, session: SessionId) -> TerminalOutput {
        self.run(TerminalInput::Close { session }).unwrap()
    }

    fn assert_empty(&self) {
        assert!(self.terminal.lock().unwrap().active.is_empty());
    }
}

fn size() -> Size {
    Size { rows: 24, cols: 80 }
}

fn error<T: std::fmt::Debug>(result: Result<T>, code: ErrorCode) {
    assert_eq!(result.unwrap_err().code, code);
}

#[test]
fn split_utf8_and_byte_cursor() {
    let h = Harness::new();
    let id = h.open(1000);
    let bytes = "A🦀Б".as_bytes();
    h.terminal.fixture_output(id, &bytes[..3]).unwrap();
    let r = h.read(id, 0, 4);
    assert_eq!(r.data, Data::Utf8("A".into()));
    assert_eq!(r.next_cursor, 1);
    let pending = h.read(id, 1, 4);
    assert_eq!(pending.next_cursor, 1);
    assert_eq!(pending.data, Data::Utf8(String::new()));
    assert!(!pending.eof);
    h.terminal.fixture_output(id, &bytes[3..]).unwrap();
    let crab = h.read(id, 1, 4);
    assert_eq!(crab.data, Data::Utf8("🦀".into()));
    assert_eq!(crab.next_cursor, 5);
    let rest = h.read(id, 5, 4);
    assert_eq!(rest.data, Data::Utf8("Б".into()));
    assert_eq!(rest.next_cursor, bytes.len() as u64);
}

#[test]
fn binary_and_incomplete_eof_are_lossless() {
    let h = Harness::new();
    let id = h.open(1000);
    h.terminal
        .fixture_output(id, &[0xff, 0x00, 0xfe, 0x41])
        .unwrap();
    let first = h.read(id, 0, 4);
    assert_eq!(first.data, Data::Hex("ff00fe41".into()));
    h.terminal.fixture_output(id, &[0xf0, 0x9f]).unwrap();
    assert_eq!(h.read(id, 4, 4).next_cursor, 4);
    h.terminal.fixture_eof(id).unwrap();
    let last = h.read(id, 4, 4);
    assert_eq!(last.data, Data::Hex("f09f".into()));
    assert_eq!(last.next_cursor, 6);
    assert!(last.eof);
    assert!(h.read(id, 6, 4).eof);
}

#[test]
fn eof_drains_and_disallows_new_io() {
    let h = Harness::new();
    let id = h.open(1000);
    h.terminal.fixture_output(id, b"abcdef").unwrap();
    h.terminal.fixture_eof(id).unwrap();
    assert!(!h.read(id, 0, 4).eof);
    let last = h.read(id, 4, 4);
    assert_eq!(last.data, Data::Utf8("ef".into()));
    assert!(last.eof);
    assert!(h.read(id, 6, 4).eof);
    error(h.terminal.fixture_output(id, b"x"), ErrorCode::Conflict);
    error(
        h.run(TerminalInput::Write {
            session: id,
            bytes: vec![1],
        }),
        ErrorCode::Conflict,
    );
    error(
        h.run(TerminalInput::Resize {
            session: id,
            size: size(),
        }),
        ErrorCode::Conflict,
    );
}

#[test]
fn replay_and_acknowledgment_are_explicit() {
    let h = Harness::new();
    let id = h.open(1000);
    h.terminal.fixture_output(id, b"abcdefgh").unwrap();
    let first = h.read(id, 0, 4);
    h.terminal.fixture_eof(id).unwrap();
    assert_eq!(h.read(id, 0, 8), first);
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 2,
            max_bytes: 4,
        }),
        ErrorCode::Conflict,
    );
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 8,
            max_bytes: 4,
        }),
        ErrorCode::Conflict,
    );
    let second = h.read(id, 4, 4);
    assert_eq!(second.data, Data::Utf8("efgh".into()));
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 0,
            max_bytes: 4,
        }),
        ErrorCode::Conflict,
    );
}

#[test]
fn output_backpressure_releases_only_after_ack() {
    let h = Harness::new();
    let id = h.open(1000);
    let full = vec![b'x'; MAX_OUTPUT];
    h.terminal.fixture_output(id, &full).unwrap();
    error(
        h.terminal.fixture_output(id, b"x"),
        ErrorCode::QuotaExceeded,
    );
    let first = h.read(id, 0, MAX_IO as u16);
    assert_eq!(first.next_cursor, MAX_IO as u64);
    error(
        h.terminal.fixture_output(id, b"x"),
        ErrorCode::QuotaExceeded,
    );
    assert_eq!(h.read(id, 0, MAX_IO as u16), first);
    h.read(id, first.next_cursor, MAX_IO as u16);
    h.terminal.fixture_output(id, &vec![b'y'; MAX_IO]).unwrap();
    error(
        h.terminal.fixture_output(id, b"x"),
        ErrorCode::QuotaExceeded,
    );
}

#[test]
fn input_backpressure_is_atomic_and_binary_safe() {
    let h = Harness::new();
    let id = h.open(1000);
    let bytes = vec![0xff; MAX_IO];
    for _ in 0..MAX_INPUT / MAX_IO {
        assert_eq!(
            h.run(TerminalInput::Write {
                session: id,
                bytes: bytes.clone()
            })
            .unwrap(),
            TerminalOutput::Written { bytes: MAX_IO }
        );
    }
    error(
        h.run(TerminalInput::Write {
            session: id,
            bytes: vec![0],
        }),
        ErrorCode::QuotaExceeded,
    );
    assert_eq!(h.terminal.fixture_take_input(id, MAX_IO).unwrap(), bytes);
    h.run(TerminalInput::Write {
        session: id,
        bytes: vec![0; MAX_IO],
    })
    .unwrap();
    for _ in 1..MAX_INPUT / MAX_IO {
        assert_eq!(h.terminal.fixture_take_input(id, MAX_IO).unwrap(), bytes);
    }
    assert_eq!(
        h.terminal.fixture_take_input(id, MAX_IO).unwrap(),
        vec![0; MAX_IO]
    );
    assert!(h
        .terminal
        .fixture_take_input(id, MAX_IO)
        .unwrap()
        .is_empty());
}

#[test]
fn resize_validates_dimensions_and_session() {
    let h = Harness::new();
    let id = h.open(1000);
    let new_size = Size {
        rows: 40,
        cols: 120,
    };
    assert_eq!(
        h.run(TerminalInput::Resize {
            session: id,
            size: new_size
        })
        .unwrap(),
        TerminalOutput::Resized { size: new_size }
    );
    assert_eq!(h.terminal.lock().unwrap().active[&id].size, new_size);
    error(
        h.run(TerminalInput::Resize {
            session: id,
            size: Size { rows: 0, cols: 1 },
        }),
        ErrorCode::InvalidRequest,
    );
    error(
        h.run(TerminalInput::Resize {
            session: SessionId(99),
            size: new_size,
        }),
        ErrorCode::InvalidRequest,
    );
}

#[test]
fn wrong_owner_cannot_access_or_close() {
    let h = Harness::new();
    let id = h.open(1000);
    let mut other = h.request.clone();
    other.agent_id = AgentId::new("other").unwrap();
    error(
        h.run_as(
            &other,
            TerminalInput::Read {
                session: id,
                cursor: 0,
                max_bytes: 4,
            },
        ),
        ErrorCode::InvalidRequest,
    );
    error(
        h.run_as(&other, TerminalInput::Close { session: id }),
        ErrorCode::InvalidRequest,
    );
    h.cancellation.request();
    error(
        h.run_as(&other, TerminalInput::Close { session: id }),
        ErrorCode::Cancelled,
    );
    assert!(h.terminal.lock().unwrap().active.contains_key(&id));
}

#[test]
fn duplicate_close_no_reuse_or_leak() {
    let h = Harness::new();
    let id = h.open(1000);
    h.terminal.fixture_output(id, b"data").unwrap();
    assert_eq!(
        h.close(id),
        TerminalOutput::Closed {
            already_closed: false
        }
    );
    h.assert_empty();
    assert_eq!(
        h.close(id),
        TerminalOutput::Closed {
            already_closed: true
        }
    );
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 0,
            max_bytes: 4,
        }),
        ErrorCode::InvalidRequest,
    );
    let new_id = h.open(1000);
    assert!(new_id > id);
    for _ in 0..MAX_CLOSED {
        let session = h.open(1000);
        h.close(session);
    }
    assert_eq!(h.terminal.lock().unwrap().closed.len(), MAX_CLOSED);
    error(
        h.run(TerminalInput::Close { session: id }),
        ErrorCode::InvalidRequest,
    );
    h.close(new_id);
    h.assert_empty();
}

#[test]
fn session_limit_and_invalid_arguments() {
    let h = Harness::new();
    for _ in 0..MAX_SESSIONS {
        h.open(1000);
    }
    error(
        h.run(TerminalInput::Open {
            size: size(),
            ttl_ms: 1000,
        }),
        ErrorCode::QuotaExceeded,
    );
    error(
        h.run(TerminalInput::Open {
            size: size(),
            ttl_ms: 0,
        }),
        ErrorCode::InvalidRequest,
    );
    h.terminal.shutdown().unwrap();
    h.assert_empty();
    error(
        h.run(TerminalInput::Open {
            size: size(),
            ttl_ms: 1000,
        }),
        ErrorCode::Forbidden,
    );
}

#[test]
fn cancellation_tears_down_target() {
    let h = Harness::new();
    let id = h.open(1000);
    h.cancellation.request();
    error(
        h.run(TerminalInput::Write {
            session: id,
            bytes: vec![1],
        }),
        ErrorCode::Cancelled,
    );
    h.assert_empty();
}

#[test]
fn job_deadline_tears_down_target() {
    let mut h = Harness::new();
    let id = h.open(1000);
    h.request.deadline = 200;
    h.now(200);
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 0,
            max_bytes: 4,
        }),
        ErrorCode::Expired,
    );
    h.assert_empty();
}

#[test]
fn ttl_and_global_disable_cleanup_without_job() {
    let h = Harness::new();
    let id = h.open(10);
    let second = h.open(1000);
    h.now(109);
    h.terminal.sweep().unwrap();
    assert_eq!(h.terminal.lock().unwrap().active.len(), 2);
    h.now(110);
    h.terminal.sweep().unwrap();
    assert_eq!(
        h.close(id),
        TerminalOutput::Closed {
            already_closed: true
        }
    );
    assert!(h.terminal.lock().unwrap().active.contains_key(&second));
    h.control.disable();
    error(h.terminal.sweep(), ErrorCode::Forbidden);
    h.assert_empty();
}

#[test]
fn clock_rollback_fails_closed() {
    let h = Harness::new();
    h.open(1000);
    h.now(99);
    error(h.terminal.sweep(), ErrorCode::Unavailable);
    h.assert_empty();
}

#[test]
fn escaped_payload_fits_final_local_envelope() {
    let mut h = Harness::new();
    h.request.agent_id = AgentId::new("a".repeat(64)).unwrap();
    h.request.request_id = RequestId::new("r".repeat(64)).unwrap();
    let id = h.open(1000);
    h.terminal.fixture_output(id, &vec![0; MAX_IO]).unwrap();
    let read = h.read(id, 0, MAX_IO as u16);
    assert_eq!(read.next_cursor, MAX_IO as u64);
    let response = DeviceResponse {
        protocol_version: VERSION,
        agent_id: h.request.agent_id.clone(),
        request_id: h.request.request_id.clone(),
        payload: TerminalOutput::Read(read),
    };
    let encoded = encode(&response).unwrap();
    assert!(encoded.len() > MAX_IO * 5);
    assert!(encoded.len() <= MAX_JSON_BYTES);
    let decoded: DeviceResponse<TerminalOutput> = llmd_protocol::decode(&encoded).unwrap();
    assert_eq!(decoded, response);
}

#[test]
fn operation_limits_reject_without_mutating_cursor_or_input() {
    let h = Harness::new();
    let id = h.open(1000);
    h.terminal.fixture_output(id, b"abc").unwrap();
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 0,
            max_bytes: 3,
        }),
        ErrorCode::InvalidRequest,
    );
    error(
        h.run(TerminalInput::Read {
            session: id,
            cursor: 0,
            max_bytes: MAX_IO as u16 + 1,
        }),
        ErrorCode::InvalidRequest,
    );
    error(
        h.run(TerminalInput::Write {
            session: id,
            bytes: vec![1; MAX_IO + 1],
        }),
        ErrorCode::QuotaExceeded,
    );
    assert_eq!(h.read(id, 0, 4).data, Data::Utf8("abc".into()));
    assert!(h
        .terminal
        .fixture_take_input(id, MAX_IO)
        .unwrap()
        .is_empty());
}
