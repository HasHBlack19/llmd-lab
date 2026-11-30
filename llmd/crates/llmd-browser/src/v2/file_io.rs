//! Bounded polling of provider-owned, nonblocking pipe endpoints.
//! Run on a dedicated blocking worker. No process or descriptor creation here.
use super::{checkpoint, WorkerPipes};
use llmd_agent::{v2::AuthorizedIntent, BoxFuture};
use llmd_protocol::{ErrorCode as E, Result};
use std::{
    fs::File,
    io::{ErrorKind, Read, Write},
    thread,
    time::{Duration, Instant},
};

pub const STDERR_LIMIT: usize = 16_384;

/// Only trusted D12 composition may supply these files. It must verify
/// nonblocking/CLOEXEC flags, ownership and endpoint direction/type before
/// transfer. Do not use arbitrary files, sockets or wire-provided descriptors.
pub struct FileWorkerIo {
    stdin: Option<File>,
    stdout: File,
    stderr: Option<File>,
    stderr_count: usize,
}

impl FileWorkerIo {
    pub fn from_verified_pipes(stdin: File, stdout: File, stderr: File) -> Self {
        Self {
            stdin: Some(stdin),
            stdout,
            stderr: Some(stderr),
            stderr_count: 0,
        }
    }

    // Discard stderr, never include potentially sensitive worker text in logs.
    // One read per poll prevents starvation; independent resource watchdog
    // must cover any writes occurring after the final stdout EOF.
    fn drain_stderr(&mut self) -> Result<()> {
        let Some(stderr) = &mut self.stderr else {
            return Ok(());
        };
        let mut bytes = [0_u8; 4096];
        let cap = bytes.len().min(STDERR_LIMIT - self.stderr_count + 1);
        match stderr.read(&mut bytes[..cap]) {
            Ok(0) => self.stderr = None,
            Ok(n) => {
                if n > STDERR_LIMIT - self.stderr_count {
                    return Err(E::QuotaExceeded.into());
                }
                self.stderr_count += n;
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(_) => return Err(E::UnknownOutcome.into()),
        }
        Ok(())
    }
}

/// The mapping closure must accept only the D12 owned Pipes variant; reject
/// Terminal/anything else. No dependency on the unpublished concrete crate.
pub struct FileWorkerPipes<F> {
    attach: F,
}

impl<F> FileWorkerPipes<F> {
    pub fn new(attach: F) -> Self {
        Self { attach }
    }
}

fn pause(intent: &AuthorizedIntent<'_>, deadline: Instant) -> Result<()> {
    checkpoint(intent, deadline)?;
    thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())));
    Ok(())
}

impl<I: Send, F> WorkerPipes<I> for FileWorkerPipes<F>
where
    F: Fn(I) -> Result<FileWorkerIo> + Send + Sync,
{
    type Session = FileWorkerIo;

    fn attach(&self, io: I) -> Result<Self::Session> {
        (self.attach)(io)
    }

    fn write<'a>(
        &'a self,
        io: &'a mut Self::Session,
        bytes: &'a [u8],
        intent: &'a AuthorizedIntent<'a>,
        deadline: Instant,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            loop {
                checkpoint(intent, deadline)?;
                io.drain_stderr()?;
                let stdin = io.stdin.as_mut().ok_or(E::UnknownOutcome)?;
                match stdin.write(bytes) {
                    Ok(n) => return Ok(n),
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => pause(intent, deadline)?,
                    Err(_) => return Err(E::UnknownOutcome.into()),
                }
            }
        })
    }

    fn close_input<'a>(
        &'a self,
        io: &'a mut Self::Session,
        intent: &'a AuthorizedIntent<'a>,
        deadline: Instant,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            checkpoint(intent, deadline)?;
            io.drain_stderr()?;
            drop(io.stdin.take().ok_or(E::UnknownOutcome)?);
            Ok(())
        })
    }

    fn read<'a>(
        &'a self,
        io: &'a mut Self::Session,
        bytes: &'a mut [u8],
        intent: &'a AuthorizedIntent<'a>,
        deadline: Instant,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            loop {
                checkpoint(intent, deadline)?;
                io.drain_stderr()?;
                match io.stdout.read(bytes) {
                    Ok(n) => return Ok(n),
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => pause(intent, deadline)?,
                    Err(_) => return Err(E::UnknownOutcome.into()),
                }
            }
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{os::fd::OwnedFd, os::unix::net::UnixStream};

    fn pair() -> (File, UnixStream) {
        let (left, right) = UnixStream::pair().unwrap();
        left.set_nonblocking(true).unwrap();
        (File::from(OwnedFd::from(left)), right)
    }

    #[test]
    fn stderr_cap_is_enforced_without_child_process() {
        let (stdin, _stdin_peer) = pair();
        let (stdout, _stdout_peer) = pair();
        let (stderr, mut stderr_peer) = pair();
        let mut io = FileWorkerIo::from_verified_pipes(stdin, stdout, stderr);
        stderr_peer.write_all(&vec![0; STDERR_LIMIT + 1]).unwrap();
        for _ in 0..4 {
            io.drain_stderr().unwrap();
        }
        assert_eq!(io.drain_stderr().unwrap_err().code, E::QuotaExceeded);
    }

    #[test]
    fn empty_and_eof_stderr_are_safe() {
        let (stdin, _stdin_peer) = pair();
        let (stdout, _stdout_peer) = pair();
        let (stderr, stderr_peer) = pair();
        let mut io = FileWorkerIo::from_verified_pipes(stdin, stdout, stderr);
        io.drain_stderr().unwrap();
        drop(stderr_peer);
        io.drain_stderr().unwrap();
        assert!(io.stderr.is_none());
        io.drain_stderr().unwrap();
    }
}
