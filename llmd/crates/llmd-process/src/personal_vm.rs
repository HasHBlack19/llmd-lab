//! Explicit personal-VM client. Separate endpoint, no strict-fixture fallback.
//! This profile relies on a separately verified disposable VM boundary.
use crate::{
    v2::{ExitObservation, OwnedIo, Profile, Runtime, RuntimeScope, Spec},
    Observation, Scope,
};
use llmd_protocol::{
    v2::{self as w, ScopeIdentity, StopState, Wire},
    ErrorCode, RequestId, Result,
};
use rustix::{
    fs::{fcntl_getfl, OFlags},
    io::{fcntl_getfd, FdFlags},
    net::{
        connect as socket_connect, recvmsg, socket_with, AddressFamily, RecvAncillaryBuffer,
        RecvAncillaryMessage, RecvFlags, ReturnFlags, SocketAddrUnix, SocketFlags, SocketType,
    },
};
use std::{
    fs::{self, File},
    io::{IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    time::Duration,
};

const DIRECTORY: &str = "/run/llmd-personal";
const SOCKET: &str = "/run/llmd-personal/broker.sock";
const MAX_REPLY: u64 = 128;
const TIMEOUT: Duration = Duration::from_secs(5);

fn unavailable<T>(_: T) -> llmd_protocol::ProtocolError {
    ErrorCode::Unavailable.into()
}

fn generation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn connect() -> Result<UnixStream> {
    // Root-owned, non-writable ancestors are the local server authentication
    // boundary. The broker separately checks the client's exact UID.
    for path in ["/run", DIRECTORY] {
        let m = fs::symlink_metadata(path).map_err(unavailable)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(ErrorCode::Forbidden.into());
        }
    }
    let m = fs::symlink_metadata(SOCKET).map_err(unavailable)?;
    if !m.file_type().is_socket() || m.uid() != 0 || m.mode() & 0o007 != 0 {
        return Err(ErrorCode::Forbidden.into());
    }
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(unavailable)?;
    let addr = SocketAddrUnix::new(SOCKET).map_err(unavailable)?;
    // Nonblocking connect: full backlog or unfinished connection denies.
    socket_connect(&fd, &addr).map_err(unavailable)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false).map_err(unavailable)?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(unavailable)?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(unavailable)?;
    Ok(stream)
}

struct Reply {
    tag: u8,
    text: String,
    files: Vec<File>,
}

fn receive(stream: &mut UnixStream) -> Result<Reply> {
    let mut byte = [0u8; 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        &*stream,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(unavailable)?;
    let mut files = Vec::new();
    for item in control.drain() {
        match item {
            RecvAncillaryMessage::ScmRights(fds) => {
                files.extend(fds.map(File::from));
            }
            _ => return Err(ErrorCode::Unavailable.into()),
        }
    }
    if msg.bytes != 1 || msg.flags.contains(ReturnFlags::CTRUNC) || files.len() > 3 {
        return Err(ErrorCode::Unavailable.into());
    }
    for f in &files {
        if !fcntl_getfd(f)
            .map_err(unavailable)?
            .contains(FdFlags::CLOEXEC)
            || !fcntl_getfl(f)
                .map_err(unavailable)?
                .contains(OFlags::NONBLOCK)
        {
            return Err(ErrorCode::Unavailable.into());
        }
    }
    let mut text = String::new();
    stream
        .take(MAX_REPLY + 1)
        .read_to_string(&mut text)
        .map_err(unavailable)?;
    if text.len() as u64 > MAX_REPLY
        || !text.ends_with('\n')
        || text[..text.len() - 1].contains('\n')
    {
        return Err(ErrorCode::Unavailable.into());
    }
    text.pop();
    Ok(Reply {
        tag: byte[0],
        text,
        files,
    })
}

fn request(line: &str) -> Result<Reply> {
    if line.len() > 140000 || !line.is_ascii() || line.contains('\n') {
        return Err(ErrorCode::InvalidRequest.into());
    }
    let mut stream = connect()?;
    stream.write_all(line.as_bytes()).map_err(unavailable)?;
    stream.write_all(b"\n").map_err(unavailable)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(unavailable)?;
    receive(&mut stream)
}

fn plain(reply: Reply, tag: u8) -> Result<()> {
    if reply.tag == tag && reply.text.is_empty() && reply.files.is_empty() {
        Ok(())
    } else {
        Err(ErrorCode::Unavailable.into())
    }
}

fn state(reply: Reply) -> Result<Observation> {
    if !reply.text.is_empty() || !reply.files.is_empty() {
        return Err(ErrorCode::Unavailable.into());
    }
    Ok(match reply.tag {
        b'R' => Observation::Populated,
        b'E' | b'S' => Observation::EmptySealed,
        _ => Observation::Unknown,
    })
}

/// Fixed local normal-mode names, never executable paths or shell arguments.
fn profile(spec: &Spec) -> Result<(&'static str, u16, u16)> {
    match spec.profile() {
        Profile::Terminal { id, rows, cols } if id.as_str() == "personal-shell" => {
            Ok(("tty", *rows, *cols))
        }
        Profile::Browser => Ok(("browser", 0, 0)),
        _ => Err(ErrorCode::Forbidden.into()),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        result.push(char::from(DIGITS[usize::from(b >> 4)]));
        result.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    result
}

/// Local selection must be explicit; no Default and no connection fallback.
/// This constructor does not activate the service or certify the VM boundary.
pub struct PersonalVmRuntime {
    _explicit: (),
}

impl PersonalVmRuntime {
    pub fn explicit_personal_vm() -> Self {
        Self { _explicit: () }
    }
}

pub struct PersonalVmScope {
    generation: RequestId,
    terminal: bool,
    attempted: bool,
    taken: bool,
}

impl PersonalVmScope {
    fn call(&self, verb: &str) -> Result<Reply> {
        request(&format!("{verb} {}", self.generation.as_str()))
    }
}

impl Runtime for PersonalVmRuntime {
    type Scope = PersonalVmScope;

    fn prepare(
        &self,
        actor: &RequestId,
        job: &w::LeasedJob,
        spec: &Spec,
        deadline: u64,
    ) -> Result<(RequestId, Self::Scope)> {
        job.validate()?;
        let (name, rows, cols) = profile(spec)?;
        let l = spec.limits();
        let data = w::encode(job)?;
        let reply = request(&format!(
            "PREPARE {} {} {} {} {} {} {} {} {} {}",
            actor.as_str(),
            name,
            rows,
            cols,
            l.memory_bytes,
            l.tasks,
            l.cpu_millis_per_second,
            l.runtime_ms,
            deadline,
            hex(&data)
        ))?;
        if reply.tag != b'G' || !reply.files.is_empty() || !generation(&reply.text) {
            return Err(ErrorCode::Unavailable.into());
        }
        let generation = RequestId::new(reply.text)?;
        Ok((
            generation.clone(),
            PersonalVmScope {
                generation,
                terminal: name == "tty",
                attempted: false,
                taken: false,
            },
        ))
    }

    fn recover_stop(&self, identity: &ScopeIdentity) -> Result<StopState> {
        identity.validate()?;
        if !generation(identity.generation.as_str()) {
            return Ok(StopState::Unknown);
        }
        let reply = request(&format!(
            "RECOVER {} {} {} {} {}",
            identity.generation.as_str(),
            identity.agent_id.as_str(),
            identity.job_id.as_str(),
            identity.lease_id.as_str(),
            identity.fencing_token
        ));
        Ok(match reply {
            Ok(r) if r.tag == b'S' && r.text.is_empty() && r.files.is_empty() => {
                StopState::StoppedVerified
            }
            _ => StopState::Unknown,
        })
    }
}

impl Scope for PersonalVmScope {
    fn launch(&mut self, budget: Duration) -> Result<()> {
        if self.attempted || budget.is_zero() {
            return Err(ErrorCode::Conflict.into());
        }
        self.attempted = true;
        let ms = budget.as_millis().min(300_000);
        if ms == 0 {
            return Err(ErrorCode::Expired.into());
        }
        plain(
            request(&format!("START {} {ms}", self.generation.as_str()))?,
            b'A',
        )
    }

    fn observe(&mut self) -> Result<Observation> {
        state(self.call("STATE")?)
    }

    fn kill(&mut self) -> Result<()> {
        plain(self.call("STOP")?, b'A')
    }

    fn cleanup(&mut self) -> Result<()> {
        plain(self.call("CLEANUP")?, b'S')
    }
}

impl RuntimeScope for PersonalVmScope {
    fn take_io(&mut self) -> Result<OwnedIo> {
        if !self.attempted || self.taken {
            return Err(ErrorCode::Conflict.into());
        }
        self.taken = true;
        let r = self.call("IO")?;
        if !r.text.is_empty() {
            return Err(ErrorCode::Unavailable.into());
        }
        let mut f = r.files.into_iter();
        match (self.terminal, r.tag, f.len()) {
            (true, b'T', 1) => {
                let master = f.next().ok_or(ErrorCode::Unavailable)?;
                if !rustix::termios::isatty(&master) {
                    return Err(ErrorCode::Unavailable.into());
                }
                Ok(OwnedIo::Terminal { master })
            }
            (false, b'P', 3) => {
                let stdin = f.next().ok_or(ErrorCode::Unavailable)?;
                let stdout = f.next().ok_or(ErrorCode::Unavailable)?;
                let stderr = f.next().ok_or(ErrorCode::Unavailable)?;
                for file in [&stdin, &stdout, &stderr] {
                    if !file.metadata().map_err(unavailable)?.file_type().is_fifo() {
                        return Err(ErrorCode::Unavailable.into());
                    }
                }
                if fcntl_getfl(&stdin).map_err(unavailable)? & OFlags::ACCMODE != OFlags::WRONLY
                    || fcntl_getfl(&stdout).map_err(unavailable)? & OFlags::ACCMODE
                        != OFlags::RDONLY
                    || fcntl_getfl(&stderr).map_err(unavailable)? & OFlags::ACCMODE
                        != OFlags::RDONLY
                {
                    return Err(ErrorCode::Unavailable.into());
                }
                Ok(OwnedIo::Pipes {
                    stdin,
                    stdout,
                    stderr,
                })
            }
            _ => Err(ErrorCode::Unavailable.into()),
        }
    }

    fn exit_observation(&mut self) -> Result<ExitObservation> {
        let r = self.call("EXIT")?;
        if !r.files.is_empty() {
            return Err(ErrorCode::Unavailable.into());
        }
        Ok(match (r.tag, r.text.parse::<u32>()) {
            (b'C', Ok(code)) if code <= 255 => ExitObservation::Exited(code),
            (b'K', Ok(signal)) if (1..=64).contains(&signal) => ExitObservation::Signalled(signal),
            _ => ExitObservation::Unknown,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    #[test]
    fn explicit_profiles_only() {
        let limits = Limits {
            memory_bytes: 64 * 1024 * 1024,
            tasks: 8,
            cpu_millis_per_second: 100,
            runtime_ms: 1000,
        };
        let terminal = |id| {
            Spec::new(
                Profile::Terminal {
                    id: RequestId::new(id).unwrap(),
                    rows: 24,
                    cols: 80,
                },
                limits,
            )
            .unwrap()
        };
        assert_eq!(
            profile(&terminal("personal-shell")).unwrap(),
            ("tty", 24, 80)
        );
        assert!(profile(&terminal("fixture-tty")).is_err());
        assert!(profile(&terminal("bin-sh")).is_err());
        assert_eq!(
            profile(&Spec::new(Profile::Browser, limits).unwrap()).unwrap(),
            ("browser", 0, 0)
        );
    }

    #[test]
    fn normal_broker_parser_and_gate_compile_only() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("personal");
        let status = std::process::Command::new("python3")
            .args(["-B", "test_personal.py"])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success());
        let status = std::process::Command::new("cc")
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsyntax-only",
                "gate.c",
            ])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success());
    }
}
