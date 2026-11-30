//! Separate local session IPC. Never falls back to the finite broker.
//! Explicit ordinary session backend; installation is separately gated.
use crate::{
    session::IndependentBroker,
    v2::{OwnedIo, Profile, Spec},
};
use llmd_agent::{
    session::{
        OperationPermit, SessionBinding, SessionIdentifiers, SessionStopEvidence,
        WatchdogObservation, WatchdogState,
    },
    v2::AuthorizedIntent,
    BoxFuture,
};
use llmd_protocol::{
    v2::{self as w, ScopeIdentity, Wire},
    ErrorCode, RequestId, Result,
};
use rustix::{
    fs::{fcntl_getfl, OFlags},
    io::{fcntl_getfd, FdFlags},
    net::{
        connect, recvmsg, socket_with, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage,
        RecvFlags, ReturnFlags, SocketAddrUnix, SocketFlags, SocketType,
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

const ENDPOINT: &str = "/run/llmd-session/broker.sock";

fn unavailable<T>(_: T) -> llmd_protocol::ProtocolError {
    ErrorCode::Unavailable.into()
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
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
        .take(20_000_u64 + 1)
        .read_to_string(&mut text)
        .map_err(unavailable)?;
    if text.len() as u64 > 20_000_u64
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

fn call(line: &str, expected_pid: Option<u32>) -> Result<Reply> {
    if line.len() > 140_000 || !line.is_ascii() || line.contains('\n') {
        return Err(ErrorCode::InvalidRequest.into());
    }
    for path in ["/run", "/run/llmd-session"] {
        let m = fs::symlink_metadata(path).map_err(unavailable)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(ErrorCode::Forbidden.into());
        }
    }
    let m = fs::symlink_metadata(ENDPOINT).map_err(unavailable)?;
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
    connect(&fd, &SocketAddrUnix::new(ENDPOINT).map_err(unavailable)?).map_err(unavailable)?;
    let peer = rustix::net::sockopt::socket_peercred(&fd).map_err(unavailable)?;
    if peer.uid.as_raw() != 0 || expected_pid.is_some_and(|pid| peer.pid.as_raw_pid() as u32 != pid)
    {
        return Err(ErrorCode::Forbidden.into());
    }
    let mut stream = UnixStream::from(fd);
    stream.set_nonblocking(false).map_err(unavailable)?;
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).map_err(unavailable)?;
    stream.set_write_timeout(timeout).map_err(unavailable)?;
    stream.write_all(line.as_bytes()).map_err(unavailable)?;
    stream.write_all(b"\n").map_err(unavailable)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(unavailable)?;
    receive(&mut stream)
}

fn binding_line(b: &SessionBinding) -> Result<String> {
    b.validate()?;
    let end = b.lifetime.end();
    Ok(format!(
        "{} {} {} {} {} {} {} {} {} {} {}",
        b.actor.as_str(),
        b.session_id.as_str(),
        b.scope.generation.as_str(),
        b.boot.as_str(),
        b.broker.as_str(),
        b.policy_generation.as_str(),
        b.issued_wall_ms,
        b.issued_monotonic_ms,
        end.map_or_else(|| "-".into(), |end| end.wall_ms.to_string()),
        end.map_or_else(|| "-".into(), |end| end.monotonic_ms.to_string()),
        hex(&w::encode(&b.opening)?)
    ))
}

/// Explicit only. Trusted local composition; no service installation or activation.
#[derive(Clone, Copy)]
pub struct SessionIpc {
    peer_pid: Option<u32>,
}

impl SessionIpc {
    pub fn explicit() -> Self {
        Self { peer_pid: None }
    }

    pub fn reviewed(peer_pid: u32) -> Result<Self> {
        if peer_pid <= 1 {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(Self {
            peer_pid: Some(peer_pid),
        })
    }

    fn call(&self, line: &str) -> Result<Reply> {
        call(line, self.peer_pid)
    }
}

fn plain(reply: Reply, word: &str) -> Result<()> {
    if !reply.files.is_empty() || format!("{}{}", char::from(reply.tag), reply.text) != word {
        return Err(ErrorCode::UnknownOutcome.into());
    }
    Ok(())
}

fn observation(
    reply: Reply,
    binding: &SessionBinding,
    state: WatchdogState,
    word: &str,
) -> Result<WatchdogObservation> {
    plain(reply, word)?;
    Ok(WatchdogObservation {
        binding: binding.clone(),
        state,
    })
}

fn stop_proof(reply: Reply, binding: &SessionBinding) -> Result<SessionStopEvidence> {
    plain(reply, "STOPPED")?;
    Ok(SessionStopEvidence {
        binding: binding.clone(),
        sealed_empty: true,
        root_reaped: true,
        cleanup_observed: true,
    })
}

fn auth_line(
    binding: &str,
    sequence: u64,
    receipt: &RequestId,
    mono_end: u64,
    wall_end: u64,
) -> Result<String> {
    if sequence == 0
        || sequence > w::MAX_SAFE
        || !(w::HEARTBEAT_FRESH_MS..=w::MAX_SAFE).contains(&mono_end)
        || !(w::HEARTBEAT_FRESH_MS..=w::MAX_SAFE).contains(&wall_end)
    {
        return Err(ErrorCode::Expired.into());
    }
    Ok(format!(
        "AUTH {binding} {sequence} {} {mono_end} {wall_end}",
        receipt.as_str()
    ))
}

/// Trusted adapter inputs only. I01 must bind authenticated D13 HeartbeatFeed
/// receipts and current policy to this exact session before forwarding AUTH.
/// No caller timestamps or implicit lease/TTL extension are sent.
impl SessionIpc {
    /// Confirm an actual inner terminal effect using the scheduler's borrowed permit.
    /// Never send data or resize through the isolated OwnedIo descriptor.
    pub async fn effect(
        &self,
        permit: &mut OperationPermit<'_, '_, '_>,
    ) -> Result<w::OperationResult> {
        let result = self.effect_checked(permit).await;
        if result.is_err() {
            // A lost reply can be invisible to the server. Request exact
            // cleanup/quarantine, never repeat the original operation.
            if let Ok(binding) = binding_line(permit.binding()) {
                let _ = self.call(&format!("AMBIGUOUS {binding}"));
            }
        }
        result
    }

    async fn effect_checked(
        &self,
        permit: &mut OperationPermit<'_, '_, '_>,
    ) -> Result<w::OperationResult> {
        permit.checkpoint().await?;
        let binding = permit.binding();
        let job = permit.job();
        if !matches!(
            &job.request.operation,
            w::Operation::TerminalWrite { .. }
                | w::Operation::TerminalRead { .. }
                | w::Operation::TerminalResize { .. }
        ) {
            return Err(ErrorCode::Forbidden.into());
        }
        let reply = self.call(&format!(
            "EFFECT {} {} {} {}",
            binding_line(binding)?,
            binding.actor.as_str(),
            permit.deadline(),
            hex(&w::encode(job)?)
        ))?;
        if reply.tag != b'E' || !reply.files.is_empty() {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        let prefix = format!(
            "FFECT {} {} {} {} ",
            job.request.request_id.as_str(),
            job.request.job_id.as_str(),
            job.lease.lease_id.as_str(),
            job.lease.fencing_token
        );
        let raw = reply
            .text
            .strip_prefix(prefix.as_str())
            .ok_or(ErrorCode::UnknownOutcome)?;
        if !raw.len().is_multiple_of(2)
            || !raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        let bytes = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).map_err(unavailable))
            .collect::<Result<Vec<_>>>()?;
        let result: w::OperationResult = w::decode(&bytes)?;
        result.validate_for(&job.request.operation)?;
        if let (
            w::Operation::TerminalWrite { data, .. },
            w::OperationResult::TerminalWritten { bytes, .. },
        ) = (&job.request.operation, &result)
        {
            if usize::from(*bytes) != data.byte_len()? {
                return Err(ErrorCode::UnknownOutcome.into());
            }
        }
        permit.checkpoint().await?;
        Ok(result)
    }

    pub fn identity(&self) -> Result<(RequestId, RequestId)> {
        let reply = self.call("IDENTITY")?;
        if reply.tag != b'I' || !reply.files.is_empty() {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        let mut fields = reply.text.split(' ');
        if fields.next() != Some("DENTITY") {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        let boot = RequestId::new(fields.next().ok_or(ErrorCode::UnknownOutcome)?)?;
        let broker = RequestId::new(fields.next().ok_or(ErrorCode::UnknownOutcome)?)?;
        if fields.next().is_some() {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        Ok((boot, broker))
    }

    pub fn accepted_control(
        &self,
        binding: &SessionBinding,
        sequence: u64,
        actor: &RequestId,
        receipt: &w::Receipt,
        absolute_monotonic_deadline_ms: u64,
        absolute_wall_deadline_ms: u64,
    ) -> Result<()> {
        receipt.validate()?;
        if actor != &binding.actor
            || receipt.original.agent_id != binding.opening.request.agent_id
            || !matches!(&receipt.original.payload, w::Mutation::Heartbeat(h) if h.accepting)
            || !matches!(&receipt.reply.payload, w::MutationReply::Heartbeat(h) if h.cancel_jobs.is_empty())
        {
            return Err(ErrorCode::Forbidden.into());
        }
        plain(
            self.call(&auth_line(
                &binding_line(binding)?,
                sequence,
                &receipt.original.request_id,
                absolute_monotonic_deadline_ms,
                absolute_wall_deadline_ms,
            )?)?,
            "CONTROL",
        )
    }

    pub fn durable_handoff(&self, binding: &SessionBinding, sequence: u64) -> Result<()> {
        self.control("HANDOFF", binding, sequence)
    }

    pub fn revoke(&self, binding: &SessionBinding, sequence: u64) -> Result<()> {
        self.control("REVOKE", binding, sequence)
    }

    fn control(&self, verb: &str, binding: &SessionBinding, sequence: u64) -> Result<()> {
        plain(
            self.call(&format!("{verb} {} {sequence}", binding_line(binding)?))?,
            "CONTROL",
        )
    }
}

impl IndependentBroker for SessionIpc {
    fn allocate(&self, intent: &AuthorizedIntent<'_>) -> Result<SessionIdentifiers> {
        intent.checkpoint()?;
        let job = intent.job();
        if !matches!(&job.request.operation, w::Operation::TerminalOpen { profile_id, .. } | w::Operation::TerminalOpenLive { profile_id, .. } if profile_id.as_str() == "personal-shell")
        {
            return Err(ErrorCode::Forbidden.into());
        }
        let reply = self.call(&format!(
            "ALLOC {} {}",
            intent.actor().as_str(),
            hex(&w::encode(job)?)
        ))?;
        if !reply.files.is_empty() || reply.tag != b'A' {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        let text = format!("A{}", reply.text);
        let mut fields = text.split(' ');
        if fields.next() != Some("ALLOC") {
            return Err(ErrorCode::Unavailable.into());
        }
        let session_id = RequestId::new(fields.next().ok_or(ErrorCode::UnknownOutcome)?)?;
        let generation = RequestId::new(fields.next().ok_or(ErrorCode::UnknownOutcome)?)?;
        if fields.next().is_some() || session_id == generation {
            return Err(ErrorCode::UnknownOutcome.into());
        }
        Ok(SessionIdentifiers {
            session_id,
            scope: ScopeIdentity {
                agent_id: job.request.agent_id.clone(),
                job_id: job.request.job_id.clone(),
                lease_id: job.lease.lease_id.clone(),
                fencing_token: job.lease.fencing_token,
                generation,
            },
        })
    }

    fn prepare<'a>(
        &'a self,
        binding: &'a SessionBinding,
        spec: &'a Spec,
    ) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            let l = spec.limits();
            match (spec.profile(), &binding.opening.request.operation) {
                (
                    Profile::Terminal { id, rows, cols },
                    w::Operation::TerminalOpen {
                        profile_id,
                        rows: r,
                        cols: c,
                        ttl_ms,
                    },
                ) if id.as_str() == "personal-shell"
                    && id == profile_id
                    && rows == r
                    && cols == c
                    && l.runtime_ms == *ttl_ms => {}
                (
                    Profile::Terminal { id, rows, cols },
                    w::Operation::TerminalOpenLive {
                        profile_id,
                        rows: r,
                        cols: c,
                    },
                ) if id.as_str() == "personal-shell"
                    && id == profile_id
                    && rows == r
                    && cols == c
                    && binding
                        .lifetime
                        .limit(
                            binding
                                .opening
                                .request
                                .deadline
                                .min(binding.opening.lease.expires_at),
                        )
                        .checked_sub(binding.issued_wall_ms)
                        == Some(l.runtime_ms) => {}
                _ => return Err(ErrorCode::Forbidden.into()),
            }
            observation(
                self.call(&format!(
                    "BIND {} {} {} {}",
                    binding_line(binding)?,
                    l.memory_bytes,
                    l.tasks,
                    l.cpu_millis_per_second
                ))?,
                binding,
                WatchdogState::Prepared,
                "PREPARED",
            )
        })
    }

    fn arm<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            observation(
                self.call(&format!("ARM {}", binding_line(binding)?))?,
                binding,
                WatchdogState::Armed,
                "ARMED",
            )
        })
    }

    fn observe<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, WatchdogObservation> {
        Box::pin(async move {
            let reply = self.call(&format!("OBSERVE {}", binding_line(binding)?))?;
            let (state, word) = match reply.tag {
                b'P' => (WatchdogState::Prepared, "PREPARED"),
                b'A' => (WatchdogState::Armed, "ARMED"),
                b'R' => (WatchdogState::Running, "RUNNING"),
                _ => return Err(ErrorCode::UnknownOutcome.into()),
            };
            observation(reply, binding, state, word)
        })
    }

    fn start<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, OwnedIo> {
        Box::pin(async move {
            let reply = self.call(&format!("START {}", binding_line(binding)?))?;
            if reply.tag != b'T' || reply.text != "ERMINAL" || reply.files.len() != 1 {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            let master = reply
                .files
                .into_iter()
                .next()
                .ok_or(ErrorCode::UnknownOutcome)?;
            if !rustix::termios::isatty(&master) {
                return Err(ErrorCode::UnknownOutcome.into());
            }
            Ok(OwnedIo::Terminal { master })
        })
    }

    fn stop<'a>(&'a self, binding: &'a SessionBinding) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async move {
            stop_proof(
                self.call(&format!("STOP {}", binding_line(binding)?))?,
                binding,
            )
        })
    }

    fn recover_stop<'a>(
        &'a self,
        binding: &'a SessionBinding,
    ) -> BoxFuture<'a, SessionStopEvidence> {
        Box::pin(async move {
            stop_proof(
                self.call(&format!("RECOVER {}", binding_line(binding)?))?,
                binding,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn absolute_auth_serialization() {
        let receipt = llmd_protocol::RequestId::new("receipt").unwrap();
        let binding = "a s g boot broker p 1 2 3 4 ff";
        let line = super::auth_line(binding, 9, &receipt, 50_000, 60_000).unwrap();
        assert_eq!(line.split(' ').count(), 16);
        assert_eq!(line, format!("AUTH {binding} 9 receipt 50000 60000"));
        assert!(super::auth_line(binding, 9, &receipt, 1, 60_000).is_err());
        assert!(super::auth_line(binding, 9, &receipt, 50_000, u64::MAX).is_err());
    }

    #[test]
    fn independent_journal_fixture() {
        let status = std::process::Command::new("python3")
            .args([
                "-B",
                "-m",
                "unittest",
                "test_session_broker",
                "test_session_systemd",
            ])
            .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("personal"))
            .status()
            .unwrap();
        assert!(status.success());
    }
}
