//! Local, one-message-per-connection IPC. No executor or remote ingress.
use super::{Ledger, Request, Role, View};
use llmd_protocol::{ErrorCode, RequestId};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::{Duration, Instant},
};

pub const MAX_FRAME: usize = 65_536;
const BUDGET: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Agent,
    Operator,
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "action",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Command {
    Request(Box<Request>),
    Status(RequestId),
    Review(RequestId),
    Decide(Decision),
    Revoke(Revocation),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub id: RequestId,
    pub digest: [u8; 32],
    pub approve: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub id: RequestId,
    pub digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "result",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Reply {
    State(View),
    Review(Box<Request>),
    Rejected,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid local IPC frame")
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "IPC deadline"))
}

fn read_exact(socket: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        match socket.read(bytes) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => bytes = &mut bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_all(socket: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        match socket.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame<T: serde::de::DeserializeOwned>(
    socket: &mut UnixStream,
    deadline: Instant,
) -> io::Result<T> {
    let mut prefix = [0; 4];
    read_exact(socket, &mut prefix, deadline)?;
    let n = u32::from_be_bytes(prefix) as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(invalid());
    }
    let mut bytes = vec![0; n];
    read_exact(socket, &mut bytes, deadline)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

fn write_frame<T: Serialize>(
    socket: &mut UnixStream,
    value: &T,
    deadline: Instant,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(invalid());
    }
    write_all(socket, &(bytes.len() as u32).to_be_bytes(), deadline)?;
    write_all(socket, &bytes, deadline)
}

/// The protected parent chain is provisioned and reviewed by a local operator.
/// Never unlink an existing path, or accept a socket supplied by the agent.
/// Agent directory: operator-owned 02710, dedicated agent group. Operator
/// directory: operator-owned 0700. Each endpoint gets a distinct pathname.
pub fn bind(directory: &Path, endpoint: Endpoint, agent_gid: u32) -> io::Result<UnixListener> {
    let uid = rustix::process::geteuid().as_raw();
    let m = fs::symlink_metadata(directory)?;
    let (dir_mode, sock_mode) = match endpoint {
        Endpoint::Agent => (0o2710, 0o660),
        Endpoint::Operator => (0o700, 0o600),
    };
    if uid == 0
        || !m.is_dir()
        || m.uid() != uid
        || m.mode() & 0o7777 != dir_mode
        || (endpoint == Endpoint::Agent && (agent_gid == 0 || m.gid() != agent_gid))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = directory.join("approval.sock");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(sock_mode))?;
    let m = fs::symlink_metadata(&path)?;
    if m.uid() != uid
        || m.mode() & 0o7777 != sock_mode
        || (endpoint == Endpoint::Agent && m.gid() != agent_gid)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn dispatch(ledger: &Ledger, socket: &UnixStream, endpoint: Endpoint, cmd: Command) -> Reply {
    let result = (|| {
        let peer = ledger.authenticate(socket)?;
        let role = match endpoint {
            Endpoint::Agent => Role::Agent,
            Endpoint::Operator => Role::Operator,
        };
        ledger.role(&peer, role)?;
        match (endpoint, cmd) {
            (Endpoint::Agent, Command::Request(request)) => {
                ledger.request(&peer, *request).map(Reply::State)
            }
            (_, Command::Status(id)) => ledger.query(&peer, &id).map(Reply::State),
            (Endpoint::Operator, Command::Review(id)) => {
                ledger.review(&peer, &id).map(Box::new).map(Reply::Review)
            }
            (Endpoint::Operator, Command::Decide(d)) => ledger
                .decide(&peer, &d.id, d.digest, d.approve)
                .map(Reply::State),
            (Endpoint::Operator, Command::Revoke(r)) => {
                if ledger.review(&peer, &r.id)?.digest()? != r.digest {
                    return Err(ErrorCode::Conflict.into());
                }
                ledger.revoke(&peer, &r.id).map(Reply::State)
            }
            _ => Err(ErrorCode::Forbidden.into()),
        }
    })();
    result.unwrap_or(Reply::Rejected)
}

/// Authenticate before parsing any caller bytes. Exactly one bounded command
/// and one reply per connection; no pipelining or automatic mutation retries.
/// A missing reply does not imply that a durable decision was not committed.
pub fn serve_connection(
    ledger: &Ledger,
    mut socket: UnixStream,
    endpoint: Endpoint,
) -> io::Result<()> {
    socket.set_nonblocking(false)?;
    let deadline = Instant::now() + BUDGET;
    let role = match endpoint {
        Endpoint::Agent => Role::Agent,
        Endpoint::Operator => Role::Operator,
    };
    let allowed = ledger
        .authenticate(&socket)
        .and_then(|p| ledger.role(&p, role))
        .is_ok();
    if !allowed {
        return write_frame(&mut socket, &Reply::Rejected, deadline);
    }
    let reply = match read_frame(&mut socket, deadline) {
        Ok(cmd) => dispatch(ledger, &socket, endpoint, cmd),
        Err(_) => Reply::Rejected,
    };
    write_frame(&mut socket, &reply, deadline)
}

/// Single bounded I/O worker; no per-client threads or unbounded work queue.
/// Operator is checked first. Ledger filesystem stalls remain an OS-level
/// availability limitation, not a grant. No command execution here.
pub fn serve(ledger: &Ledger, agent: &UnixListener, operator: &UnixListener) -> io::Result<()> {
    agent.set_nonblocking(true)?;
    operator.set_nonblocking(true)?;
    loop {
        let mut handled = false;
        for (listener, endpoint) in [(operator, Endpoint::Operator), (agent, Endpoint::Agent)] {
            match listener.accept() {
                Ok((socket, _)) => {
                    handled = true;
                    let _ = serve_connection(ledger, socket, endpoint);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if !handled {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// One-shot local client. A connect failure or missing/malformed reply is
/// unknown for mutation purposes; callers must query, never retry a decision.
pub fn exchange(socket: &mut UnixStream, cmd: &Command) -> io::Result<Reply> {
    let deadline = Instant::now() + BUDGET;
    write_frame(socket, cmd, deadline)?;
    read_frame(socket, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::{Access, Binding, Operation, Peer, Scope, Status};
    use llmd_protocol::{AgentId, JobId, LeaseId};
    use std::fs::File;

    fn fixture() -> (tempfile::TempDir, Ledger, Request) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let actor = RequestId::new("actor").unwrap();
        let device = AgentId::new("device").unwrap();
        let guest = RequestId::new("guest").unwrap();
        let env = RequestId::new("env").unwrap();
        let ledger = Ledger::open(
            File::open(dir.path()).unwrap(),
            Binding {
                agent_uid: if uid == 1 { 2 } else { 1 },
                operator_uid: uid,
                actor: actor.clone(),
                device: device.clone(),
                guest: guest.clone(),
                environment_policy: env.clone(),
            },
            true,
        )
        .unwrap();
        let request = Request {
            id: RequestId::new("ipc").unwrap(),
            scope: Scope {
                actor,
                device,
                guest,
                job: JobId::new("job").unwrap(),
                lease: LeaseId::new("lease").unwrap(),
                fence: 1,
                generation: RequestId::new("generation").unwrap(),
                lease_deadline_ms: super::super::wall_ms().unwrap() + 60_000,
            },
            access: Access::Once,
            operation: Operation::Shell(b"fixture\n\x1b".to_vec()),
            cwd: b"/fixture".to_vec(),
            environment_policy: env,
            duration_ms: 30_000,
        };
        (dir, ledger, request)
    }

    fn call(ledger: &Ledger, endpoint: Endpoint, cmd: &Command) -> Reply {
        let (mut client, server) = UnixStream::pair().unwrap();
        std::thread::scope(|s| {
            let h = s.spawn(move || serve_connection(ledger, server, endpoint));
            let reply = exchange(&mut client, cmd).unwrap();
            h.join().unwrap().unwrap();
            reply
        })
    }

    #[test]
    fn authenticated_operator_and_wrong_endpoint() {
        let (_dir, ledger, request) = fixture();
        let (seed, _) = UnixStream::pair().unwrap();
        // Only seed the ledger with the existing unit-test technique. All
        // subsequent IPC authentication is real SO_PEERCRED, same UID.
        let agent = Peer {
            ledger: &ledger,
            role: Role::Agent,
            _socket: &seed,
        };
        let id = request.id.clone();
        let digest = request.digest().unwrap();
        ledger.request(&agent, request.clone()).unwrap();
        // Wrong UID for the agent endpoint is refused before reading.
        let (mut wrong, server) = UnixStream::pair().unwrap();
        serve_connection(&ledger, server, Endpoint::Agent).unwrap();
        assert!(matches!(
            read_frame::<Reply>(&mut wrong, Instant::now() + BUDGET).unwrap(),
            Reply::Rejected
        ));
        assert!(matches!(
            call(
                &ledger,
                Endpoint::Operator,
                &Command::Request(Box::new(request.clone()))
            ),
            Reply::Rejected
        ));
        match call(&ledger, Endpoint::Operator, &Command::Review(id.clone())) {
            Reply::Review(r) => assert!(*r == request),
            _ => panic!("review denied"),
        }
        let decision = Command::Decide(Decision {
            id: id.clone(),
            digest,
            approve: true,
        });
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &decision),
            Reply::State(v) if v.status == Status::Approved
        ));
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &decision),
            Reply::Rejected
        ));
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &Command::Revoke(Revocation {
                id: id.clone(),
                digest,
            })),
            Reply::State(v) if v.status == Status::Revoked
        ));
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &Command::Status(id)),
            Reply::State(v) if v.status == Status::Revoked
        ));
    }

    #[test]
    fn malformed_and_overlong_frames() {
        let (_dir, ledger, _) = fixture();
        for bytes in [
            vec![0, 0, 0, 0],
            ((MAX_FRAME + 1) as u32).to_be_bytes().to_vec(),
            vec![0, 0, 0, 1, b'{'],
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            std::thread::scope(|s| {
                let h = s.spawn(|| serve_connection(&ledger, server, Endpoint::Operator));
                client.write_all(&bytes).unwrap();
                assert!(matches!(
                    read_frame::<Reply>(&mut client, Instant::now() + BUDGET).unwrap(),
                    Reply::Rejected
                ));
                h.join().unwrap().unwrap();
            });
        }
    }

    #[test]
    fn truncated_disconnect_does_not_decide() {
        let (_dir, ledger, _) = fixture();
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(&[0, 0, 0, 20, b'{']).unwrap();
        drop(client);
        assert!(serve_connection(&ledger, server, Endpoint::Operator).is_err());
    }

    #[test]
    fn lost_decision_reply_is_reconciled_without_retry() {
        let (_dir, ledger, request) = fixture();
        let (seed, _) = UnixStream::pair().unwrap();
        let agent = Peer {
            ledger: &ledger,
            role: Role::Agent,
            _socket: &seed,
        };
        ledger.request(&agent, request.clone()).unwrap();
        let id = request.id.clone();
        let decision = Command::Decide(Decision {
            id: id.clone(),
            digest: request.digest().unwrap(),
            approve: true,
        });
        let (mut client, server) = UnixStream::pair().unwrap();
        write_frame(&mut client, &decision, Instant::now() + BUDGET).unwrap();
        drop(client);
        let _ = serve_connection(&ledger, server, Endpoint::Operator);
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &Command::Status(id)),
            Reply::State(v) if v.status == Status::Approved && !v.attempted
        ));
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &decision),
            Reply::Rejected
        ));
    }

    #[test]
    fn expiry_and_restart_visible_through_ipc() {
        let (dir, ledger, mut request) = fixture();
        let (seed, _) = UnixStream::pair().unwrap();
        let agent = Peer {
            ledger: &ledger,
            role: Role::Agent,
            _socket: &seed,
        };
        request.duration_ms = 1;
        ledger.request(&agent, request.clone()).unwrap();
        let id = request.id.clone();
        assert!(matches!(
            call(
                &ledger,
                Endpoint::Operator,
                &Command::Decide(Decision {
                    id: id.clone(),
                    digest: request.digest().unwrap(),
                    approve: true,
                })
            ),
            Reply::State(v) if v.status == Status::Approved
        ));
        std::thread::sleep(Duration::from_millis(10));
        assert!(matches!(
            call(&ledger, Endpoint::Operator, &Command::Status(id)),
            Reply::State(v) if v.status == Status::Expired
        ));
        request.id = RequestId::new("pending_restart").unwrap();
        request.duration_ms = 30_000;
        ledger.request(&agent, request.clone()).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let binding = Binding {
            agent_uid: if uid == 1 { 2 } else { 1 },
            operator_uid: uid,
            actor: request.scope.actor.clone(),
            device: request.scope.device.clone(),
            guest: request.scope.guest.clone(),
            environment_policy: request.environment_policy.clone(),
        };
        drop(ledger);
        let ledger = Ledger::open(File::open(dir.path()).unwrap(), binding, false).unwrap();
        assert!(matches!(
            call(
                &ledger,
                Endpoint::Operator,
                &Command::Status(request.id.clone())
            ),
            Reply::State(v) if v.status == Status::RestartInvalidated
        ));
        assert!(matches!(
            call(
                &ledger,
                Endpoint::Operator,
                &Command::Decide(Decision {
                    id: request.id.clone(),
                    digest: request.digest().unwrap(),
                    approve: true,
                })
            ),
            Reply::Rejected
        ));
    }
}
