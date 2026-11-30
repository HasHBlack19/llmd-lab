//! Trusted local operator console and ledger service. No root executor.
use llmd_cli::admin::{
    ipc::{self, Command, Decision, Endpoint, Reply, Revocation},
    Binding, Ledger, Operation, Request,
};
use llmd_protocol::{AgentId, RequestId};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
};

fn failure() -> io::Error {
    io::Error::other("denied, invalid, or unknown outcome; query before further action")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn escaped(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| std::ascii::escape_default(*b))
        .map(char::from)
        .collect()
}

fn show(tty: &mut File, r: &Request) -> io::Result<()> {
    writeln!(tty, "WARNING: approval concerns full guest-root rights, including persistence. Revocation is not verified stop. This service has no root executor.")?;
    writeln!(tty, "Exact immutable request (JSON byte arrays):")?;
    writeln!(
        tty,
        "{}",
        serde_json::to_string_pretty(r).map_err(|_| failure())?
    )?;
    match &r.operation {
        Operation::Argv(args) => {
            for (i, arg) in args.iter().enumerate() {
                writeln!(tty, "argv[{i}] = {}", escaped(arg))?;
            }
        }
        Operation::Shell(bytes) => writeln!(tty, "shell = {}", escaped(bytes))?,
    }
    writeln!(tty, "cwd = {}", escaped(&r.cwd))?;
    writeln!(tty, "digest = {}", hex(&r.digest().map_err(|_| failure())?))?;
    tty.flush()
}

fn call(path: &Path, cmd: &Command) -> io::Result<Reply> {
    // Authenticate the server as well as the client; a model-owned socket
    // must never be able to impersonate the approval service.
    let uid = rustix::process::geteuid().as_raw();
    let parent = fs::symlink_metadata(path.parent().ok_or_else(failure)?)?;
    let socket = fs::symlink_metadata(path)?;
    if uid == 0
        || path.file_name().and_then(|s| s.to_str()) != Some("approval.sock")
        || !parent.is_dir()
        || parent.uid() != uid
        || parent.mode() & 0o7777 != 0o700
        || !socket.file_type().is_socket()
        || socket.uid() != uid
        || socket.mode() & 0o7777 != 0o600
    {
        return Err(failure());
    }
    let mut stream = UnixStream::connect(path)?;
    if rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|_| failure())?
        .uid
        .as_raw()
        != uid
    {
        return Err(failure());
    }
    ipc::exchange(&mut stream, cmd)
}

fn review(path: &Path, id: &RequestId) -> io::Result<Request> {
    match call(path, &Command::Review(id.clone()))? {
        Reply::Review(r) if &r.id == id => {
            r.digest().map_err(|_| failure())?;
            Ok(*r)
        }
        _ => Err(failure()),
    }
}

fn console(path: &Path, action: &str, id: RequestId) -> io::Result<()> {
    if action == "status" {
        return match call(path, &Command::Status(id))? {
            Reply::State(v) => {
                println!(
                    "{:?}; attempted={}; NOT stop evidence",
                    v.status, v.attempted
                );
                Ok(())
            }
            _ => Err(failure()),
        };
    }
    // Never accept confirmation from argv, stdin, a pipe, or model/tool input.
    // The operator UID and controlling terminal must be inaccessible to agent.
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    if !tty.is_terminal() {
        return Err(failure());
    }
    let r = review(path, &id)?;
    show(&mut tty, &r)?;
    if action == "review" {
        return Ok(());
    }
    let digest = r.digest().map_err(|_| failure())?;
    let confirmation = format!("{} {}", action.to_ascii_uppercase(), hex(&digest));
    writeln!(tty, "Type exactly: {confirmation}")?;
    tty.flush()?;
    let mut line = String::new();
    BufReader::new((&tty).take(128)).read_line(&mut line)?;
    if line.trim_end_matches(['\r', '\n']) != confirmation || !line.ends_with('\n') {
        return Err(failure());
    }
    let cmd = match action {
        "approve" | "deny" => Command::Decide(Decision {
            id,
            digest,
            approve: action == "approve",
        }),
        "revoke" => Command::Revoke(Revocation { id, digest }),
        _ => return Err(failure()),
    };
    match call(path, &cmd)? {
        Reply::State(v) if v.digest == digest => {
            writeln!(
                tty,
                "{:?}; attempted={}; NOT stop evidence",
                v.status, v.attempted
            )
        }
        _ => Err(failure()),
    }
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [mode @ ("serve" | "initialize"), ledger_dir, agent_dir, operator_dir, agent_uid, agent_gid, actor, device, guest, env] =>
        {
            let uid = rustix::process::geteuid().as_raw();
            let binding = Binding {
                agent_uid: agent_uid.parse().map_err(|_| failure())?,
                operator_uid: uid,
                actor: RequestId::new(*actor).map_err(|_| failure())?,
                device: AgentId::new(*device).map_err(|_| failure())?,
                guest: RequestId::new(*guest).map_err(|_| failure())?,
                environment_policy: RequestId::new(*env).map_err(|_| failure())?,
            };
            let gid = agent_gid.parse().map_err(|_| failure())?;
            let fd = rustix::fs::open(
                *ledger_dir,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(io::Error::from)?;
            let ledger = Ledger::open(File::from(fd), binding, *mode == "initialize")
                .map_err(|_| failure())?;
            if *mode == "initialize" {
                return Ok(());
            }
            let agent = ipc::bind(Path::new(agent_dir), Endpoint::Agent, gid)?;
            let operator = ipc::bind(Path::new(operator_dir), Endpoint::Operator, gid)?;
            ipc::serve(&ledger, &agent, &operator)
        }
        [action @ ("review" | "approve" | "deny" | "revoke" | "status"), socket, id] => console(
            Path::new(socket),
            action,
            RequestId::new(*id).map_err(|_| failure())?,
        ),
        _ => Err(failure()),
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("llmd-operator: denied, invalid or unknown outcome; no automatic retry");
            std::process::ExitCode::FAILURE
        }
    }
}
