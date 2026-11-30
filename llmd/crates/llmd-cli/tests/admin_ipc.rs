use llmd_cli::admin::ipc::{self, Endpoint};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
};

#[test]
fn listener_requires_protected_directory_and_no_existing_path() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ipc::bind(dir.path(), Endpoint::Operator, 0).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let listener = ipc::bind(dir.path(), Endpoint::Operator, 0).unwrap();
    let path = dir.path().join("approval.sock");
    assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert!(ipc::bind(dir.path(), Endpoint::Operator, 0).is_err());
    drop(listener);
    assert!(ipc::bind(dir.path(), Endpoint::Operator, 0).is_err());
}

#[test]
fn real_listener_rejects_wrong_role_before_frame() {
    use llmd_cli::admin::{Binding, Ledger};
    use llmd_protocol::{AgentId, RequestId};
    use std::{fs::File, io::Read, os::unix::net::UnixStream};

    let ledger_dir = tempfile::tempdir().unwrap();
    let socket_dir = tempfile::tempdir().unwrap();
    for d in [&ledger_dir, &socket_dir] {
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let uid = rustix::process::geteuid().as_raw();
    let ledger = Ledger::open(
        File::open(ledger_dir.path()).unwrap(),
        Binding {
            operator_uid: uid,
            agent_uid: if uid == 1 { 2 } else { 1 },
            actor: RequestId::new("actor").unwrap(),
            device: AgentId::new("device").unwrap(),
            guest: RequestId::new("guest").unwrap(),
            environment_policy: RequestId::new("env").unwrap(),
        },
        true,
    )
    .unwrap();
    let listener = ipc::bind(socket_dir.path(), Endpoint::Operator, 0).unwrap();
    let mut client = UnixStream::connect(socket_dir.path().join("approval.sock")).unwrap();
    let (server, _) = listener.accept().unwrap();
    ipc::serve_connection(&ledger, server, Endpoint::Agent).unwrap();
    let mut prefix = [0; 4];
    client.read_exact(&mut prefix).unwrap();
    let n = u32::from_be_bytes(prefix) as usize;
    assert!(n > 0 && n <= ipc::MAX_FRAME);
    let mut bytes = vec![0; n];
    client.read_exact(&mut bytes).unwrap();
    assert!(matches!(
        serde_json::from_slice::<ipc::Reply>(&bytes).unwrap(),
        ipc::Reply::Rejected
    ));
}
