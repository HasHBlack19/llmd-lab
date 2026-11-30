use llmd_agent::{Clock, ExecutionContext};
use llmd_files::{Hash, Input, Limits, Output, Precondition, Root};
use llmd_protocol::{AgentId, ErrorCode as E, JobId, Operation, Request, RequestId, VERSION};
use llmd_security::{Cancellation, Control};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Permissions},
    io::{self, Cursor, Read, Write},
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
};
use tempfile::TempDir;

struct TestClock;
impl Clock for TestClock {
    fn now(&self) -> u64 {
        1
    }
}
struct Context {
    request: Request,
    clock: TestClock,
    control: Control,
    cancel: Cancellation,
}
impl Context {
    fn new() -> Self {
        Self {
            request: Request {
                protocol_version: VERSION,
                request_id: RequestId::new("request").unwrap(),
                job_id: JobId::new("job").unwrap(),
                agent_id: AgentId::new("agent").unwrap(),
                deadline: 100,
                operation: Operation::Ping,
            },
            clock: TestClock,
            control: Control::enabled_for_offline(),
            cancel: Cancellation::default(),
        }
    }
    fn get(&self) -> ExecutionContext<'_> {
        ExecutionContext::for_offline_fixture(
            &self.request,
            &self.clock,
            &self.control,
            &self.cancel,
        )
    }
}
fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn mode(path: &Path, m: u32) {
    fs::set_permissions(path, Permissions::from_mode(m)).unwrap();
}
fn private_dir() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    mode(d.path(), 0o700);
    d
}
fn put(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    mode(path, 0o600);
}
fn limits() -> Limits {
    Limits {
        file_bytes: 65536,
        root_bytes: 262144,
        entries: 32,
    }
}
fn root(d: &TempDir, limits: Limits) -> Root {
    Root::new(File::open(d.path()).unwrap(), limits).unwrap()
}
fn write(
    root: &Root,
    ctx: &Context,
    name: &str,
    data: &[u8],
    pre: Precondition,
) -> Result<Output, llmd_protocol::ProtocolError> {
    root.run(
        &ctx.get(),
        Input::Write {
            path: name.into(),
            data: data.to_vec(),
            checksum: hash(data),
            precondition: pre,
        },
    )
}
fn meta(root: &Root, ctx: &Context, name: &str) -> Result<Output, llmd_protocol::ProtocolError> {
    root.run(&ctx.get(), Input::Metadata { path: name.into() })
}
fn clean(d: &TempDir) {
    assert!(fs::read_dir(d.path()).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".llmd-stage-")
    }));
}

#[test]
fn nested_list_search_and_chunked_read() {
    let d = private_dir();
    let dir = d.path().join("sub");
    fs::create_dir(&dir).unwrap();
    mode(&dir, 0o700);
    let r = root(&d, limits());
    let c = Context::new();
    let bytes = b"abcdef\0\xff";
    let result = write(&r, &c, "sub/test.bin", bytes, Precondition::Absent).unwrap();
    let Output::Artifact(a) = result else {
        panic!("artifact expected")
    };
    assert_eq!(a.sha256, hash(bytes));
    assert_eq!(a.size, bytes.len() as u64);
    let Output::Entries(list) = r
        .run(
            &c.get(),
            Input::List {
                directory: "sub".into(),
                limit: 1,
            },
        )
        .unwrap()
    else {
        panic!("entries expected")
    };
    assert_eq!(list[0].path, "sub/test.bin");
    let Output::Entries(found) = r
        .run(
            &c.get(),
            Input::Search {
                needle: "test".into(),
                limit: 1,
            },
        )
        .unwrap()
    else {
        panic!("entries expected")
    };
    assert_eq!(found, list);
    let Output::Read {
        artifact,
        offset,
        data,
    } = r
        .run(
            &c.get(),
            Input::Read {
                path: "sub/test.bin".into(),
                offset: 5,
                length: 16,
                expected: Some(a.sha256),
            },
        )
        .unwrap()
    else {
        panic!("read expected")
    };
    assert_eq!(artifact, a);
    assert_eq!(offset, 5);
    assert_eq!(data, bytes[5..]);
    let mut streamed = Vec::new();
    assert_eq!(
        r.read_into(&c.get(), "sub/test.bin", Some(a.sha256), &mut streamed)
            .unwrap(),
        a
    );
    assert_eq!(streamed, bytes);
}

#[test]
fn rejects_traversal_absolute_and_reserved_names() {
    let d = private_dir();
    let r = root(&d, limits());
    let c = Context::new();
    for name in [
        "../escape",
        "/absolute",
        "sub/../../x",
        "a//b",
        "a/./b",
        "a\\b",
        ".llmd-stage-1",
        "",
    ] {
        assert_eq!(
            write(&r, &c, name, b"x", Precondition::Absent)
                .unwrap_err()
                .code,
            E::InvalidRequest
        );
    }
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn symlinks_and_hardlinks_fail_closed() {
    let d = private_dir();
    let outside = private_dir();
    let secret = outside.path().join("sentinel");
    put(&secret, b"outside");
    let r = root(&d, limits());
    let c = Context::new();
    symlink(&secret, d.path().join("link")).unwrap();
    assert!(meta(&r, &c, "link").is_err());
    fs::remove_file(d.path().join("link")).unwrap();
    symlink(outside.path(), d.path().join("jump")).unwrap();
    assert!(write(
        &r,
        &c,
        "jump/sentinel",
        b"changed",
        Precondition::Match(hash(b"outside"))
    )
    .is_err());
    fs::remove_file(d.path().join("jump")).unwrap();
    fs::hard_link(&secret, d.path().join("hard")).unwrap();
    assert_eq!(meta(&r, &c, "hard").unwrap_err().code, E::Forbidden);
    assert_eq!(fs::read(&secret).unwrap(), b"outside");
}

#[test]
fn atomic_create_and_hash_precondition() {
    let d = private_dir();
    let r = root(&d, limits());
    let c = Context::new();
    write(&r, &c, "file", b"first", Precondition::Absent).unwrap();
    assert_eq!(
        write(&r, &c, "file", b"second", Precondition::Absent)
            .unwrap_err()
            .code,
        E::Conflict
    );
    assert_eq!(
        write(
            &r,
            &c,
            "file",
            b"second",
            Precondition::Match(hash(b"wrong"))
        )
        .unwrap_err()
        .code,
        E::Conflict
    );
    assert_eq!(fs::read(d.path().join("file")).unwrap(), b"first");
    write(
        &r,
        &c,
        "file",
        b"second",
        Precondition::Match(hash(b"first")),
    )
    .unwrap();
    assert_eq!(fs::read(d.path().join("file")).unwrap(), b"second");
    clean(&d);
}

struct HookReader<F> {
    hook: Option<F>,
    data: Cursor<Vec<u8>>,
}
impl<F: FnOnce()> Read for HookReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(hook) = self.hook.take() {
            hook();
        }
        self.data.read(buf)
    }
}
fn reader<F: FnOnce()>(hook: F) -> HookReader<F> {
    HookReader {
        hook: Some(hook),
        data: Cursor::new(b"new".to_vec()),
    }
}

#[test]
fn overwrite_rechecks_after_staging_and_rejects_symlink_replacement() {
    let d = private_dir();
    let outside = private_dir();
    let sentinel = outside.path().join("sentinel");
    put(&sentinel, b"outside");
    let target = d.path().join("file");
    put(&target, b"old");
    let r = root(&d, limits());
    let c = Context::new();
    let mut changing = reader(|| put(&target, b"other"));
    assert_eq!(
        r.write_from(
            &c.get(),
            "file",
            3,
            hash(b"new"),
            Precondition::Match(hash(b"old")),
            &mut changing
        )
        .unwrap_err()
        .code,
        E::Conflict
    );
    assert_eq!(fs::read(&target).unwrap(), b"other");
    let mut replacing = reader(|| {
        fs::remove_file(&target).unwrap();
        symlink(&sentinel, &target).unwrap();
    });
    assert!(r
        .write_from(
            &c.get(),
            "file",
            3,
            hash(b"new"),
            Precondition::Match(hash(b"other")),
            &mut replacing
        )
        .is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"outside");
    clean(&d);
}

#[test]
fn create_race_never_replaces_existing_destination() {
    let d = private_dir();
    let r = root(&d, limits());
    let c = Context::new();
    let mut source = reader(|| put(&d.path().join("file"), b"racer"));
    assert_eq!(
        r.write_from(
            &c.get(),
            "file",
            3,
            hash(b"new"),
            Precondition::Absent,
            &mut source
        )
        .unwrap_err()
        .code,
        E::Conflict
    );
    assert_eq!(fs::read(d.path().join("file")).unwrap(), b"racer");
    clean(&d);
}

struct BrokenReader(bool);
impl Read for BrokenReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0 {
            return Err(io::Error::other("injected failure"));
        }
        self.0 = true;
        buf[0] = 1;
        Ok(1)
    }
}

#[test]
fn partial_stream_checksum_length_and_cancellation_leave_old_file() {
    let d = private_dir();
    let r = root(&d, limits());
    let c = Context::new();
    write(&r, &c, "file", b"old", Precondition::Absent).unwrap();
    let pre = Precondition::Match(hash(b"old"));
    assert!(r
        .write_from(
            &c.get(),
            "file",
            3,
            hash(b"new"),
            pre,
            &mut BrokenReader(false)
        )
        .is_err());
    assert!(r
        .write_from(&c.get(), "file", 3, hash(b"new"), pre, &mut &b"n"[..])
        .is_err());
    assert!(r
        .write_from(
            &c.get(),
            "file",
            3,
            hash(b"new"),
            pre,
            &mut &b"new-extra"[..]
        )
        .is_err());
    assert_eq!(
        r.write_from(&c.get(), "file", 3, hash(b"bad"), pre, &mut &b"new"[..])
            .unwrap_err()
            .code,
        E::Conflict
    );
    let mut source = reader(|| c.cancel.request());
    assert_eq!(
        r.write_from(&c.get(), "file", 3, hash(b"new"), pre, &mut source)
            .unwrap_err()
            .code,
        E::Cancelled
    );
    assert_eq!(fs::read(d.path().join("file")).unwrap(), b"old");
    clean(&d);
}

struct ChangingSink<'a>(&'a Path);
impl Write for ChangingSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        fs::write(self.0, b"modified")?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn detects_mutation_during_stream_and_read_checksum_mismatch() {
    let d = private_dir();
    let path = d.path().join("file");
    put(&path, b"old");
    let r = root(&d, limits());
    let c = Context::new();
    assert_eq!(
        r.read_into(&c.get(), "file", None, &mut ChangingSink(&path))
            .unwrap_err()
            .code,
        E::Conflict
    );
    let mut sink = Vec::new();
    assert_eq!(
        r.read_into(&c.get(), "file", Some(hash(b"old")), &mut sink)
            .unwrap_err()
            .code,
        E::Conflict
    );
}

#[test]
fn stream_large_binary_and_enforce_quotas_and_listing_limit() {
    let d = private_dir();
    let r = root(
        &d,
        Limits {
            file_bytes: 32768,
            root_bytes: 32770,
            entries: 5,
        },
    );
    let c = Context::new();
    let data = vec![0xFF; 32768];
    assert_eq!(
        write(&r, &c, "big", &data, Precondition::Absent)
            .unwrap_err()
            .code,
        E::QuotaExceeded
    );
    r.write_from(
        &c.get(),
        "big",
        data.len() as u64,
        hash(&data),
        Precondition::Absent,
        &mut data.as_slice(),
    )
    .unwrap();
    let mut sink = Vec::new();
    r.read_into(&c.get(), "big", Some(hash(&data)), &mut sink)
        .unwrap();
    assert_eq!(sink, data);
    assert_eq!(
        write(&r, &c, "overflow", b"123", Precondition::Absent)
            .unwrap_err()
            .code,
        E::QuotaExceeded
    );
    write(&r, &c, "small", b"12", Precondition::Absent).unwrap();
    assert_eq!(
        r.run(
            &c.get(),
            Input::List {
                directory: "".into(),
                limit: 1
            }
        )
        .unwrap_err()
        .code,
        E::QuotaExceeded
    );
    assert_eq!(
        r.run(
            &c.get(),
            Input::Search {
                needle: "l".into(),
                limit: 129
            }
        )
        .unwrap_err()
        .code,
        E::QuotaExceeded
    );
    put(&d.path().join("oversized"), &vec![0; 32769]);
    assert_eq!(
        meta(&r, &c, "oversized").unwrap_err().code,
        E::QuotaExceeded
    );
}

#[test]
fn exclusive_root_private_permissions_and_stale_stage() {
    let d = private_dir();
    let r = root(&d, limits());
    assert!(Root::new(File::open(d.path()).unwrap(), limits()).is_err());
    put(&d.path().join(".llmd-stage-stale"), b"incomplete");
    let c = Context::new();
    assert_eq!(
        write(&r, &c, "file", b"x", Precondition::Absent)
            .unwrap_err()
            .code,
        E::Forbidden
    );
    drop(r);
    mode(d.path(), 0o755);
    assert!(Root::new(File::open(d.path()).unwrap(), limits()).is_err());
}

#[test]
fn disabled_context_denies_side_effects() {
    let d = private_dir();
    let r = root(&d, limits());
    let c = Context::new();
    c.control.disable();
    assert_eq!(
        write(&r, &c, "file", b"x", Precondition::Absent)
            .unwrap_err()
            .code,
        E::Forbidden
    );
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0);
}

#[test]
fn parent_replacement_is_detected_before_publication() {
    let d = private_dir();
    let dir = d.path().join("sub");
    fs::create_dir(&dir).unwrap();
    mode(&dir, 0o700);
    let r = root(&d, limits());
    let c = Context::new();
    let moved = d.path().join("moved");
    let mut source = reader(|| {
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir(&dir).unwrap();
        mode(&dir, 0o700);
    });
    assert_eq!(
        r.write_from(
            &c.get(),
            "sub/file",
            3,
            hash(b"new"),
            Precondition::Absent,
            &mut source
        )
        .unwrap_err()
        .code,
        E::Conflict
    );
    assert!(!dir.join("file").exists());
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);
}

#[test]
fn rename_failure_preserves_original_and_orphan_blocks_future_work() {
    let d = private_dir();
    let target = d.path().join("file");
    put(&target, b"old");
    let r = root(&d, limits());
    let c = Context::new();
    let mut source = reader(|| mode(d.path(), 0o500));
    let result = r.write_from(
        &c.get(),
        "file",
        3,
        hash(b"new"),
        Precondition::Match(hash(b"old")),
        &mut source,
    );
    mode(d.path(), 0o700);
    assert_eq!(result.unwrap_err().code, E::Forbidden);
    assert_eq!(fs::read(&target).unwrap(), b"old");
    assert_eq!(meta(&r, &c, "file").unwrap_err().code, E::Forbidden);
}

#[test]
fn competing_operation_does_not_wait_for_active_writer() {
    let d = private_dir();
    let r = root(&d, limits());
    let c = Context::new();
    let mut source = reader(|| {
        assert_eq!(
            write(&r, &c, "other", b"x", Precondition::Absent)
                .unwrap_err()
                .code,
            E::Conflict
        );
    });
    r.write_from(
        &c.get(),
        "file",
        3,
        hash(b"new"),
        Precondition::Absent,
        &mut source,
    )
    .unwrap();
    assert!(!d.path().join("other").exists());
}
