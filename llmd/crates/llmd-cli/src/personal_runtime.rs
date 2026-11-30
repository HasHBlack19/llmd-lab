//! Non-effectful acceptance preflight. The marker is attestation, not proof.
//! This module neither connects to the broker nor enables an execution route.
use llmd_protocol::{ErrorCode as E, Result};
use rustix::fs::{self as rf, Mode, OFlags};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
};

const ROOT: &str = "/run/llmd-personal";
const MARKER: &str = "/run/llmd-personal/acceptance-v1";
const SOCKET: &str = "/run/llmd-personal/broker.sock";

fn valid_sha(source: &str) -> bool {
    source.len() == 40
        && source
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn protected(m: &Metadata) -> bool {
    m.uid() == 0 && m.mode() & 0o022 == 0
}

fn marker_matches(bytes: &[u8], source: &str) -> bool {
    valid_sha(source)
        && bytes == format!("llmd-personal-acceptance-v1\nsource_sha={source}\n").as_bytes()
}

/// Explicit local CLI argument only; not a model-provided approval or a
/// comparison against the running binary. The operator must independently
/// verify the exact reviewed source, guest and broker before any activation.
pub fn preflight(source: &str) -> Result<()> {
    if !valid_sha(source) || rustix::process::geteuid().as_raw() == 0 {
        return Err(E::Forbidden.into());
    }
    for path in ["/run", ROOT] {
        let m = fs::symlink_metadata(path).map_err(|_| E::Unavailable)?;
        if !m.is_dir() || !protected(&m) {
            return Err(E::Forbidden.into());
        }
    }
    let fd = rf::open(
        MARKER,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| E::Unavailable)?;
    let file = File::from(fd);
    let m = file.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_file() || !protected(&m) || m.nlink() != 1 {
        return Err(E::Forbidden.into());
    }
    let mut bytes = Vec::new();
    file.take(128)
        .read_to_end(&mut bytes)
        .map_err(|_| E::Unavailable)?;
    if !marker_matches(&bytes, source) {
        return Err(E::Forbidden.into());
    }
    let m = fs::symlink_metadata(SOCKET).map_err(|_| E::Unavailable)?;
    if !m.file_type().is_socket() || m.uid() != 0 || m.mode() & 0o007 != 0 {
        return Err(E::Forbidden.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_exact_source_and_version() {
        let sha = "79033ccb0eb81e6b3a44b0267e71334805ec7d88";
        let marker = format!("llmd-personal-acceptance-v1\nsource_sha={sha}\n");
        assert!(marker_matches(marker.as_bytes(), sha));
        assert!(!marker_matches(marker.as_bytes(), &"a".repeat(40)));
        assert!(!marker_matches(marker.trim_end().as_bytes(), sha));
        assert!(!marker_matches(format!("{marker}\n").as_bytes(), sha));
        assert!(!valid_sha(&"A".repeat(40)));
        assert!(preflight("not-a-sha").is_err());
    }
}

// Separate session acceptance: never consult the finite broker marker.
use serde::Deserialize;
use sha2::{Digest, Sha256};

const SESSION_ROOT: &str = "/run/llmd-session";
const CONFIG: &str = "/run/llmd-session/acceptance-v1.json";
const EVIDENCE: &str = "/run/llmd-session/evidence-v1";
const CA: &str = "/run/llmd-session/acceptance-ca.pem";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionAcceptance {
    pub version: String,
    pub source_sha: String,
    pub client_sha256: String,
    pub evidence_sha256: String,
    pub ca_sha256: String,
    pub boot: String,
    pub broker: String,
    pub guardian: String,
    pub broker_pid: u32,
    pub agent_uid: u32,
    pub agent_gid: u32,
    pub session_uid: u32,
    pub operator_uid: u32,
    pub time_namespace: u64,
    pub port: u16,
    pub expires_at: u64,
}

fn hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn protected_read(path: &str, limit: usize) -> Result<Vec<u8>> {
    let file = File::from(
        rf::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| E::Unavailable)?,
    );
    let m = file.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_file() || !protected(&m) || m.nlink() != 1 || m.len() > limit as u64 {
        return Err(E::Forbidden.into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| E::Unavailable)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(E::Forbidden.into());
    }
    Ok(bytes)
}

fn fields<'a>(status: &'a str, name: &str) -> Result<Vec<&'a str>> {
    let prefix = format!("{name}:");
    let mut matches = status.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = matches.next().ok_or(E::Unavailable)?;
    if matches.next().is_some() {
        return Err(E::Forbidden.into());
    }
    Ok(value.split_whitespace().collect())
}

fn local_identity(status: &str, uid: u32, gid: u32) -> Result<()> {
    let u = uid.to_string();
    let g = gid.to_string();
    if uid == 0
        || gid == 0
        || fields(status, "Uid")? != vec![u.as_str(); 4]
        || fields(status, "Gid")? != vec![g.as_str(); 4]
        || fields(status, "Groups")?.iter().any(|v| *v != g.as_str())
        || fields(status, "NoNewPrivs")? != ["1"]
    {
        return Err(E::Forbidden.into());
    }
    for name in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        let value = fields(status, name)?;
        if value.len() != 1 || value[0].len() != 16 || !value[0].bytes().all(|b| b == b'0') {
            return Err(E::Forbidden.into());
        }
    }
    Ok(())
}

impl SessionAcceptance {
    fn validate(&self, source: &str, now: u64) -> Result<()> {
        if self.version != "llmd-session-acceptance-v1"
            || !valid_sha(source)
            || self.source_sha != source
            || !hex_len(&self.client_sha256, 64)
            || !hex_len(&self.evidence_sha256, 64)
            || !hex_len(&self.ca_sha256, 64)
            || !hex_len(&self.broker, 32)
            || !hex_len(&self.guardian, 32)
            || self.broker_pid <= 1
            || self.agent_uid == 0
            || self.agent_gid == 0
            || self.operator_uid == 0
            || self.session_uid == 0
            || self.agent_uid == self.operator_uid
            || self.agent_uid == self.session_uid
            || self.operator_uid == self.session_uid
            || self.time_namespace == 0
            || self.port < 1024
            || now >= self.expires_at
            || self.expires_at > now.saturating_add(120_000)
        {
            return Err(E::Forbidden.into());
        }
        llmd_protocol::RequestId::new(self.boot.as_str())?;
        Ok(())
    }

    fn read() -> Result<Self> {
        for path in ["/run", SESSION_ROOT] {
            let m = fs::symlink_metadata(path).map_err(|_| E::Unavailable)?;
            if !m.is_dir() || !protected(&m) {
                return Err(E::Forbidden.into());
            }
        }
        let bytes = protected_read(CONFIG, 8192)?;
        let value = llmd_protocol::v2::strict_json(&bytes)?;
        serde_json::from_value(value).map_err(|_| E::Forbidden.into())
    }

    pub(crate) fn current(&self) -> Result<()> {
        use llmd_agent::Clock;
        self.validate(&self.source_sha, crate::fixture_runtime::WallClock.now())?;
        if Self::read()? != *self
            || digest(&protected_read(EVIDENCE, 65536)?) != self.evidence_sha256
            || fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|_| E::Unavailable)?
                .trim()
                != self.boot
            || fs::metadata("/proc/self/ns/time")
                .map_err(|_| E::Unavailable)?
                .ino()
                != self.time_namespace
        {
            return Err(E::Forbidden.into());
        }
        local_identity(
            &fs::read_to_string("/proc/self/status").map_err(|_| E::Unavailable)?,
            self.agent_uid,
            self.agent_gid,
        )?;
        let m =
            fs::symlink_metadata("/run/llmd-session/broker.sock").map_err(|_| E::Unavailable)?;
        if !m.file_type().is_socket()
            || m.uid() != 0
            || m.gid() != self.agent_gid
            || m.mode() & 0o7777 != 0o660
        {
            return Err(E::Forbidden.into());
        }
        Ok(())
    }

    pub(crate) fn load(source: &str) -> Result<Self> {
        use llmd_agent::Clock;
        if !valid_sha(source) {
            return Err(E::Forbidden.into());
        }
        let config = Self::read()?;
        config.validate(source, crate::fixture_runtime::WallClock.now())?;
        config.current()?;
        let mut exe = File::open("/proc/self/exe").map_err(|_| E::Unavailable)?;
        let m = exe.metadata().map_err(|_| E::Unavailable)?;
        if !m.is_file()
            || !protected(&m)
            || m.mode() & 0o6000 != 0
            || m.len() == 0
            || m.len() > 128 * 1024 * 1024
        {
            return Err(E::Forbidden.into());
        }
        let mut sha = Sha256::new();
        let mut chunk = [0_u8; 16384];
        let mut n = 0_u64;
        loop {
            let count = exe.read(&mut chunk).map_err(|_| E::Unavailable)?;
            if count == 0 {
                break;
            }
            n += count as u64;
            if n > m.len() {
                return Err(E::Forbidden.into());
            }
            sha.update(&chunk[..count]);
        }
        drop(exe);
        if n != m.len() || format!("{:x}", sha.finalize()) != config.client_sha256 {
            return Err(E::Forbidden.into());
        }
        let names = fs::read_dir("/proc/self/fd")
            .map_err(|_| E::Unavailable)?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| E::Unavailable)?;
        for name in names {
            let n = name
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(E::Forbidden)?;
            if n > 2
                && fs::symlink_metadata(std::path::Path::new("/proc/self/fd").join(name)).is_ok()
            {
                return Err(E::Forbidden.into());
            }
        }
        Ok(config)
    }

    pub(crate) fn ca(&self) -> Result<Vec<u8>> {
        let bytes = protected_read(CA, 16384)?;
        if digest(&bytes) != self.ca_sha256 {
            return Err(E::Forbidden.into());
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod session_acceptance_tests {
    use super::*;

    #[test]
    fn identity_requires_no_privilege_or_extra_groups() {
        let status = "Uid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\nGroups:\t1002\nNoNewPrivs:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n";
        assert!(local_identity(status, 1001, 1002).is_ok());
        assert!(local_identity(status, 0, 1002).is_err());
        assert!(local_identity(
            &status.replace("Groups:\t1002", "Groups:\t1002 27"),
            1001,
            1002
        )
        .is_err());
        assert!(local_identity(
            &status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            1001,
            1002
        )
        .is_err());
        assert!(local_identity(
            &status.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
            1001,
            1002
        )
        .is_err());
    }

    #[test]
    fn invalid_source_never_enables_real_route() {
        assert!(SessionAcceptance::load("not-a-sha").is_err());
    }
}
