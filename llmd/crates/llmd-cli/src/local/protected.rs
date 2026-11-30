//! Rooted descriptor-based local config/credential reader. Linux only.
use llmd_protocol::{ErrorCode as E, Result};
use rustix::fs::{self, Mode, OFlags};
use std::{
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

const MAX_CONFIG: usize = 65_536;
const MAX_SECRET: usize = 4089;

pub struct ProtectedDir {
    directory: File,
    uid: u32,
}

fn check_dir(directory: &File, uid: u32, private: bool) -> Result<()> {
    let m = directory.metadata().map_err(|_| E::Unavailable)?;
    if !m.is_dir()
        || (m.uid() != 0 && m.uid() != uid)
        || m.mode() & (if private { 0o077 } else { 0o022 }) != 0
    {
        return Err(E::Forbidden.into());
    }
    Ok(())
}

impl ProtectedDir {
    /// Walk absolute paths with held descriptors, no symlink following.
    /// All ancestors must be owned by root or the dedicated UID and cannot be
    /// writable by group/other; final directory must be private.
    pub fn open(path: &Path, uid: u32) -> Result<Self> {
        if uid == 0 || !path.is_absolute() {
            return Err(E::Forbidden.into());
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut directory =
            File::from(fs::open("/", flags, Mode::empty()).map_err(|_| E::Forbidden)?);
        check_dir(&directory, uid, false)?;
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => {
                    directory = File::from(
                        fs::openat(&directory, name, flags, Mode::empty())
                            .map_err(|_| E::Forbidden)?,
                    );
                    check_dir(&directory, uid, false)?;
                }
                _ => return Err(E::Forbidden.into()),
            }
        }
        Self::from_trusted_fd(directory, uid)
    }

    /// For a descriptor inherited from a trusted local bootstrap. Caller
    /// attests ancestor ownership and the dedicated UID. Not a wire handle.
    pub fn from_trusted_fd(directory: File, uid: u32) -> Result<Self> {
        if uid == 0 {
            return Err(E::Forbidden.into());
        }
        check_dir(&directory, uid, true)?;
        Ok(Self { directory, uid })
    }

    fn read(&self, name: &str, max: usize) -> Result<Vec<u8>> {
        if name.is_empty()
            || name.len() > 128
            || matches!(name, "." | "..")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(E::InvalidRequest.into());
        }
        check_dir(&self.directory, self.uid, true)?;
        let fd = fs::openat(
            &self.directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| E::Forbidden)?;
        let file = File::from(fd);
        let m = file.metadata().map_err(|_| E::Unavailable)?;
        if !m.is_file()
            || m.nlink() != 1
            || (m.uid() != self.uid && m.uid() != 0)
            || !matches!(m.mode() & 0o7777, 0o400 | 0o600)
        {
            return Err(E::Forbidden.into());
        }
        if m.len() > max as u64 {
            return Err(E::QuotaExceeded.into());
        }
        let mut bytes = Vec::new();
        file.take(max as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| E::Unavailable)?;
        if bytes.len() > max {
            return Err(E::QuotaExceeded.into());
        }
        Ok(bytes)
    }

    pub fn policy_config(&self, name: &str) -> Result<super::PolicyConfig> {
        super::PolicyConfig::parse(&self.read(name, MAX_CONFIG)?)
    }

    pub fn credential(&self, name: &str) -> Result<Secret> {
        let bytes = self.read(name, MAX_SECRET)?;
        if bytes.is_empty()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(b))
        {
            return Err(E::InvalidRequest.into());
        }
        Ok(Secret(
            String::from_utf8(bytes).map_err(|_| E::InvalidRequest)?,
        ))
    }
}

/// Not Debug, Display, Clone or Serialize. Explicit borrowing only to trusted
/// transport construction; does not confer any local authorization.
pub struct Secret(String);
impl Secret {
    pub fn expose_to_transport(&self) -> &str {
        &self.0
    }
}
