//! Optional Linux cgroup v2 capability adapter. No path lookup, shell,
//! service changes, delegation setup, or ambient process launching.
//! Only a trusted, separately reviewed provider may construct capabilities.
use crate::{Backend, Limits, Observation, Owner, Scope, Spec};
use llmd_protocol::{ErrorCode, Result};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    time::Duration,
};

/// The provider must bind all files to the SAME freshly allocated exclusive
/// cgroup v2 (never an ancestor/shared scope). Open FDs prevent pathname/PID
/// reuse but do NOT by themselves attest the provider or kernel semantics.
pub struct Files {
    pub events: File,
    pub kill: File,
    pub pids_max: File,
    pub memory_max: File,
    pub memory_swap_max: File,
    pub cpu_max: File,
}

/// Trusted capability: atomic placement before execution, dedicated unprivileged
/// identity, no access to cgroup migration controls, independently enforced
/// monotonic watchdog, and exclusive external insertion. No fork-then-move.
/// Implementations must clear inherited environment/FDs except approved I/O,
/// and prevent all escape/migration including via other privileged services.
/// Not implemented by D06: D00 must review and supply this capability.
pub trait Launcher: Send {
    fn launch_once(&mut self, budget: Duration) -> Result<()>;
    /// Seal all external insertion, even after a failed/ambiguous launch.
    /// Does not prevent internal forks by existing descendants.
    fn seal(&mut self) -> Result<()>;
    /// True only when the original child is reaped or definitely never started.
    fn root_reaped(&mut self) -> Result<bool>;
    /// Release scope after sealed-empty proof; retryable on failure.
    fn release(&mut self) -> Result<()>;
}

pub trait Provider: Send + Sync {
    type Launcher: Launcher;

    /// No process has started when this returns. Must enforce resource limits,
    /// identity, watchdog readiness and scope exclusivity before returning.
    /// If prepare or limit readback fails, dropping unused capability must
    /// release resources without starting any process.
    fn prepare(&self, owner: &Owner, spec: &Spec) -> Result<(Files, Self::Launcher)>;
}

pub struct LinuxBackend<P>(pub P);

pub struct LinuxScope<L> {
    files: Files,
    launcher: L,
    attempted: bool,
    sealed: bool,
}

fn read_bounded(file: &mut File) -> Result<String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::Unavailable)?;
    let mut data = String::new();
    file.take(4097)
        .read_to_string(&mut data)
        .map_err(|_| ErrorCode::Unavailable)?;
    if data.len() > 4096 {
        return Err(ErrorCode::Unavailable.into());
    }
    Ok(data)
}

fn finite(text: &str) -> Result<u64> {
    text.trim()
        .parse()
        .map_err(|_| ErrorCode::Unavailable.into())
}

fn cpu_within(text: &str, allowed: u32) -> bool {
    let mut parts = text.split_whitespace();
    let quota = parts.next().and_then(|x| x.parse::<u64>().ok());
    let period = parts.next().and_then(|x| x.parse::<u64>().ok());
    matches!((quota, period), (Some(q), Some(p))
        if q > 0 && p > 0 && u128::from(q) * 1000 <= u128::from(p) * u128::from(allowed))
        && parts.next().is_none()
}

fn verify_limits(files: &mut Files, limits: Limits) -> Result<()> {
    let pids = finite(&read_bounded(&mut files.pids_max)?)?;
    let memory = finite(&read_bounded(&mut files.memory_max)?)?;
    let swap = finite(&read_bounded(&mut files.memory_swap_max)?)?;
    let cpu = read_bounded(&mut files.cpu_max)?;
    if pids == 0
        || pids > u64::from(limits.tasks)
        || memory == 0
        || memory > limits.memory_bytes
        || swap != 0
        || !cpu_within(&cpu, limits.cpu_millis_per_second)
    {
        return Err(ErrorCode::Unavailable.into());
    }
    Ok(())
}

/// Strict populated parsing: missing, duplicate or invalid value is unknown.
/// Additional well-formed numeric keys are permitted for kernel evolution.
fn populated(text: &str) -> Result<bool> {
    let mut result = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let key = fields.next().ok_or(ErrorCode::Unavailable)?;
        let value = fields.next().ok_or(ErrorCode::Unavailable)?;
        if fields.next().is_some() || value.parse::<u64>().is_err() {
            return Err(ErrorCode::Unavailable.into());
        }
        if key == "populated" {
            if result.is_some() {
                return Err(ErrorCode::Unavailable.into());
            }
            result = Some(match value {
                "0" => false,
                "1" => true,
                _ => return Err(ErrorCode::Unavailable.into()),
            });
        }
    }
    result.ok_or_else(|| ErrorCode::Unavailable.into())
}

impl<P: Provider> Backend for LinuxBackend<P> {
    type Scope = LinuxScope<P::Launcher>;

    fn prepare(&self, owner: &Owner, spec: &Spec) -> Result<Self::Scope> {
        let (mut files, launcher) = self.0.prepare(owner, spec)?;
        verify_limits(&mut files, spec.limits())?;
        if populated(&read_bounded(&mut files.events)?)? {
            return Err(ErrorCode::Unavailable.into());
        }
        Ok(LinuxScope {
            files,
            launcher,
            attempted: false,
            sealed: false,
        })
    }
}

impl<L: Launcher> Scope for LinuxScope<L> {
    fn launch(&mut self, budget: Duration) -> Result<()> {
        if self.attempted || self.sealed || budget.is_zero() {
            return Err(ErrorCode::Conflict.into());
        }
        self.attempted = true;
        let launched = self.launcher.launch_once(budget);
        let sealed = self.launcher.seal();
        self.sealed = sealed.is_ok();
        launched.and(sealed)
    }

    fn observe(&mut self) -> Result<Observation> {
        if populated(&read_bounded(&mut self.files.events)?)? {
            return Ok(Observation::Populated);
        }
        if self.sealed && self.launcher.root_reaped()? {
            Ok(Observation::EmptySealed)
        } else {
            Ok(Observation::Unknown)
        }
    }

    fn kill(&mut self) -> Result<()> {
        if !self.sealed {
            self.launcher.seal()?;
            self.sealed = true;
        }
        self.files
            .kill
            .seek(SeekFrom::Start(0))
            .map_err(|_| ErrorCode::Unavailable)?;
        self.files
            .kill
            .write_all(b"1")
            .map_err(|_| ErrorCode::Unavailable.into())
    }

    fn cleanup(&mut self) -> Result<()> {
        self.launcher.release()
    }
}

/// v0.2 provisioner capability. The provisioner is a trusted, independently
/// reviewed local authority; this adapter does not create a sandbox or claim
/// that pre-opened descriptors alone prove isolation.
pub trait V2Launcher: Launcher {
    fn take_io(&mut self) -> Result<crate::v2::OwnedIo>;
}

pub trait Provisioner: Send + Sync {
    type Launcher: V2Launcher;

    /// All files must describe the same exclusive scope; no child has run.
    /// In addition to Provider's invariants, bind the complete immutable job,
    /// actor and deadline, enforce disk/filesystem/egress limits and persist
    /// a unique scope generation. Drop before launch must release resources.
    fn prepare_v2(
        &self,
        actor: &llmd_protocol::RequestId,
        job: &llmd_protocol::v2::LeasedJob,
        spec: &crate::v2::Spec,
        deadline: u64,
    ) -> Result<(llmd_protocol::RequestId, Files, Self::Launcher)>;

    /// Must resolve exact durable scope generation and independently verify
    /// sealed empty, root reaped, and cleanup. No pathname or PID inference.
    fn recover_stop_v2(
        &self,
        identity: &llmd_protocol::v2::ScopeIdentity,
    ) -> Result<llmd_protocol::v2::StopState>;
}

/// Concrete cgroup readback and termination adapter for the v0.2 lifecycle.
/// The provisioner must first be supplied and verified; no ambient fallback.
pub struct LinuxRuntime<P>(pub P);

impl<L: V2Launcher> crate::v2::RuntimeScope for LinuxScope<L> {
    fn take_io(&mut self) -> Result<crate::v2::OwnedIo> {
        if !self.attempted || !self.sealed {
            return Err(ErrorCode::Conflict.into());
        }
        self.launcher.take_io()
    }
}

impl<P: Provisioner> crate::v2::Runtime for LinuxRuntime<P> {
    type Scope = LinuxScope<P::Launcher>;

    fn prepare(
        &self,
        actor: &llmd_protocol::RequestId,
        job: &llmd_protocol::v2::LeasedJob,
        spec: &crate::v2::Spec,
        deadline: u64,
    ) -> Result<(llmd_protocol::RequestId, Self::Scope)> {
        let (generation, mut files, launcher) = self.0.prepare_v2(actor, job, spec, deadline)?;
        verify_limits(&mut files, spec.limits())?;
        if populated(&read_bounded(&mut files.events)?)? {
            return Err(ErrorCode::Unavailable.into());
        }
        Ok((
            generation,
            LinuxScope {
                files,
                launcher,
                attempted: false,
                sealed: false,
            },
        ))
    }

    fn recover_stop(
        &self,
        identity: &llmd_protocol::v2::ScopeIdentity,
    ) -> Result<llmd_protocol::v2::StopState> {
        self.0.recover_stop_v2(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_require_unique_binary_populated() {
        assert!(populated("populated 1\nfrozen 0\n").unwrap());
        assert!(!populated("populated 0\n").unwrap());
        for bad in [
            "",
            "frozen 0",
            "populated 2",
            "populated 0\npopulated 0",
            "populated 0 x",
        ] {
            assert!(populated(bad).is_err());
        }
    }

    #[test]
    fn cpu_readback_rejects_unbounded_or_excessive() {
        assert!(cpu_within("50000 100000\n", 500));
        assert!(!cpu_within("50001 100000", 500));
        assert!(!cpu_within("max 100000", 1000));
        assert!(!cpu_within("1 0", 1000));
        assert!(!cpu_within("1 100000 extra", 1000));
    }
}
