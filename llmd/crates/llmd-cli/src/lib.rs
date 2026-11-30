//! Synthetic operator CLI contract. No IPC, network, shell, or production credentials.
use llmd_protocol::{ErrorCode, JobId, JobState, Result, Timestamp};
use llmd_security::Control;

pub const FRESH_MS: u64 = 15_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Link {
    Online,
    Offline,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopState {
    Unknown,
    Requested,
    VerifiedStopped,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub observed_at: Timestamp,
    pub link: Link,
    pub accepting: Option<bool>,
    pub queued: u32,
    pub active_job: Option<(JobId, JobState)>,
    pub stop: StopState,
    pub stop_job: Option<JobId>,
}

impl Status {
    pub fn fresh(&self, now: Timestamp) -> bool {
        now.checked_sub(self.observed_at)
            .is_some_and(|age| age < FRESH_MS)
    }

    pub fn validate(&self) -> Result<()> {
        if (self.stop == StopState::Unknown) != self.stop_job.is_none()
            || (self.link != Link::Online && self.accepting.is_some())
            || (self.stop == StopState::VerifiedStopped
                && self
                    .active_job
                    .as_ref()
                    .is_some_and(|(id, _)| Some(id) == self.stop_job.as_ref()))
            || self
                .active_job
                .as_ref()
                .is_some_and(|(_, state)| !matches!(state, JobState::Leased | JobState::Running))
        {
            return Err(ErrorCode::InvalidRequest.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Disable,
    Stop { job_id: JobId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub requested: Action,
}

/// Implementations must authorize independently of CLI arguments; receipt is not
/// proof of an applied disable, process termination, or durable delivery.
pub trait OperatorApi {
    fn status(&self) -> Result<Status>;
    fn request(&mut self, action: Action) -> Result<Receipt>;
}

/// Test-only in-process API. Each CLI invocation starts from a fresh fixture.
/// Control is deliberately not linked to a running agent.
pub struct FixtureApi {
    status: Status,
    control: Control,
    authenticated: bool,
    may_mutate: bool,
    now: Timestamp,
}

impl FixtureApi {
    pub fn new(link: Link, authenticated: bool, may_mutate: bool, now: Timestamp) -> Self {
        Self {
            status: Status {
                observed_at: now,
                link,
                accepting: (link == Link::Online).then_some(true),
                queued: 2,
                active_job: Some((
                    JobId::new("job_demo").expect("static ID"),
                    JobState::Running,
                )),
                stop: StopState::Unknown,
                stop_job: None,
            },
            control: Control::enabled_for_offline(),
            authenticated,
            may_mutate,
            now,
        }
    }
}

impl OperatorApi for FixtureApi {
    fn status(&self) -> Result<Status> {
        if !self.authenticated {
            return Err(ErrorCode::Unauthorized.into());
        }
        let mut status = self.status.clone();
        if status.link == Link::Online {
            status.accepting = Some(self.control.accepting());
        }
        Ok(status)
    }

    fn request(&mut self, action: Action) -> Result<Receipt> {
        if !self.authenticated {
            return Err(ErrorCode::Unauthorized.into());
        }
        if !self.may_mutate {
            return Err(ErrorCode::Forbidden.into());
        }
        if self.status.link != Link::Online || !self.status.fresh(self.now) {
            return Err(ErrorCode::Unavailable.into());
        }
        match &action {
            Action::Disable => {
                if !self.control.accepting() {
                    return Err(ErrorCode::Conflict.into());
                }
                self.control.disable();
            }
            Action::Stop { job_id } => {
                if self.status.stop != StopState::Unknown {
                    return Err(ErrorCode::Conflict.into());
                }
                if !self
                    .status
                    .active_job
                    .as_ref()
                    .is_some_and(|(id, state)| id == job_id && *state == JobState::Running)
                {
                    return Err(ErrorCode::InvalidRequest.into());
                }
                self.status.stop = StopState::Requested;
                self.status.stop_job = Some(job_id.clone());
            }
        }
        Ok(Receipt { requested: action })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliResult {
    pub exit: u8,
    pub message: String,
}

fn result(exit: u8, message: impl Into<String>) -> CliResult {
    CliResult {
        exit,
        message: message.into(),
    }
}

fn error(code: ErrorCode) -> CliResult {
    match code {
        ErrorCode::Unauthorized | ErrorCode::Forbidden => result(3, "authorization denied"),
        ErrorCode::InvalidRequest => result(2, "invalid request"),
        ErrorCode::Conflict => result(4, "conflict; reconcile before retry"),
        _ => result(4, "unavailable or unknown outcome; no automatic retry"),
    }
}

/// No raw job output, IDs, credentials or upstream error text is printed.
/// Exit 0 means the status was observed or a request was acknowledged only.
pub fn execute(api: &mut impl OperatorApi, args: &[&str], now: Timestamp) -> CliResult {
    let action = match args {
        ["status"] => None,
        ["disable"] => Some(Action::Disable),
        ["stop", id, "--confirm-stop"] => match JobId::new(*id) {
            Ok(job_id) => Some(Action::Stop { job_id }),
            Err(_) => return result(2, "invalid job ID"),
        },
        _ => return result(2, "usage: status | disable | stop JOB_ID --confirm-stop"),
    };
    let status = match api.status() {
        Ok(s) => s,
        Err(e) => return error(e.code),
    };
    if status.validate().is_err() || !status.fresh(now) {
        return result(
            4,
            "connection=unknown accepting=unknown; stale or invalid status",
        );
    }
    let Some(action) = action else {
        let link = match status.link {
            Link::Online => "online",
            Link::Offline => "offline",
            Link::Unknown => "unknown",
        };
        let accepting = match status.accepting {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let stop = match status.stop {
            StopState::Unknown => "unknown",
            StopState::Requested => "requested",
            StopState::VerifiedStopped => "verified_stopped",
        };
        return result(
            if status.link == Link::Unknown { 4 } else { 0 },
            format!(
                "connection={link} accepting={accepting} last_observed_queued={} last_observed_active_job={} last_observed_stop={stop}; disable is not stop evidence",
                status.queued,
                status.active_job.is_some(),
            ),
        );
    };
    if status.link != Link::Online {
        return result(4, "not online; no request sent");
    }
    match &action {
        Action::Disable if status.accepting != Some(true) => {
            return result(4, "accepting not confirmed; no request sent");
        }
        Action::Stop { job_id }
            if status.stop != StopState::Unknown
                || !status
                    .active_job
                    .as_ref()
                    .is_some_and(|(id, state)| id == job_id && *state == JobState::Running) =>
        {
            return result(4, "stop target not confirmed; no request sent");
        }
        _ => {}
    }
    match api.request(action.clone()) {
        Ok(receipt) if receipt.requested == action => result(
            0,
            match action {
                Action::Disable => "disable requested; active processes NOT verified stopped",
                Action::Stop { .. } => "active stop requested; termination NOT verified",
            },
        ),
        Ok(_) => result(
            4,
            "uncorrelated receipt; unknown outcome; no automatic retry",
        ),
        Err(e) => error(e.code),
    }
}

/// Trusted local v0.2 policy and operator boundary (Linux).
pub mod local;

/// Explicit synthetic runtime composition, never production ingress.
pub mod fixture_runtime;

/// Separate administrative approval fixture; no privileged executor.
pub mod admin;

/// Local, non-effectful personal VM acceptance preflight.
pub mod personal_runtime;

/// Local acceptance integration primitives; no enabled session backend.
pub mod session_runtime;
