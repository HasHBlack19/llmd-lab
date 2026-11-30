use llmd_cli::{execute, Action, FixtureApi, Link, OperatorApi, Receipt, Status, StopState};
use llmd_protocol::{ErrorCode, JobId, JobState, Result};

#[test]
fn no_new_work_does_not_stop_running_job() {
    let mut api = FixtureApi::new(Link::Online, true, true, 100);
    assert_eq!(execute(&mut api, &["disable"], 100).exit, 0);
    let status = api.status().unwrap();
    assert_eq!(status.accepting, Some(false));
    assert_eq!(status.stop, StopState::Unknown);
    assert_eq!(status.active_job.unwrap().1, JobState::Running);
    assert_eq!(execute(&mut api, &["disable"], 100).exit, 4);
}

#[test]
fn stop_requires_explicit_confirmation_and_target() {
    let mut api = FixtureApi::new(Link::Online, true, true, 100);
    assert_eq!(execute(&mut api, &["stop", "job_demo"], 100).exit, 2);
    assert_eq!(
        execute(&mut api, &["stop", "other", "--confirm-stop"], 100).exit,
        4
    );
    let r = execute(&mut api, &["stop", "job_demo", "--confirm-stop"], 100);
    assert_eq!(r.exit, 0);
    assert!(r.message.contains("NOT verified"));
    let status = api.status().unwrap();
    assert_eq!(status.stop, StopState::Requested);
    assert_eq!(status.active_job.unwrap().1, JobState::Running);
    assert_eq!(
        execute(&mut api, &["stop", "job_demo", "--confirm-stop"], 100).exit,
        4
    );
}

#[test]
fn stale_unknown_offline_and_auth_errors() {
    let mut api = FixtureApi::new(Link::Online, true, true, 100);
    assert_eq!(execute(&mut api, &["disable"], 15_100).exit, 4);
    assert_eq!(execute(&mut api, &["status"], 99).exit, 4);
    assert_eq!(api.status().unwrap().accepting, Some(true));
    for link in [Link::Offline, Link::Unknown] {
        let mut api = FixtureApi::new(link, true, true, 100);
        assert_eq!(execute(&mut api, &["disable"], 100).exit, 4);
        assert_eq!(
            execute(&mut api, &["status"], 100).exit,
            if link == Link::Offline { 0 } else { 4 }
        );
    }
    let mut api = FixtureApi::new(Link::Online, false, false, 100);
    assert_eq!(execute(&mut api, &["status"], 100).exit, 3);
    let mut api = FixtureApi::new(Link::Online, true, false, 100);
    assert_eq!(execute(&mut api, &["disable"], 100).exit, 3);
    assert_eq!(api.status().unwrap().accepting, Some(true));
}

struct BadReceipt {
    status: Status,
    calls: u32,
}

impl OperatorApi for BadReceipt {
    fn status(&self) -> Result<Status> {
        Ok(self.status.clone())
    }

    fn request(&mut self, _: Action) -> Result<Receipt> {
        self.calls += 1;
        Ok(Receipt {
            requested: Action::Stop {
                job_id: JobId::new("secret_demo").unwrap(),
            },
        })
    }
}

#[test]
fn uncorrelated_receipt_is_not_retried_or_echoed() {
    let mut api = BadReceipt {
        status: FixtureApi::new(Link::Online, true, true, 100)
            .status()
            .unwrap(),
        calls: 0,
    };
    let r = execute(&mut api, &["disable"], 100);
    assert_eq!(r.exit, 4);
    assert_eq!(api.calls, 1);
    assert!(!r.message.contains("secret_demo"));
    assert_eq!(execute(&mut api, &["enable"], 100).exit, 2);
    assert_eq!(api.calls, 1);
    let r = execute(
        &mut api,
        &["stop", "secret/credential", "--confirm-stop"],
        100,
    );
    assert_eq!(r.exit, 2);
    assert!(!r.message.contains("credential"));
}

#[test]
fn fixture_server_denies_mutation_directly() {
    let mut api = FixtureApi::new(Link::Online, true, false, 100);
    assert_eq!(
        api.request(Action::Disable).unwrap_err().code,
        ErrorCode::Forbidden
    );
}

#[test]
fn executable_reports_exit_code_without_echoing_input() {
    use std::process::Command;
    let bin = env!("CARGO_BIN_EXE_llmd-cli");
    for (args, expected) in [
        (vec!["--fixture", "online", "status"], 0),
        (vec!["--fixture", "unauthorized", "status"], 3),
        (vec!["--fixture", "stale", "disable"], 4),
        (vec!["--fixture", "secret_demo", "status"], 2),
    ] {
        let output = Command::new(bin).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(expected));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("secret_demo"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret_demo"));
    }
}
