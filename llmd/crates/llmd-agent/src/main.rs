use llmd_agent::{Agent, AuditEvent, AuditSink, Clock, Config};
use llmd_protocol::{
    decode, encode, AgentId, JobId, Operation, OperationResult, Outcome, Request, RequestId,
    Result, Timestamp, VERSION,
};
use llmd_security::{Cancellation, Control, OfflineOnly};

struct SmokeClock;

impl Clock for SmokeClock {
    fn now(&self) -> Timestamp {
        100
    }
}

struct StderrAudit;

impl AuditSink for StderrAudit {
    fn record(&self, event: &AuditEvent) -> Result<()> {
        // Synthetic metadata only. Production logging is a separate gate.
        eprintln!(
            "audit operation={:?} phase={:?}",
            event.operation, event.phase
        );
        Ok(())
    }
}

fn smoke() -> Result<()> {
    let id = AgentId::new("offline-smoke")?;
    let mut agent = Agent::new(
        Config::offline_demo(id.clone()),
        SmokeClock,
        OfflineOnly,
        StderrAudit,
        Control::enabled_for_offline(),
    )?;
    let pairs = [
        (Operation::Ping, OperationResult::Pong),
        (
            Operation::Echo {
                text: "fixture".into(),
            },
            OperationResult::Echo {
                text: "fixture".into(),
            },
        ),
        (
            Operation::SystemStatus,
            OperationResult::SystemStatus {
                accepting: true,
                active_job_limit: 1,
            },
        ),
    ];
    for (index, (operation, expected)) in pairs.into_iter().enumerate() {
        let req = Request {
            protocol_version: VERSION,
            request_id: RequestId::new(format!("req-{index}"))?,
            job_id: JobId::new(format!("job-{index}"))?,
            agent_id: id.clone(),
            deadline: 200,
            operation,
        };
        let decoded: Request = decode(&encode(&req)?)?;
        let response = agent.dispatch_offline(&decoded, &Cancellation::default());
        let response: llmd_protocol::Response = decode(&encode(&response)?)?;
        if response.outcome != Outcome::Success(expected) {
            return Err(llmd_protocol::ErrorCode::Internal.into());
        }
    }
    agent.control().disable();
    println!("offline smoke: ping, echo, system.status PASS");
    Ok(())
}

fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--offline-smoke"))
        || args.next().is_some()
    {
        eprintln!("Usage: llmd-agent --offline-smoke");
        return std::process::ExitCode::from(2);
    }
    match smoke() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("offline smoke failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
