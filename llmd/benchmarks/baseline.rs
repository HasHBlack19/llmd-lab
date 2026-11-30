//! Local single-threaded synthetic baseline. No network, shell, or real jobs.
use llmd_agent::{Agent, AuditEvent, AuditSink, Clock, Config};
use llmd_protocol::*;
use llmd_security::{Cancellation, Control, OfflineOnly};
use std::{hint::black_box, time::Instant};

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        100
    }
}

struct NoopAudit;
impl AuditSink for NoopAudit {
    fn record(&self, _: &AuditEvent) -> Result<()> {
        Ok(())
    }
}

fn rss_kib(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key == field {
            value.split_whitespace().next()?.parse().ok()
        } else {
            None
        }
    })
}

// Linux schedstat first field: cumulative execution time of this thread, ns.
// The benchmark is single-threaded; no assumption about a host tick rate.
fn cpu_ns() -> Option<u64> {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    sorted[(sorted.len() * pct).div_ceil(100) - 1]
}

fn sample(
    agent: &mut Agent<FixedClock, OfflineOnly, NoopAudit>,
    req: &Request,
    cancel: &Cancellation,
) -> (usize, usize) {
    let input = encode(black_box(req)).expect("request encoding");
    let decoded: Request = decode(&input).expect("request decoding");
    let response = agent.dispatch_offline(&decoded, cancel);
    let output = encode(&response).expect("response encoding");
    let decoded: Response = decode(&output).expect("response decoding");
    decoded.validate_for(req).expect("response correlation");
    assert!(matches!(&decoded.outcome, Outcome::Success(_)));
    black_box(decoded);
    (input.len(), output.len())
}

fn show<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "unavailable".into(), |v| v.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let n = args
        .first()
        .map_or(Ok(10_000_usize), |arg| arg.parse::<usize>())
        .expect("sample count must be an integer");
    assert!(
        (100..=100_000).contains(&n),
        "sample count must be 100..=100000"
    );
    assert!(
        args.len() <= 2 && args.get(1).is_none_or(|arg| arg == "--raw"),
        "usage: llmd-baseline-bench [samples] [--raw]"
    );
    let raw = args.get(1).is_some();
    let warmup = 1_000;
    println!(
        "kind=baseline_offline_synthetic arch={} os={} logical_cpus={} release={}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        show(std::thread::available_parallelism().ok().map(|v| v.get())),
        !cfg!(debug_assertions)
    );
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        if let Some(model) = cpuinfo.lines().find(|line| line.starts_with("model name")) {
            println!("cpu={model}");
        }
    }
    if let Ok(version) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        println!("kernel={}", version.trim());
    }
    println!("warmup_per_case={warmup} samples_per_case={n} audit=noop concurrency=1");

    let agent_id = AgentId::new("bench-synthetic").unwrap();
    let mut agent = Agent::new(
        Config::offline_demo(agent_id.clone()),
        FixedClock,
        OfflineOnly,
        NoopAudit,
        Control::enabled_for_offline(),
    )
    .unwrap();
    let cancel = Cancellation::default();
    let cases = [
        ("ping", Operation::Ping),
        (
            "echo_ascii",
            Operation::Echo {
                text: "a".repeat(MAX_ECHO_BYTES),
            },
        ),
        (
            "echo_utf8",
            Operation::Echo {
                text: "é".repeat(MAX_ECHO_BYTES / 2),
            },
        ),
        (
            "echo_escaped",
            Operation::Echo {
                text: "\0".repeat(MAX_ECHO_BYTES),
            },
        ),
    ];
    for (name, operation) in cases {
        let req = Request {
            protocol_version: VERSION,
            request_id: RequestId::new("bench-request").unwrap(),
            agent_id: agent_id.clone(),
            job_id: JobId::new("bench-job").unwrap(),
            deadline: 200,
            operation,
        };
        for _ in 0..warmup {
            black_box(sample(&mut agent, &req, &cancel));
        }
        let mut times = Vec::with_capacity(n);
        let rss_before = rss_kib("VmRSS");
        let cpu_before = cpu_ns();
        let total_start = Instant::now();
        let mut sizes = (0, 0);
        for _ in 0..n {
            let start = Instant::now();
            sizes = sample(&mut agent, &req, &cancel);
            times.push(u64::try_from(start.elapsed().as_nanos()).unwrap());
        }
        let elapsed = total_start.elapsed().as_secs_f64();
        let cpu_after = cpu_ns();
        let rss_after = rss_kib("VmRSS");
        let peak = rss_kib("VmHWM"); // process lifetime, not per-case peak
        let cpu_pct = cpu_before
            .zip(cpu_after)
            .and_then(|(a, b)| b.checked_sub(a))
            .filter(|_| elapsed > 0.0)
            .map(|ns| format!("{:.3}", ns as f64 / 1e9 / elapsed * 100.0));
        if raw {
            for (index, value) in times.iter().enumerate() {
                println!("sample\t{name}\t{index}\t{value}");
            }
        }
        times.sort_unstable();
        println!(
            "case={name} n={n} elapsed_s={elapsed:.6} p50_ns={} p95_ns={} p99_ns={} jobs_per_s={:.3} request_bytes={} response_bytes={} rss_before_kib={} rss_after_kib={} lifetime_peak_rss_kib={} main_thread_cpu_pct={}",
            percentile(&times, 50), percentile(&times, 95), percentile(&times, 99),
            n as f64 / elapsed, sizes.0, sizes.1, show(rss_before), show(rss_after),
            show(peak), show(cpu_pct)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_percentiles() {
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&sorted, 50), 50);
        assert_eq!(percentile(&sorted, 95), 95);
        assert_eq!(percentile(&sorted, 99), 99);
        assert_eq!(percentile(&[10, 20, 30], 95), 30);
    }
}
