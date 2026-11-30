mod site_synthetic;

use llmd_cli::{execute, FixtureApi, Link};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["--site-synthetic", config] = args.as_slice() {
        return match site_synthetic::run(std::path::Path::new(config)) {
            Ok(cancelled) => {
                println!("synthetic receipt verified; cancelled={cancelled}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("synthetic trial refused or uncertain: {:?}", e.code);
                ExitCode::from(4)
            }
        };
    }
    if let ["--session-site-acceptance", root, source, config] = args.as_slice() {
        return match llmd_cli::session_runtime::system::run_site_acceptance(
            std::path::Path::new(root),
            source,
            std::path::Path::new(config),
        ) {
            Ok(n) => {
                println!("bounded Site route completed={n}; external physical evidence required");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Site acceptance refused or uncertain: {:?}", e.code);
                ExitCode::from(4)
            }
        };
    }
    if let ["--session-mcp-acceptance", root, source] = args.as_slice() {
        return match llmd_cli::session_runtime::system::run_mcp_acceptance(
            std::path::Path::new(root),
            source,
        ) {
            Ok(n) => {
                println!("bounded MCP route completed={n}; external physical evidence required");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("MCP acceptance refused or uncertain: {:?}", e.code);
                ExitCode::from(4)
            }
        };
    }
    let ["--fixture", fixture, rest @ ..] = args.as_slice() else {
        eprintln!("usage: llmd-cli --session-site-acceptance ROOT REVIEWED_SHA CONFIG | --site-synthetic CONFIG | --session-mcp-acceptance ROOT REVIEWED_SHA | --fixture online|offline|unknown|unauthorized|readonly|stale status|disable|stop JOB_ID --confirm-stop");
        return ExitCode::from(2);
    };
    let (link, auth, mutate, observed_at) = match *fixture {
        "online" => (Link::Online, true, true, 20_000),
        "offline" => (Link::Offline, true, true, 20_000),
        "unknown" => (Link::Unknown, true, true, 20_000),
        "unauthorized" => (Link::Online, false, false, 20_000),
        "readonly" => (Link::Online, true, false, 20_000),
        "stale" => (Link::Online, true, true, 0),
        _ => {
            eprintln!("invalid fixture");
            return ExitCode::from(2);
        }
    };
    let mut api = FixtureApi::new(link, auth, mutate, observed_at);
    let result = execute(&mut api, rest, 20_000);
    println!("SYNTHETIC ONLY: {}", result.message);
    ExitCode::from(result.exit)
}
