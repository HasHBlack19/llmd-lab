//! Explicit local synthetic fixture modes and non-effectful personal preflight.
use llmd_cli::fixture_runtime::{run, Mode};
use std::{path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [mode, source] = args.as_slice() {
        if mode == "--personal-preflight" {
            return match llmd_cli::personal_runtime::preflight(source) {
                Ok(()) => {
                    println!("local attestation present; broker/VM execution NOT_RUN");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("personal preflight refused: {:?}", e.code);
                    ExitCode::from(4)
                }
            };
        }
    }
    if let [mode, root, source] = args.as_slice() {
        if mode == "--session-real-acceptance" {
            return match llmd_cli::session_runtime::system::run_acceptance(Path::new(root), source)
            {
                Ok(n) => {
                    println!(
                        "bounded real route completed={n}; external physical evidence required"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("real acceptance refused or uncertain: {:?}", e.code);
                    ExitCode::from(4)
                }
            };
        }
    }
    let [mode, root, port, ticks] = args.as_slice() else {
        eprintln!(
            "usage: llmd-client --fixture-run|--fixture-recover ROOT PORT TICKS | --personal-preflight REVIEWED_SHA | --session-real-acceptance ROOT REVIEWED_SHA | --session-fixture|--session-fixture-live ROOT PORT TICKS"
        );
        return ExitCode::from(2);
    };
    if matches!(
        mode.as_str(),
        "--session-fixture" | "--session-fixture-live"
    ) {
        let (Ok(port), Ok(ticks)) = (port.parse::<u16>(), ticks.parse::<u16>()) else {
            return ExitCode::from(2);
        };
        let result = if mode == "--session-fixture-live" {
            llmd_cli::session_runtime::fixture::run_live(Path::new(root), port, ticks)
        } else {
            llmd_cli::session_runtime::fixture::run(Path::new(root), port, ticks)
        };
        return match result {
            Ok(n) => {
                println!("synthetic session fixture completed={n}; physical containment NOT_RUN");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("session fixture refused or uncertain: {:?}", e.code);
                ExitCode::from(4)
            }
        };
    }
    let mode = match mode.as_str() {
        "--fixture-run" => Mode::Run,
        "--fixture-recover" => Mode::Recover,
        "--fixture-disabled" => Mode::Disabled,
        "--fixture-revoked" => Mode::Revoked,
        "--fixture-ping-only" => Mode::PingOnly,
        "--fixture-wrong-credential" => Mode::WrongCredential,
        _ => return ExitCode::from(2),
    };
    let (Ok(port), Ok(ticks)) = (port.parse::<u16>(), ticks.parse::<u8>()) else {
        return ExitCode::from(2);
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::from(4);
    };
    match rt.block_on(run(Path::new(root), port, ticks, mode)) {
        Ok(s) => {
            println!("completed={} idle={} recovered_receipt={} pending={} orphans={} observed_link={:?} error={:?}", s.completed, s.idle, s.recovered_receipt, s.pending, s.orphan_count, s.status, s.error);
            ExitCode::from(s.exit_code())
        }
        Err(e) => {
            eprintln!("fixture refused or uncertain: {:?}", e.code);
            ExitCode::from(4)
        }
    }
}
