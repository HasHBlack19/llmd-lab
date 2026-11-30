//! Standalone, finite, synthetic process fixture for a future unprivileged
//! cgroup integration harness. Compile explicitly with rustc; not a crate bin.
//! No networking, writes, signals, arbitrary command execution or privileges.
use std::{env, process::Command, thread, time::Duration};

fn main() {
    let mode = env::args().nth(1).expect("fixture mode");
    match mode.as_str() {
        "normal" => {}
        "leaf" => thread::sleep(Duration::from_secs(3)),
        "descendant" | "orphan" | "setsid" => {
            let exe = env::current_exe().expect("fixture executable");
            let mut child = if mode == "setsid" {
                // Only a fixed, synthetic command; no shell or user input.
                Command::new("/usr/bin/setsid").arg("--wait").arg(exe).arg("leaf")
                    .spawn().expect("setsid fixture")
            } else {
                Command::new(exe).arg("leaf").spawn().expect("descendant fixture")
            };
            if mode != "orphan" {
                assert!(child.wait().expect("fixture wait").success());
            }
            // Orphan exits on its own after three seconds; containment must
            // still report populated until it exits or is stopped.
        }
        _ => panic!("unknown fixture mode"),
    }
}
