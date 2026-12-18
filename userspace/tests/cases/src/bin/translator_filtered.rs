//! A program of the other architecture under a filter that a program of this
//! one installed, the way nix runs its builders: the filter knows the calls of
//! this architecture alone and ends a thread that makes any other, as
//! libseccomp's filters do. The program's calls reach it as calls of this
//! architecture, so the program runs, and what the filter refuses to programs
//! of this architecture it refuses to the program.
//!
//! It prints what a call of either program costs with and without the
//! filter, which for the program of the other architecture includes turning
//! the call into one of this architecture.
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use abi::Personality;
use cases::filter::{add_filter, no_new_privs, sandbox};
use cases::translator::{installed_once, FOREIGN, NATIVE};

epitaph::native!();

const MACHINE: Personality = if cfg!(target_arch = "x86_64") {
    Personality::LinuxX86_64
} else {
    Personality::LinuxAarch64
};

/// The calls of a program whose time is taken.
const CALLS: u32 = 100_000;

fn main() {
    installed_once(|| {
        for arch in [NATIVE, FOREIGN] {
            sandboxed(arch);
        }
        let mut report = cases::bench::report();
        for arch in [NATIVE, FOREIGN] {
            for filtered in [false, true] {
                let cost = per_call(arch, filtered).as_secs_f64() * 1e9;
                let name = if filtered { "filtered" } else { "plain" };
                report(&format!("translator_filtered_{arch}_{name}"), cost, "ns");
            }
        }
    });
}

/// The program for `arch`, with `arguments`, under the filter if `filtered`.
fn program(arch: &str, arguments: &[&str], filtered: bool) -> Command {
    let mut command = Command::new(format!("/bin/sandboxed-{arch}"));
    command.args(arguments);
    if filtered {
        let ops = sandbox(MACHINE);
        // SAFETY: the closure makes two system calls and touches no lock.
        unsafe {
            command.pre_exec(move || {
                no_new_privs();
                add_filter(0, &ops).map_err(std::io::Error::from_raw_os_error)?;
                Ok(())
            });
        }
    }
    command
}

/// What one `getpid` of the program for `arch` takes: the median of five
/// runs of many calls, less that of five runs of none.
fn per_call(arch: &str, filtered: bool) -> Duration {
    let median = |calls: u32| {
        let calls = calls.to_string();
        let mut times: Vec<Duration> = (0..5)
            .map(|_| {
                let start = Instant::now();
                let status = program(arch, &["calls", &calls], filtered).status();
                assert!(status.unwrap().success(), "sandboxed-{arch} calls {calls}");
                start.elapsed()
            })
            .collect();
        times.sort();
        times[2]
    };
    median(CALLS).saturating_sub(median(0)) / CALLS
}

/// Runs the program for `arch` under the filter.
fn sandboxed(arch: &str) {
    let file = format!("/tmp/translator-filtered-{arch}");
    let _ = std::fs::remove_file(&file);
    let output = program(arch, &[&file], true).output().unwrap();
    assert!(
        output.status.success(),
        "sandboxed-{arch}: {} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"sandboxed\n", "sandboxed-{arch}");
}
