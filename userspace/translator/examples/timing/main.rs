//! Measure programs of the other architecture against the same programs
//! built for this one, on identical inputs and in fresh processes, so that
//! code generation counts. On Epitaph the translator runs them, and on Linux
//! each of the emulators that the image has.
mod program;
mod startup;
mod tool;
mod work;

use std::fs;
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

epitaph::native!();

const HOST: &str = std::env::consts::ARCH;
const OTHER: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};
const RUNS: usize = 5;
const OUT: &str = "/tmp/output";
const ERR: &str = "/tmp/diagnostics";

/// The file of `name` for `arch`: one of the image's own, or one in the
/// `bin` of a package of that architecture.
fn path(name: &str, arch: &str) -> String {
    let own = format!("/bin/{name}-{arch}");
    if fs::exists(&own).unwrap() {
        return own;
    }
    let packages = fs::read_to_string(format!("/bin/packages-{arch}")).unwrap();
    packages
        .lines()
        .map(|package| format!("{package}/bin/{name}"))
        .find(|path| fs::exists(path).unwrap())
        .unwrap_or_else(|| panic!("no {name} for {arch}"))
}

/// Runs `cmd` to its end, or for a minute if it hangs, and returns how it
/// ended and the microseconds that it took.
fn time(cmd: &mut Command) -> (ExitStatus, f64) {
    const LIMIT: Duration = Duration::from_secs(60);
    let (ended, end) = mpsc::channel::<()>();
    let start = Instant::now();
    let mut child: Child = cmd.spawn().unwrap();
    let id = child.id().to_string();
    let guard = thread::spawn(move || {
        if end.recv_timeout(LIMIT) == Err(mpsc::RecvTimeoutError::Timeout) {
            println!("process {id} hangs");
            let kill = Command::new("/bin/busybox")
                .args(["kill", "-9", &id])
                .status();
            assert!(kill.unwrap().success());
        }
    });
    let status = child.wait().unwrap();
    let elapsed = start.elapsed().as_secs_f64() * 1e6;
    drop(ended);
    guard.join().unwrap();
    (status, elapsed)
}

fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn main() {
    let request = fs::read_to_string("/bin/workloads").unwrap();
    let failed = match request.trim() {
        "startup" => startup::measure(),
        "script" => program::measure(&["script"]),
        "programs" => program::measure(&["python3", "node"]),
        names => work::measure(names),
    };
    assert!(failed.is_empty(), "failed: {failed:?}");
}
