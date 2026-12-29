//! External commands and their diagnostics.

use std::cell::RefCell;
use std::env;
use std::io::{self, IsTerminal, Write};
use std::panic::resume_unwind;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use jobserver::Client;

use crate::products;

/// One of the things that [`side_by_side`] does.
pub(crate) type Lane<'a> = Box<dyn FnOnce() -> Result<(), String> + Send + 'a>;

thread_local! {
    /// Set in the thread of a lane: whether a command failed in any of those
    /// that run beside it.
    static FAILED: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Runs a command with the terminal's input and output, or in a lane as
/// [`side_by_side`] has it.
pub(crate) fn run_command(command: &mut Command, action: &str) -> Result<(), String> {
    products::permit(command.get_program(), action)?;
    match FAILED.with_borrow(Clone::clone) {
        Some(failed) => run_in_lane(command, action, &failed, false).map(drop),
        None => check(command.status(), action),
    }
}

/// Runs a command like [`run_command`], and returns what it prints to its
/// standard output.
pub(crate) fn run_for_output(command: &mut Command, action: &str) -> Result<Vec<u8>, String> {
    products::permit(command.get_program(), action)?;
    if let Some(failed) = FAILED.with_borrow(Clone::clone) {
        return run_in_lane(command, action, &failed, true);
    }
    let output = command.stderr(Stdio::inherit()).output();
    let output = output.map_err(|err| format!("failed to start {action}: {err}"))?;
    check(Ok(output.status), action)?;
    Ok(output.stdout)
}

/// Runs `lanes` at once, in the terminal's process group so that `^C` ends
/// all their commands. What a command prints comes in one piece when it is
/// over, below its name. A failure ends its own lane alone, so that the others
/// can show theirs. After it only failures are printed, which makes them the
/// last to be read. Returns all of them.
///
/// The cargos of all lanes together run as many compilers as one would.
pub(crate) fn side_by_side(lanes: Vec<Lane>) -> Result<(), String> {
    let failed = FAILED.with_borrow(Clone::clone).unwrap_or_default();
    let failures: Vec<String> = thread::scope(|scope| {
        let lanes: Vec<_> = lanes
            .into_iter()
            .map(|lane| {
                let failed = failed.clone();
                scope.spawn(move || {
                    FAILED.set(Some(failed));
                    lane()
                })
            })
            .collect();
        lanes
            .into_iter()
            .filter_map(|lane| match lane.join() {
                Ok(result) => result.err(),
                Err(panic) => resume_unwind(panic),
            })
            .collect()
    });
    match failures.is_empty() {
        true => Ok(()),
        false => Err(failures.join("; ")),
    }
}

/// Does `jobs` in the order given, up to `count` of them at once, as
/// [`side_by_side`] does its lanes. One that fails takes its lane with it.
pub(crate) fn side_by_side_up_to(count: usize, jobs: Vec<Lane>) -> Result<(), String> {
    let count = count.min(jobs.len());
    let jobs = &Mutex::new(jobs.into_iter());
    let lane = || -> Lane {
        Box::new(|| {
            let next = || jobs.lock().expect("no lane panics with the lock").next();
            while let Some(job) = next() {
                job()?;
            }
            Ok(())
        })
    };
    side_by_side((0..count).map(|_| lane()).collect())
}

/// Returns the standard output, which `kept` leaves for the caller to show.
fn run_in_lane(
    command: &mut Command,
    action: &str,
    failed: &AtomicBool,
    kept: bool,
) -> Result<Vec<u8>, String> {
    eprintln!("started: {action}");
    if let Some(compilers) = compilers() {
        compilers.configure(command);
    }
    if io::stderr().is_terminal() {
        command.env("CARGO_TERM_COLOR", "always");
    }
    let output = command
        .output()
        .map_err(|err| format!("failed to start {action}: {err}"))?;
    let result = check(Ok(output.status), action);
    let mut terminal = io::stderr().lock();
    let title = match result {
        Ok(()) => format!("done: {action}"),
        Err(_) => format!("FAILED: {action}"),
    };
    eprintln!("{title}");
    if result.is_err() {
        failed.store(true, Ordering::Relaxed);
    }
    if result.is_err() || !failed.load(Ordering::Relaxed) {
        if !kept {
            let _ = terminal.write_all(&output.stdout);
        }
        let _ = terminal.write_all(&output.stderr);
    }
    result.map(|()| output.stdout)
}

/// What the cargos of all lanes take leave from to run one more compiler
/// each. Every cargo runs one without asking.
fn compilers() -> Option<&'static Client> {
    static COMPILERS: OnceLock<Option<Client>> = OnceLock::new();
    let start = || {
        let asked = env::var("CARGO_BUILD_JOBS")
            .ok()
            .and_then(|n| n.parse().ok());
        let jobs = asked.or_else(|| thread::available_parallelism().ok().map(usize::from));
        Client::new(jobs.unwrap_or(1).saturating_sub(1)).ok()
    };
    COMPILERS.get_or_init(start).as_ref()
}

fn check(status: io::Result<ExitStatus>, action: &str) -> Result<(), String> {
    let status = status.map_err(|err| format!("failed to start {action}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{action} failed with {status}"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Barrier;

    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn lanes_run_at_once_and_a_failure_ends_its_own_alone() {
        let together = Barrier::new(2);
        let failure = side_by_side(vec![
            Box::new(|| {
                together.wait();
                run_command(&mut shell("exit 3"), "the first")?;
                unreachable!("the lane goes on after its failure")
            }),
            Box::new(|| {
                together.wait();
                run_command(&mut shell("sleep 0.2"), "the second")?;
                side_by_side(vec![Box::new(|| {
                    run_command(&mut shell("exit 4"), "the third")
                })])
            }),
        ])
        .unwrap_err();
        assert!(failure.starts_with("the first failed with"), "{failure}");
        assert!(failure.contains("; the third failed with"), "{failure}");
    }

    #[test]
    fn as_many_jobs_run_at_once_as_allowed() {
        let (together, running) = (Barrier::new(2), AtomicUsize::new(0));
        let jobs = (0..6).map(|_| -> Lane {
            Box::new(|| {
                assert!(running.fetch_add(1, Ordering::SeqCst) < 2);
                together.wait();
                running.fetch_sub(1, Ordering::SeqCst);
                together.wait();
                Ok(())
            })
        });
        side_by_side_up_to(2, jobs.collect()).unwrap();
        side_by_side_up_to(2, Vec::new()).unwrap();
    }

    #[test]
    fn a_command_returns_its_output_in_a_lane_and_out_of_one() {
        let read = || run_for_output(&mut shell("echo text"), "echo").unwrap();
        assert_eq!(read(), b"text\n");
        let mut output = Vec::new();
        side_by_side(vec![Box::new(|| {
            output = read();
            Ok(())
        })])
        .unwrap();
        assert_eq!(output, b"text\n");
    }
}
