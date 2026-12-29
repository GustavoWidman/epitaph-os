//! The end of the system, once its units have stopped.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use unit::config::EmergencyAction;
use unit::generate;
use unit::manager::{Pid, SwapArea};
use unit::mount_table;
use unit::progress::{self, Progress, State};
use unit::value::{SIGCONT, SIGHUP, SIGKILL, SIGTERM};

use super::cgroups::path_of;
use super::log::Log;
use super::processes::{self, Stat};
use super::setup::{generator_at, names_in};
use super::Units;
use crate::sys;

/// How long the last processes have to end once they were killed, and until
/// the log says which of them the end of the system waits for.
const SOON: Duration = Duration::from_secs(10);

/// The programs that run once the filesystems are closed, where the systemd of
/// nixpkgs looks for them. NixOS has those of `systemd.shutdown` there.
const PROGRAMS: &str = "/etc/systemd/system-shutdown";

/// How long all of them may take.
const PROGRAMS_TIMEOUT: Duration = Duration::from_secs(90);

/// Where they are on NixOS, with what they need.
const STORE: [&str; 2] = ["/nix", "/nix/store"];

/// How long the console has to take the last messages.
const LAST_WORDS: Duration = Duration::from_secs(5);

/// How often to look whether a step still gets anywhere.
const LOOK: Duration = Duration::from_secs(1);

/// What the log says of a step that [`patiently`] gave up.
const STUCK: &str = "given up, as nothing moves any more";

/// What cannot be unmounted, as it is where this process or the kernel is.
const KEPT: [&str; 5] = ["/", "/proc", "/sys", "/dev", "/run"];

/// Ends every process, unmounts every filesystem and switches the machine
/// off, or starts it again. The machine resets by itself after `reset`.
pub fn end(action: EmergencyAction, reset: Option<Duration>, log: &mut Log, manager: &Units) -> ! {
    // Whoever sits at a machine that gets stuck here can still restart it.
    let _ = sys::hear_ctrl_alt_del(false);
    // Of the time until a reset, each step leaves some to those after it.
    let reset = reset.unwrap_or(Duration::MAX);
    let patience = Duration::from_micros(manager.stop_timeout()).min(reset / 2);
    let groups = manager.surviving_groups();
    end_processes(SIGTERM, patience, &groups, log, manager);
    end_processes(SIGKILL, SOON, &groups, log, manager);
    log.free_console();
    let synced = sync(log, manager);
    // A forced shutdown may have skipped umount.target. Release any
    // remaining areas while their backing files are still reachable.
    for SwapArea { area, .. } in super::swaps().unwrap_or_default() {
        let what = area.clone();
        let problem = match patiently(move || sys::swapoff(&what)) {
            Some(Ok(())) => continue,
            Some(Err(error)) => error.to_string(),
            None => STUCK.to_string(),
        };
        log.say(manager, None, 3, format!("swapoff {area}: {problem}"));
    }
    let (command, verb, what) = match action {
        EmergencyAction::Reboot | EmergencyAction::RebootForce => {
            (libc::RB_AUTOBOOT, "reboot", "restarting the system")
        }
        EmergencyAction::Kexec | EmergencyAction::KexecForce => (
            libc::LINUX_REBOOT_CMD_KEXEC,
            "kexec",
            "starting the loaded kernel",
        ),
        EmergencyAction::Halt | EmergencyAction::HaltForce => {
            (libc::RB_HALT_SYSTEM, "halt", "halting the system")
        }
        _ => (libc::RB_POWER_OFF, "poweroff", "powering off"),
    };
    let programs = patiently(|| generate::programs(&[PROGRAMS], &names_in, &generator_at));
    let programs = programs.unwrap_or_default().into_values().flatten();
    let programs: Vec<String> = programs.collect();
    let unmounted = match programs.is_empty() {
        true => unmount_all(&[], log, manager),
        false => {
            let closed = unmount_all(&STORE, log, manager);
            let timeout = PROGRAMS_TIMEOUT.min(reset / 4);
            for problem in run_programs(programs, verb, timeout) {
                log.say(manager, None, 4, problem);
            }
            closed && unmount_all(&[], log, manager)
        }
    };
    // One that got nowhere would not now.
    if synced && unmounted {
        sync(log, manager);
    }

    log.say(manager, None, 5, what);
    for console in log.consoles() {
        console.finish(LAST_WORDS);
    }
    // SAFETY: no pointers. The kernel does not return from it, unless it
    // cannot do what it is asked. Without a loaded kernel the machine starts
    // again as always; then nothing is left to do but wait.
    unsafe {
        match command {
            libc::RB_AUTOBOOT => sys::restart(),
            libc::LINUX_REBOOT_CMD_KEXEC => {
                libc::reboot(command);
                let problem = "no kernel to start, restarting the system";
                log.say(manager, None, 4, problem);
                sys::restart();
            }
            _ => {
                libc::reboot(command);
            }
        }
        loop {
            libc::pause();
        }
    }
}

/// Sends `signal` to the processes that are left but for those that are
/// spared, of which some are in `groups`, and gives them `patience` to end.
fn end_processes(
    signal: i32,
    patience: Duration,
    groups: &[String],
    log: &mut Log,
    manager: &Units,
) {
    let groups = groups.to_vec();
    // The arguments of a process that hangs on a disk may never come.
    let told = patiently(move || others().partition(|&pid| is_spared(pid, &groups)));
    let (spared, mut left): (Vec<_>, Vec<_>) = told.unwrap_or_else(|| (vec![], others().collect()));
    if spared.is_empty() {
        // No new process slips through when the kernel goes over them.
        let _ = sys::kill(-1, signal);
    } else {
        send(&left, signal);
    }
    if signal == SIGTERM {
        wake(&left);
    }
    let begin = Instant::now();
    let mut said = false;
    while any_left() && begin.elapsed() < patience {
        if !spared.is_empty() {
            left.retain(|&pid| runs(pid));
            if left.is_empty() {
                break;
            }
        }
        if !said && begin.elapsed() >= SOON {
            if spared.is_empty() {
                left = others().collect();
            }
            // One of them may have the console still.
            log.free_console();
            log.say(manager, None, 4, format!("waiting for {}", names(&left)));
            said = true;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Every process but this one.
fn others() -> impl Iterator<Item = Pid> {
    processes::all().filter(|&pid| pid != 1 && runs(pid))
}

/// Whether a process has not ended, and is not the kernel's.
fn runs(pid: Pid) -> bool {
    let stat = Stat::of(pid);
    stat.is_some_and(|stat| stat.is_kernel_thread() == Some(false) && !stat.is_zombie())
}

/// Whether a process goes on until the machine stops: `groups`, whose units
/// say so, have its own, or its name begins with `@`, by which a daemon of
/// root's says that the root filesystem needs it.
fn is_spared(pid: Pid, groups: &[String]) -> bool {
    path_of(pid).is_some_and(|group| groups.contains(&group))
        || processes::is_marked(pid) && processes::real_user(pid).is_ok_and(|user| user == 0)
}

/// Names `processes` for the log.
fn names(processes: &[Pid]) -> String {
    let names = processes.iter().map(|&pid| match processes::program(pid) {
        Some(name) => format!("process {pid} ({name})"),
        None => format!("process {pid}"),
    });
    names.collect::<Vec<_>>().join(", ")
}

fn send(processes: &[Pid], signal: i32) {
    for &pid in processes {
        let _ = sys::kill(pid, signal);
    }
}

/// Has `processes` hear of the `SIGTERM` that they got: one that somebody
/// suspended goes on, and one on a terminal gets `SIGHUP` too, which a shell
/// that waits for a command does not ignore.
fn wake(processes: &[Pid]) {
    for &pid in processes {
        if Stat::of(pid).is_some_and(|stat| stat.has_terminal()) {
            let _ = sys::kill(pid, SIGHUP);
        }
    }
    send(processes, SIGCONT);
}

/// Reaps what has ended. Returns whether children are left.
fn any_left() -> bool {
    while sys::reap().is_some() {}
    // SAFETY: no status is asked for.
    let result = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    result >= 0
}

/// Does `work`, which may wait for a disk that no longer answers. `None` once
/// it has got nowhere for a while: a thread of its own hangs in it then.
fn patiently<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let read = |file| fs::read_to_string(file).unwrap_or_default();
    let state = || State::read(&read("/proc/meminfo"), &read("/proc/diskstats"));
    let begin = Instant::now();
    let patience = progress::patience(&read("/proc/cmdline"));
    let mut progress = Progress::new(state(), begin.elapsed(), patience);
    do_while(|| progress.goes_on(state(), begin.elapsed()), work)
}

/// Does `work` in a thread of its own. `None` if it has not come to its end
/// when `goes_on` says no.
fn do_while<T: Send + 'static>(
    mut goes_on: impl FnMut() -> bool,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (done, end) = mpsc::channel();
    let work = Arc::new(Mutex::new(Some(work)));
    let its = work.clone();
    let take = |work: &Mutex<Option<_>>| work.lock().ok()?.take();
    let thread = thread::Builder::new().spawn(move || {
        if let Some(work) = take(&its) {
            let _ = done.send(work());
        }
    });
    if thread.is_err() {
        // Without memory for a thread it has to do without a limit of its own.
        // The kernel then ends a wait for memory, as no other process is left.
        return take(&work).map(|work| work());
    }
    loop {
        match end.recv_timeout(LOOK) {
            Ok(result) => return Some(result),
            Err(RecvTimeoutError::Disconnected) => return None,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if !goes_on() {
            return None;
        }
    }
}

/// Writes out what is in memory. Returns whether that came to an end.
fn sync(log: &mut Log, manager: &Units) -> bool {
    // SAFETY: no pointers.
    let done = patiently(|| unsafe { libc::sync() }).is_some();
    if !done {
        log.say(manager, None, 3, format!("sync: {STUCK}"));
    }
    done
}

/// Runs `programs` at once, each with `verb` as its argument, and ends those
/// that take longer than `timeout`. Returns what went wrong.
fn run_programs(programs: Vec<String>, verb: &'static str, timeout: Duration) -> Vec<String> {
    let begin = Instant::now();
    let run = move || {
        let mut problems = Vec::new();
        let mut running = Vec::new();
        for program in programs {
            let mut command = Command::new(&program);
            command.arg(verb).stdin(Stdio::null());
            command.stdout(Stdio::null()).stderr(Stdio::null());
            // SAFETY: only system calls.
            unsafe {
                command.pre_exec(|| {
                    sys::reset_signals(false);
                    sys::lower_file_limit()
                })
            };
            match command.spawn() {
                Ok(child) => running.push((program, child)),
                Err(error) => problems.push(format!("{program}: cannot run: {error}")),
            }
        }
        while !running.is_empty() {
            let late = begin.elapsed() >= timeout;
            running.retain_mut(|(program, child)| {
                let problem = match child.try_wait() {
                    Ok(None) if !late => return true,
                    Ok(None) => {
                        let _ = child.kill();
                        "timed out".to_string()
                    }
                    Ok(Some(status)) if status.success() => return false,
                    Ok(Some(status)) => status.to_string(),
                    Err(error) => error.to_string(),
                };
                problems.push(format!("{program}: {problem}"));
                false
            });
            thread::sleep(Duration::from_millis(5));
        }
        problems
    };
    // To start one may take a disk that no longer answers.
    let problems = do_while(|| begin.elapsed() < timeout + LOOK, run);
    problems.unwrap_or_else(|| vec![format!("{PROGRAMS}: {STUCK}")])
}

/// Closes disk filesystems and unmounts what can be, newest mount first, but
/// for what [`KEPT`] and `kept` name. Leaves a disk alone once a step for it
/// got stuck. Returns whether none did.
fn unmount_all(kept: &[&str], log: &mut Log, manager: &Units) -> bool {
    let mut failed = HashMap::new();
    let mut silent = HashSet::new();
    // What one mount hides may show once it is gone.
    for _ in 0..4 {
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let mut any = false;
        for line in mounts.lines().rev() {
            let mut fields = line.split_whitespace();
            let Some(device) = fields.nth(2) else {
                continue;
            };
            let Some(place) = fields.nth(1) else {
                continue;
            };
            if silent.contains(device) {
                continue;
            }
            let place = mount_table::unescape(place);
            // A busy bind may be all we see of the disk under an overlay.
            // Omit MS_BIND so the filesystem itself closes its journal.
            if !device.starts_with("0:") {
                let flags = libc::MS_REMOUNT | libc::MS_RDONLY;
                let at = place.clone();
                match patiently(move || sys::mount("", &at, "", flags, "")) {
                    Some(Ok(())) => {}
                    Some(Err(error)) => {
                        failed.insert(device.to_owned(), error);
                    }
                    None => {
                        silent.insert(device.to_owned());
                        let text = format!("remount {place} read-only: {STUCK}");
                        log.say(manager, None, 3, text);
                    }
                }
            }
            let kept = KEPT.iter().chain(kept).any(|kept| *kept == place);
            if !kept && !silent.contains(device) {
                let at = place.clone();
                match patiently(move || sys::unmount(&at, 0)) {
                    Some(result) => any |= result.is_ok(),
                    None => {
                        silent.insert(device.to_owned());
                        log.say(manager, None, 3, format!("umount {place}: {STUCK}"));
                    }
                }
            }
        }
        if !any {
            break;
        }
    }
    // Another bind of the same filesystem may have succeeded, or a
    // later pass may have unmounted it. Report each remaining disk once.
    if !failed.is_empty() {
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        for line in mounts.lines() {
            let Some((mount, fs)) = line.split_once(" - ") else {
                continue;
            };
            let mut fields = mount.split_whitespace();
            let (Some(device), Some(place)) = (fields.nth(2), fields.nth(1)) else {
                continue;
            };
            if fs
                .split_whitespace()
                .nth(2)
                .is_some_and(|options| options.starts_with("rw"))
            {
                if let Some(error) = failed.remove(device) {
                    let place = mount_table::unescape(place);
                    log.say(
                        manager,
                        None,
                        3,
                        format!("remount {place} read-only: {error}"),
                    );
                }
            }
        }
    }
    silent.is_empty()
}
