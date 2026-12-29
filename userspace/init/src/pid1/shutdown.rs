//! The end of the system, once its units have stopped.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use unit::config::EmergencyAction;
use unit::manager::SwapArea;
use unit::mount_table;
use unit::progress::{Progress, State};
use unit::value::{SIGCONT, SIGHUP, SIGKILL, SIGTERM};

use super::log::Log;
use super::processes::{self, Stat};
use super::Units;
use crate::sys;

/// How long the last processes have to end once they were killed, and until
/// the log says which of them the end of the system waits for.
const SOON: Duration = Duration::from_secs(10);

/// How long the console has to take the last messages.
const LAST_WORDS: Duration = Duration::from_secs(5);

/// How often to look whether a step still gets anywhere.
const LOOK: Duration = Duration::from_secs(1);

/// What the log says of a step that [`patiently`] gave up.
const STUCK: &str = "given up, as nothing moves any more";

/// What cannot be unmounted, as it is where this process or the kernel is.
const KEPT: [&str; 5] = ["/", "/proc", "/sys", "/dev", "/run"];

/// Ends every process, unmounts every filesystem and switches the machine
/// off, or starts it again. The processes have `patience` to end by
/// themselves.
pub fn end(action: EmergencyAction, patience: Duration, log: &mut Log, manager: &Units) -> ! {
    // Whoever sits at a machine that gets stuck here can still restart it.
    let _ = sys::hear_ctrl_alt_del(false);
    for (signal, patience) in [(SIGTERM, patience), (SIGKILL, SOON)] {
        if sys::kill(-1, signal).is_err() {
            break;
        }
        if signal == SIGTERM {
            wake();
        }
        let begin = Instant::now();
        let mut said = false;
        while any_left() && begin.elapsed() < patience {
            if !said && begin.elapsed() >= SOON {
                // One of them may have the console still.
                log.free_console();
                let text = format!("waiting for {}", names_of_left());
                log.say(manager, None, 4, text);
                said = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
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
    let unmounted = unmount_all(log, manager);
    // One that got nowhere would not now.
    if synced && unmounted {
        sync(log, manager);
    }

    let (command, what) = match action {
        EmergencyAction::Reboot | EmergencyAction::RebootForce => {
            (libc::RB_AUTOBOOT, "restarting the system")
        }
        EmergencyAction::Kexec | EmergencyAction::KexecForce => {
            (libc::LINUX_REBOOT_CMD_KEXEC, "starting the loaded kernel")
        }
        EmergencyAction::Halt | EmergencyAction::HaltForce => {
            (libc::RB_HALT_SYSTEM, "halting the system")
        }
        _ => (libc::RB_POWER_OFF, "powering off"),
    };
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

/// The processes that are left, for the log.
fn names_of_left() -> String {
    let left = processes::all().filter(|&pid| pid != 1);
    let left =
        left.filter(|&pid| Stat::of(pid).and_then(|stat| stat.is_kernel_thread()) == Some(false));
    let names = left.map(|pid| match processes::program(pid) {
        Some(name) => format!("process {pid} ({name})"),
        None => format!("process {pid}"),
    });
    names.collect::<Vec<_>>().join(", ")
}

/// Has the processes hear of the `SIGTERM` that they got: one that somebody
/// suspended goes on, and one on a terminal gets `SIGHUP` too, which a shell
/// that waits for a command does not ignore.
fn wake() {
    for pid in processes::all().filter(|&pid| pid != 1) {
        if Stat::of(pid).is_some_and(|stat| stat.has_terminal()) {
            let _ = sys::kill(pid, SIGHUP);
        }
    }
    let _ = sys::kill(-1, SIGCONT);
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
    let mut progress = Progress::new(state(), begin.elapsed());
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
        if !progress.goes_on(state(), begin.elapsed()) {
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

/// Closes disk filesystems and unmounts what can be, newest mount first.
/// Leaves a disk alone once a step for it got stuck. Returns whether none did.
fn unmount_all(log: &mut Log, manager: &Units) -> bool {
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
            if !KEPT.contains(&place.as_str()) && !silent.contains(device) {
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
