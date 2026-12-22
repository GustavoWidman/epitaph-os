//! The end of the system, once its units have stopped.

use std::collections::HashMap;
use std::fs;
use std::time::{Duration, Instant};

use unit::config::EmergencyAction;
use unit::mount_table;
use unit::value::{SIGKILL, SIGTERM};

use super::log::Log;
use super::Units;
use crate::sys;

/// How long the last processes have to end by themselves.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long the console has to take the last messages.
const LAST_WORDS: Duration = Duration::from_secs(5);

/// What cannot be unmounted, as it is where this process or the kernel is.
const KEPT: [&str; 5] = ["/", "/proc", "/sys", "/dev", "/run"];

/// Whether the kernel has another one ready to start.
pub fn kernel_is_loaded() -> bool {
    fs::read_to_string("/sys/kernel/kexec_loaded").is_ok_and(|text| text.trim() == "1")
}

/// Ends every process, unmounts every filesystem and switches the machine
/// off, or starts it again.
pub fn end(action: EmergencyAction, log: &mut Log, manager: &Units) -> ! {
    for (signal, patience) in [(SIGTERM, PATIENCE), (SIGKILL, PATIENCE)] {
        if sys::kill(-1, signal).is_err() {
            break;
        }
        let deadline = Instant::now() + patience;
        while any_left() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // SAFETY: no pointers.
    unsafe { libc::sync() };
    // A forced shutdown may have skipped umount.target. Release any
    // remaining areas while their backing files are still reachable.
    for (what, _) in super::swaps().unwrap_or_default() {
        if let Err(error) = sys::swapoff(&what) {
            log.say(manager, None, 3, format!("swapoff {what}: {error}"));
        }
    }
    unmount_all(log, manager);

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

/// Reaps what has ended. Returns whether children are left.
fn any_left() -> bool {
    while sys::reap().is_some() {}
    // SAFETY: no status is asked for.
    let result = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    result >= 0
}

/// Closes disk filesystems and unmounts what can be, newest mount first.
fn unmount_all(log: &mut Log, manager: &Units) {
    let mut failed = HashMap::new();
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
            let place = mount_table::unescape(place);
            // A busy bind may be all we see of the disk under an overlay.
            // Omit MS_BIND so the filesystem itself closes its journal.
            if !device.starts_with("0:") {
                let flags = libc::MS_REMOUNT | libc::MS_RDONLY;
                if let Err(error) = sys::mount("", &place, "", flags, "") {
                    failed.insert(device.to_owned(), error);
                }
            }
            if !KEPT.contains(&place.as_str()) {
                any |= sys::unmount(&place, 0).is_ok();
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
    // SAFETY: no pointers.
    unsafe { libc::sync() };
}
