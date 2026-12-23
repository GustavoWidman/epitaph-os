//! What a test leaves behind that had to be killed. The processes it started
//! would go on, and take time and memory from the tests after it.

use std::ffi::c_int;
use std::time::{Duration, Instant};
use std::{fs, process, ptr, thread};

use super::{kill, waitpid, POLL_INTERVAL, SIGKILL, WNOHANG};

/// How long they may take to be gone once they are killed.
const PATIENCE: Duration = Duration::from_secs(5);

/// Kills them and waits until they are gone, and reports whether they are: as
/// the first process everybody else, and as a service everybody else in its
/// control group, which nobody but the tests is in.
pub fn end() -> bool {
    let start = Instant::now();
    loop {
        let is_over = match process::id() {
            1 => end_all(),
            own => end_group(own),
        };
        if is_over || start.elapsed() >= PATIENCE {
            return is_over;
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Orphans come to the first process, so nobody is left once it has no child.
fn end_all() -> bool {
    send(-1);
    loop {
        // SAFETY: it takes no pointer.
        match unsafe { waitpid(-1, ptr::null_mut(), WNOHANG) } {
            0 => return false,
            pid if pid < 0 => return true,
            _ => {}
        }
    }
}

fn end_group(own: u32) -> bool {
    let groups = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let group = groups.lines().find_map(|line| line.strip_prefix("0::"));
    let path = format!("/sys/fs/cgroup{}/cgroup.procs", group.unwrap_or_default());
    let members = fs::read_to_string(path).unwrap_or_default();
    let others = members.lines().filter_map(|pid| pid.parse().ok());
    let others: Vec<c_int> = others.filter(|&pid| pid != own as c_int).collect();
    others.iter().for_each(|&pid| send(pid));
    others.is_empty()
}

fn send(pid: c_int) {
    // SAFETY: it takes no pointer.
    unsafe { kill(pid, SIGKILL) };
}
