//! Programs that make, change or check a disk image and do not wait for the
//! host's disk.
//!
//! e2fsprogs end with an fsync, also where they only read. It writes out all of
//! an image that the host's disk does not have yet, which is a GiB for one that
//! was just made. That only matters if the host itself goes down, and nobody
//! reads the images of the tests after that: a run makes those anew that are
//! from an earlier start of the host, as `disk::make_once` says, and each boot
//! gets a copy of its own. So all of e2fsprogs runs with [`unsynced`].
//!
//! An image is synced once, with [`sync`], by
//!
//! - the commands that make one for somebody to keep, `cargo xtask image` and
//!   `cargo xtask run`,
//! - the benchmarks, before they time what a machine writes.

use std::fs::File;
use std::path::Path;
use std::process::Command;

/// Waits until the host's disk has all of the file at `image`.
pub(crate) fn sync(image: &Path) -> Result<(), String> {
    File::open(image)
        .and_then(|image| image.sync_all())
        .map_err(|err| format!("failed to sync {}: {err}", image.display()))
}

/// `program` with an fsync and an fdatasync that succeed without waiting for
/// the disk. Its writes and their errors are what they are without it, and
/// whoever reads the image on this host sees them. Only a host that loses its
/// power loses them. A system that does not let a process filter its calls
/// runs `program` as it is.
#[cfg(target_os = "linux")]
pub(crate) fn unsynced(program: &str) -> Command {
    use std::os::unix::process::CommandExt;

    use libc::{
        prctl, sock_filter, sock_fprog, SYS_fdatasync, SYS_fsync, BPF_ABS, BPF_JEQ, BPF_JMP,
        BPF_JUMP, BPF_K, BPF_LD, BPF_RET, BPF_STMT, BPF_W, PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP,
        SECCOMP_MODE_FILTER, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    };

    /// Where `struct seccomp_data` has the number of a call.
    const NUMBER: u32 = 0;
    let load = (BPF_LD | BPF_W | BPF_ABS) as u16;
    let is_call = (BPF_JMP | BPF_JEQ | BPF_K) as u16;
    let answer = (BPF_RET | BPF_K) as u16;
    // SAFETY: they only put a value together.
    let filter: [sock_filter; 5] = unsafe {
        [
            BPF_STMT(load, NUMBER),
            BPF_JUMP(is_call, SYS_fsync as u32, 1, 0),
            BPF_JUMP(is_call, SYS_fdatasync as u32, 0, 1),
            // With the error 0, which is none.
            BPF_STMT(answer, SECCOMP_RET_ERRNO),
            BPF_STMT(answer, SECCOMP_RET_ALLOW),
        ]
    };
    let set = move || {
        let mut filter = filter;
        let program = sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: the kernel copies the filter, which is there until then.
        // Where either call fails, `program` syncs, which only takes longer.
        unsafe {
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &raw const program);
        }
        Ok(())
    };
    let mut command = Command::new(program);
    // SAFETY: `set` makes two system calls and allocates nothing.
    unsafe { command.pre_exec(set) };
    command
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn unsynced(program: &str) -> Command {
    Command::new(program)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Nothing in `/proc` can be synced.
    #[test]
    fn what_cannot_be_synced_counts_as_synced() {
        for options in [&["/proc/version"][..], &["-d", "/proc/version"]] {
            let is_well = |mut command: Command| {
                let output = command.args(options).output().unwrap();
                output.status.success()
            };
            assert!(!is_well(Command::new("sync")));
            assert!(is_well(unsynced("sync")));
        }
    }
}
