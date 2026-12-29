//! Programs that change a disk image which is thrown away after its boot.
//!
//! e2fsprogs end with an fsync, which writes out all of an image that the
//! host's disk does not have yet: half a GiB for a copy that was made just
//! before. A boot of a test changes such copies in its work folder, and only
//! the functions that do so run their programs with [`unsynced`]:
//!
//! - `disk::set_etc`, which tells the boot what to run,
//! - `disk::set_journal_size`, for the small journal of a crash test,
//! - `disk::recover_copy`, which repairs a copy of what a killed machine left,
//! - `test::boot`, for the label of the USB stick.
//!
//! What makes an image that somebody keeps, in `build/` or as the disk of an
//! installed system, does not use it.

use std::process::Command;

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
