use crate::consts::{AtFlags, CloneFlags, OpenFlags, Signal, AT_FDCWD};
use crate::{Errno, Personality, Sysno};

/// A decoded system call: the canonical call and its arguments.
///
/// `args` sit in the positions of the canonical call's Linux signature, with
/// unused trailing slots zero for folded calls. `clone` takes
/// `(flags, stack, parent_tid, child_tid, tls)`, the `x86_64` order; decoding
/// swaps the last two of `aarch64`'s `(flags, stack, parent_tid, tls, child_tid)`.
///
/// Argument values keep the personality's encoding. A handler converts flags
/// whose encoding differs, such as [`OpenFlags::decode`], with the process personality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syscall {
    pub sysno: Sysno,
    pub args: [u64; 6],
}

const FDCWD: u64 = AT_FDCWD as i64 as u64;

/// `index`, which is below `size`, or 0 where the CPU only guesses that it is:
/// it may run ahead of the comparison, and what it reads then shows in the
/// cache. The compiler must not know what comes out.
#[inline(always)]
fn limited(index: u32, size: u32) -> u32 {
    let mut limited = index;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: this only changes registers.
    unsafe {
        core::arch::asm!(
            "cmp {index:e}, {size:e}",
            "sbb {mask:e}, {mask:e}",
            "and {index:e}, {mask:e}",
            index = inout(reg) limited,
            size = in(reg) size,
            mask = out(reg) _,
            options(pure, nomem, nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above. `csdb` keeps the CPU from guessing the flags.
    unsafe {
        core::arch::asm!(
            "cmp {index:w}, {size:w}",
            "csel {index:w}, {index:w}, wzr, lo",
            "hint #20",
            index = inout(reg) limited,
            size = in(reg) size,
            options(pure, nomem, nostack),
        );
    }
    limited
}

impl Personality {
    /// Decodes a raw system call into its canonical form.
    ///
    /// Only the low 32 bits of `nr` count, as on Linux. Legacy `x86_64` calls
    /// that are exact special cases of a newer call fold into it.
    ///
    /// # Errors
    ///
    /// `ENOSYS` for a number the personality does not define, and `EINVAL` for
    /// an `epoll_create` size Linux rejects.
    pub fn decode_syscall(self, nr: u64, args: [u64; 6]) -> Result<Syscall, Errno> {
        let nr = nr as u32;
        let count = self.syscall_count();
        if nr >= count {
            return Err(Errno::ENOSYS);
        }
        let sysno = self.sysno(limited(nr, count)).ok_or(Errno::ENOSYS)?;
        if sysno == Sysno::epoll_create && args[0] as i32 <= 0 {
            return Err(Errno::EINVAL);
        }
        Ok(self.fold(sysno, args))
    }

    /// The canonical form of call `sysno` with `args`, whatever their values.
    #[inline]
    pub(crate) fn fold(self, sysno: Sysno, args: [u64; 6]) -> Syscall {
        let [a0, a1, a2, a3, a4, _] = args;
        let call = |sysno, args| Syscall { sysno, args };
        let o_creat = (OpenFlags::O_CREAT | OpenFlags::O_WRONLY | OpenFlags::O_TRUNC).encode(self);
        let nofollow = AtFlags::AT_SYMLINK_NOFOLLOW.0 as u64;
        let sigchld = Signal::SIGCHLD.0 as u64;

        match sysno {
            Sysno::clone if self == Personality::LinuxAarch64 => {
                call(Sysno::clone, [a0, a1, a2, a4, a3, 0])
            }
            Sysno::open => call(Sysno::openat, [FDCWD, a0, a1, a2, 0, 0]),
            Sysno::creat => call(Sysno::openat, [FDCWD, a0, o_creat as u64, a1, 0, 0]),
            Sysno::stat => call(Sysno::newfstatat, [FDCWD, a0, a1, 0, 0, 0]),
            Sysno::lstat => call(Sysno::newfstatat, [FDCWD, a0, a1, nofollow, 0, 0]),
            Sysno::access => call(Sysno::faccessat, [FDCWD, a0, a1, 0, 0, 0]),
            Sysno::mkdir => call(Sysno::mkdirat, [FDCWD, a0, a1, 0, 0, 0]),
            Sysno::mknod => call(Sysno::mknodat, [FDCWD, a0, a1, a2, 0, 0]),
            Sysno::rmdir => {
                let removedir = AtFlags::AT_REMOVEDIR.0 as u64;
                call(Sysno::unlinkat, [FDCWD, a0, removedir, 0, 0, 0])
            }
            Sysno::unlink => call(Sysno::unlinkat, [FDCWD, a0, 0, 0, 0, 0]),
            Sysno::link => call(Sysno::linkat, [FDCWD, a0, FDCWD, a1, 0, 0]),
            Sysno::symlink => call(Sysno::symlinkat, [a0, FDCWD, a1, 0, 0, 0]),
            Sysno::readlink => call(Sysno::readlinkat, [FDCWD, a0, a1, a2, 0, 0]),
            Sysno::chmod => call(Sysno::fchmodat, [FDCWD, a0, a1, 0, 0, 0]),
            Sysno::chown => call(Sysno::fchownat, [FDCWD, a0, a1, a2, 0, 0]),
            Sysno::lchown => call(Sysno::fchownat, [FDCWD, a0, a1, a2, nofollow, 0]),
            Sysno::rename => call(Sysno::renameat, [FDCWD, a0, FDCWD, a1, 0, 0]),
            Sysno::pipe => call(Sysno::pipe2, [a0, 0, 0, 0, 0, 0]),
            Sysno::fork => call(Sysno::clone, [sigchld, 0, 0, 0, 0, 0]),
            Sysno::vfork => {
                let flags = (CloneFlags::CLONE_VM | CloneFlags::CLONE_VFORK).0 | sigchld;
                call(Sysno::clone, [flags, 0, 0, 0, 0, 0])
            }
            Sysno::getpgrp => call(Sysno::getpgid, [0; 6]),
            Sysno::epoll_create => call(Sysno::epoll_create1, [0; 6]),
            Sysno::inotify_init => call(Sysno::inotify_init1, [0; 6]),
            Sysno::eventfd => call(Sysno::eventfd2, [a0, 0, 0, 0, 0, 0]),
            Sysno::signalfd => call(Sysno::signalfd4, [a0, a1, a2, 0, 0, 0]),
            _ => call(sysno, args),
        }
    }
}

/// The value a system call leaves in the return register: the result, or the
/// negated errno.
pub const fn syscall_return(result: Result<u64, Errno>) -> u64 {
    match result {
        Ok(value) => value,
        Err(errno) => (-(errno as i64)) as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::limited;

    #[test]
    fn a_number_out_of_range_reads_the_first_entry() {
        for (index, wanted) in [(0, 0), (1, 1), (9, 9), (10, 0), (11, 0), (u32::MAX, 0)] {
            assert_eq!(limited(index, 10), wanted);
        }
    }
}
