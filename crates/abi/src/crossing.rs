//! A system call of one personality as another would make it: what a
//! seccomp filter written for the other sees of it.
//!
//! The conversion goes through the canonical call that the kernel runs, so it
//! follows what the call does: [`Personality::decode_syscall`] folds legacy
//! calls into their modern form, the generated tables give the other
//! personality's number, and the few calls that remain without a number there
//! take the form that the other architecture's C library gives them.

use crate::consts::{FcntlCmd, OpenFlags, AT_FDCWD};
use crate::{Personality, Syscall, Sysno};

/// What a converted call shows where the other personality's form takes an
/// address that the caller's has no counterpart for: the C library of the
/// other architecture would point at a structure of its own there. No
/// process has memory at this address.
pub const NO_ADDRESS: u64 = u64::MAX;

const FDCWD: u64 = AT_FDCWD as i64 as u64;
/// `CLOCK_REALTIME`.
const REALTIME: u64 = 0;
/// `ITIMER_REAL`.
const ITIMER_REAL: u64 = 0;
/// The size of the kernel's signal set, which the C library passes along
/// with a mask.
const SIGSET_SIZE: u64 = 8;

impl Personality {
    /// The call `nr` with `args`, which this personality makes, as `other`
    /// would make it: `other`'s number for the same call, and the arguments
    /// in the order and encoding that `other` gives them. Addresses stay as
    /// they are.
    ///
    /// `None` for a number this personality does not define and for a call
    /// that `other` has nothing like.
    pub fn convert_syscall(
        self,
        other: Personality,
        nr: u64,
        args: [u64; 6],
    ) -> Option<(u32, [u64; 6])> {
        let sysno = self.sysno(nr as u32)?;
        if self == other {
            return Some((nr as u32, args));
        }
        let Syscall { sysno, mut args } = self.fold(sysno, args);
        if let Some(slot) = open_flags(sysno, &args) {
            let flags = OpenFlags::decode(self, args[slot] as u32).encode(other);
            args[slot] = args[slot] & !u64::from(u32::MAX) | u64::from(flags);
        }
        let (sysno, mut args) = match other.syscall_number(sysno) {
            Some(_) => (sysno, args),
            None => lower(sysno, args)?,
        };
        if sysno == Sysno::clone && other == Personality::LinuxAarch64 {
            let [flags, stack, parent_tid, child_tid, tls, _] = args;
            args = [flags, stack, parent_tid, tls, child_tid, 0];
        }
        Some((other.syscall_number(sysno)?, args))
    }
}

/// Which argument of canonical call `sysno` holds `O_*` flags, whose bits
/// differ between personalities. These are the calls whose handlers take
/// them with [`OpenFlags::decode`].
fn open_flags(sysno: Sysno, args: &[u64; 6]) -> Option<usize> {
    match sysno {
        Sysno::openat | Sysno::open_by_handle_at | Sysno::dup3 => Some(2),
        Sysno::pipe2 => Some(1),
        Sysno::fcntl if args[1] as u32 == FcntlCmd::F_SETFL.0 => Some(2),
        _ => None,
    }
}

/// The calls that a personality without canonical call `sysno` makes in its
/// place, as its C library does for the function of that name. `None` for a
/// call that has no counterpart: one about the registers or the descriptor
/// tables of `x86_64`, and ones that Linux keeps only for old programs or
/// never implemented.
fn lower(sysno: Sysno, args: [u64; 6]) -> Option<(Sysno, [u64; 6])> {
    let [a0, a1, a2, a3, a4, _] = args;
    let lowered = match sysno {
        Sysno::poll => {
            let timeout = if (a2 as i32) < 0 { 0 } else { NO_ADDRESS };
            (Sysno::ppoll, [a0, a1, timeout, 0, SIGSET_SIZE, 0])
        }
        Sysno::select => (Sysno::pselect6, [a0, a1, a2, a3, a4, 0]),
        Sysno::epoll_wait => (Sysno::epoll_pwait, [a0, a1, a2, a3, 0, SIGSET_SIZE]),
        Sysno::pause => (Sysno::ppoll, [0; 6]),
        Sysno::dup2 if a0 as u32 == a1 as u32 => {
            (Sysno::fcntl, [a0, FcntlCmd::F_GETFL.0.into(), 0, 0, 0, 0])
        }
        Sysno::dup2 => (Sysno::dup3, [a0, a1, 0, 0, 0, 0]),
        Sysno::getdents => (Sysno::getdents64, [a0, a1, a2, 0, 0, 0]),
        Sysno::time => (Sysno::clock_gettime, [REALTIME, a0, 0, 0, 0, 0]),
        Sysno::alarm => (
            Sysno::setitimer,
            [ITIMER_REAL, NO_ADDRESS, NO_ADDRESS, 0, 0, 0],
        ),
        Sysno::utime | Sysno::utimes => (Sysno::utimensat, [FDCWD, a0, a1, 0, 0, 0]),
        Sysno::futimesat => (Sysno::utimensat, [a0, a1, a2, 0, 0, 0]),
        _ => return None,
    };
    Some(lowered)
}
