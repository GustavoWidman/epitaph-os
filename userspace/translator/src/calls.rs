//! The kernel decodes the program's Linux call numbers and arguments.
use crate::{ABI, GUEST, SP};
use abi::Sysno;
use epitaph::{translation::program_call, Error};
use translate::{Arch, State};

pub fn handle(s: &mut State) {
    let (number, mut args) = match GUEST {
        Arch::X86 => (s.r[0], [7, 6, 2, 10, 8, 9].map(|r| s.r[r])),
        Arch::Arm => (s.r[8], [0, 1, 2, 3, 4, 5].map(|r| s.r[r])),
    };
    let number = number as u32;
    let op = ABI.sysno(number);
    if op == Some(Sysno::sigaltstack) {
        args[2] = s.r[SP];
    }
    // A private file mapping need not observe the file changing. Shared
    // mappings and kernel-owned rings introduce another memory observer.
    let shares = match op {
        Some(Sysno::mmap) => args[3] & u64::from(abi::MapFlags::MAP_SHARED.0) != 0,
        Some(Sysno::shmat | Sysno::io_setup) => true,
        Some(Sysno::io_uring_setup) => crate::access::value::<abi::uring::Params>(args[1])
            .is_some_and(|p| p.flags & abi::uring::IORING_SETUP_NO_MMAP != 0),
        _ => false,
    };
    if shares {
        crate::dispatch::share();
    }
    // A pipe or socket can consume data before the kernel encounters a
    // protected destination. Release known output buffers before the read.
    if matches!(op, Some(Sysno::read | Sysno::pread64 | Sysno::recvfrom)) {
        crate::dispatch::unprotect(args[1], args[2]);
    }
    let result = match op {
        Some(Sysno::rt_sigreturn) => return crate::signal::restore(s),
        Some(Sysno::arch_prctl) => match args[0] {
            0x1002 if args[1] < epitaph::translation::START => {
                s.tls = args[1];
                Ok(0)
            }
            0x1003 if crate::access::write(args[1], &s.tls) => Ok(0),
            0x1003 => Err(Error(14)),
            _ => Err(Error(22)),
        },
        Some(op @ (Sysno::fork | Sysno::clone | Sysno::clone3 | Sysno::vfork)) => {
            crate::process::create(s, op, args)
        }
        Some(
            op @ (Sysno::mmap
            | Sysno::mprotect
            | Sysno::pkey_mprotect
            | Sysno::munmap
            | Sysno::mremap),
        ) => crate::dispatch::change(op, number.into(), args),
        None => Err(Error(38)),
        // SAFETY: the kernel consumes the program's register arguments.
        // Calls that replace the translator's stack are handled separately.
        _ => unsafe {
            let result = program_call(number.into(), args);
            if result == Err(Error(14))
                && crate::dispatch::unprotect(0, epitaph::translation::START)
            {
                program_call(number.into(), args)
            } else {
                result
            }
        },
    };
    if result == Err(Error(epitaph::translation::INTERRUPTED)) {
        return crate::signal::deliver(s, None);
    }
    s.r[0] = result.unwrap_or_else(|e| (-i64::from(e.0)) as u64);
}
