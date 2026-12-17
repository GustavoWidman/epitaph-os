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
    let prepared = op.is_some_and(|op| prepare_outputs(op, args));
    let result = match op {
        Some(Sysno::rt_sigreturn) => return crate::signal::restore(s),
        Some(Sysno::arch_prctl) => match args[0] {
            0x1001 | 0x1002 if args[1] >= epitaph::translation::START => Err(Error(1)),
            0x1001 => {
                s.r[translate::X86_GS as usize] = args[1];
                Ok(0)
            }
            0x1002 => {
                s.tls = args[1];
                Ok(0)
            }
            0x1003 if crate::access::write(args[1], &s.tls) => Ok(0),
            0x1004 if crate::access::write(args[1], &s.r[translate::X86_GS as usize]) => Ok(0),
            0x1003 | 0x1004 => Err(Error(14)),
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
            // A prepared receive may already have consumed a message
            // when a different pointer faults. Never issue it twice.
            if !prepared
                && result == Err(Error(14))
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

fn vectors(base: u64, count: u64) {
    for i in 0..count.min(1024) {
        let Some(v) = crate::access::value::<abi::Iovec>(base.saturating_add(i * 16)) else {
            break;
        };
        crate::dispatch::unprotect(v.iov_base, v.iov_len);
    }
}

fn prepare_outputs(op: Sysno, [a, b, c, d, e, f]: [u64; 6]) -> bool {
    use crate::{access::value, dispatch::unprotect};
    match op {
        Sysno::read | Sysno::pread64 | Sysno::recvfrom => {
            unprotect(b, c);
            if op == Sysno::recvfrom && e != 0 {
                unprotect(f, 4);
                if let Some(len) = value::<u32>(f) {
                    unprotect(e, len.into());
                }
            }
        }
        Sysno::readv | Sysno::preadv | Sysno::preadv2 | Sysno::vmsplice => vectors(b, c),
        Sysno::recvmsg | Sysno::recvmmsg => {
            let multiple = op == Sysno::recvmmsg;
            let count = if multiple { c.min(1024) } else { 1 };
            if multiple {
                unprotect(e, 16);
            }
            for i in 0..count {
                let header = b.saturating_add(i * 64);
                unprotect(header, if multiple { 64 } else { 56 });
                let Some(m) = value::<abi::Msghdr>(header) else {
                    break;
                };
                unprotect(m.msg_name, m.msg_namelen.into());
                unprotect(m.msg_control, m.msg_controllen);
                vectors(m.msg_iov, m.msg_iovlen);
            }
        }
        Sysno::splice => {
            unprotect(b, 8);
            unprotect(d, 8);
        }
        // Ring entries can name registered buffers indirectly.
        Sysno::io_uring_enter | Sysno::io_uring_register | Sysno::io_uring_setup => {
            unprotect(0, epitaph::translation::START);
        }
        Sysno::getrandom => {
            unprotect(a, b);
        }
        _ => return false,
    }
    true
}
