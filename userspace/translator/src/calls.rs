//! The temporary supervisor boundary. Use the two number tables, pass
//! identical arguments through unchanged and never translate a structure.

use crate::memory::{self, Arena};
use abi::{Personality, Sysno};
use std::collections::BTreeSet;
use translate::{State, LIMIT};

#[cfg(target_arch = "x86_64")]
const HOST: Personality = Personality::LinuxX86_64;
#[cfg(target_arch = "aarch64")]
const HOST: Personality = Personality::LinuxAarch64;

const ARCH_SET_FS: u64 = 0x1002;
const ENOSYS: i64 = -38;
const EFAULT: i64 = -14;

fn inside(addr: u64, len: u64) -> bool {
    addr < LIMIT && len <= LIMIT - addr
}

pub(crate) fn handle(abi: Personality, s: &mut State, arena: &mut Arena, seen: &mut BTreeSet<u32>) {
    let (nr, args) = match abi {
        Personality::LinuxX86_64 => (s.r[0] as u32, [7, 6, 2, 10, 8, 9].map(|n| s.r[n])),
        Personality::LinuxAarch64 => (s.r[8] as u32, [0, 1, 2, 3, 4, 5].map(|n| s.r[n])),
    };
    let [a, b, c, _, e, _] = args;
    let call = abi.sysno(nr);
    use Sysno::*;
    let result = match call {
        // FS is a guest register. Changing the host FS would lose the
        // runtime's thread pointer.
        Some(arch_prctl) if a == ARCH_SET_FS => {
            s.tls = b;
            0
        }
        Some(op @ (mmap | munmap | brk | mprotect)) => arena.mapping(op, args),
        Some(
            op @ (read | write | writev | exit | exit_group | clock_gettime | getrandom | futex
            | ppoll | set_tid_address | getpid | gettid | sched_yield | close),
        ) => {
            let valid = match op {
                read | write => inside(b, c),
                writev => inside(b, c.saturating_mul(16)),
                ppoll => inside(a, b.saturating_mul(8)) && inside(c, 16) && inside(args[3], 8),
                getrandom => inside(a, b),
                clock_gettime => inside(b, 16),
                set_tid_address => inside(a, 4),
                futex => inside(a, 4) && inside(e, 4),
                _ => true,
            };
            if valid {
                memory::forward(HOST.syscall_number(op).unwrap(), args)
            } else {
                EFAULT
            }
        }
        _ => {
            if seen.insert(nr) {
                if let Some(name) = call {
                    eprintln!("translator: {name:?}: ENOSYS")
                } else {
                    eprintln!("translator: syscall {nr}: ENOSYS")
                }
            }
            ENOSYS
        }
    };
    s.r[0] = result as u64;
}
