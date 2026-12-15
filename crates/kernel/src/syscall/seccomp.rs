//! `seccomp`, and what it does to the calls of a thread it limits.

use ::cred::Capability;
use abi::{Errno, Personality, Signal, Sysno};
use bpf::{Instruction, Program, SeccompData, MAX_INSTRUCTIONS};

use super::Result;
use crate::{
    arch::{TrapFrame, UserFrame},
    kprintln,
    process::{
        self, current,
        seccomp::{self, Action, Mode, Refusal},
        signal, ExitStatus,
    },
    uaccess,
};

const SET_MODE_STRICT: u32 = 0;
const SET_MODE_FILTER: u32 = 1;
const GET_ACTION_AVAIL: u32 = 2;

const FLAG_TSYNC: u64 = 1;
const FLAG_LOG: u64 = 2;
const FLAG_SPEC_ALLOW: u64 = 4;
const FLAG_TSYNC_ESRCH: u64 = 16;

/// `si_code` of the `SIGSYS` a filter asks for.
const SYS_SECCOMP: i32 = 1;

pub fn seccomp(operation: u32, flags: u64, argument: u64) -> Result {
    match operation {
        SET_MODE_STRICT if flags == 0 && argument == 0 => strict(),
        SET_MODE_FILTER => filter(flags, argument),
        GET_ACTION_AVAIL if flags == 0 => {
            let action: u32 = uaccess::read(argument)?;
            match seccomp::knows_action(action) {
                true => Ok(0),
                false => Err(Errno::EOPNOTSUPP),
            }
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `PR_SET_SECCOMP`.
pub fn set_mode(mode: u64, argument: u64) -> Result {
    match mode {
        1 => strict(),
        2 => filter(0, argument),
        _ => Err(Errno::EINVAL),
    }
}

fn strict() -> Result {
    seccomp::enter_strict()?;
    Ok(0)
}

fn filter(flags: u64, argument: u64) -> Result {
    // Nothing here speculates past a filter, and what a filter does to a
    // call is on the console with or without the flag that asks for it.
    let known = FLAG_TSYNC | FLAG_LOG | FLAG_SPEC_ALLOW | FLAG_TSYNC_ESRCH;
    if flags & !known != 0 {
        return Err(Errno::EINVAL);
    }
    let program = read_program(argument)?;
    match seccomp::add_filter(program, flags & FLAG_TSYNC != 0) {
        Ok(()) => Ok(0),
        Err(Refusal::Error(err)) => Err(err),
        Err(Refusal::Thread(_)) if flags & FLAG_TSYNC_ESRCH != 0 => Err(Errno::ESRCH),
        Err(Refusal::Thread(tid)) => Ok(tid as u64),
    }
}

/// Reads and checks a `struct sock_fprog`. A filter could trick a program
/// with more privileges than its caller, so the caller must have given
/// those up or hold `CAP_SYS_ADMIN`.
fn read_program(address: u64) -> Result<Program> {
    let [len, instructions]: [u64; 2] = uaccess::read(address)?;
    let len = usize::from(len as u16);
    if len == 0 || len > MAX_INSTRUCTIONS {
        return Err(Errno::EINVAL);
    }
    if !current().thread().no_new_privs() && !process::capable(Capability::SysAdmin) {
        return Err(Errno::EACCES);
    }
    let bytes = uaccess::read_vec(instructions, len * Instruction::SIZE)?;
    let (chunks, _) = bytes.as_chunks();
    let instructions: alloc::vec::Vec<Instruction> =
        chunks.iter().copied().map(Instruction::decode).collect();
    Program::for_seccomp(&instructions).map_err(|_| Errno::EINVAL)
}

/// Whether the call in `frame` may run. When not, `frame` is ready to go
/// back to the thread, if there is still one to go back to.
#[cold]
pub fn check(personality: Personality, frame: &mut TrapFrame, mode: Mode) -> bool {
    let number = frame.syscall_number() as u32;
    let action = match mode {
        Mode::Disabled => Action::Allow,
        Mode::Strict => {
            let call = personality
                .decode_syscall(number.into(), frame.syscall_args())
                .map(|call| call.sysno);
            if let Ok(Sysno::read | Sysno::write | Sysno::exit | Sysno::rt_sigreturn) = call {
                return true;
            }
            process::exit_thread(ExitStatus::Killed {
                signal: Signal::SIGKILL,
                core: false,
            });
        }
        Mode::Filter => current()
            .thread()
            .judge(&describe(personality, number, frame)),
    };
    match action {
        Action::Allow => return true,
        Action::Log => {
            report(number, "is logged");
            return true;
        }
        Action::Fail(errno) => frame.set_return(-i64::from(errno) as u64),
        Action::Trap(data) => {
            // The handler finds the registers as they were at the call.
            frame.restore_return();
            let mut info = signal::info_fault(Signal::SIGSYS, SYS_SECCOMP, frame.pc());
            info.si_errno = data.into();
            info._sifields[1] = u64::from(number) | u64::from(audit_arch(personality)) << 32;
            signal::force(info);
        }
        Action::KillThread if process_has_others() => {
            report(number, "ends its thread");
            process::exit_thread(ExitStatus::Killed {
                signal: Signal::SIGSYS,
                core: false,
            })
        }
        Action::KillThread | Action::KillProcess => {
            report(number, "ends its process");
            let core = current().process().dumps_core();
            process::exit_group(ExitStatus::Killed {
                signal: Signal::SIGSYS,
                core,
            })
        }
    }
    false
}

fn process_has_others() -> bool {
    current()
        .process()
        .with_threads(|threads| threads.len() > 1)
}

/// `AUDIT_ARCH_*`: the ELF machine, 64 bits, little-endian.
fn audit_arch(personality: Personality) -> u32 {
    match personality {
        Personality::LinuxX86_64 => 0xc000_003e,
        Personality::LinuxAarch64 => 0xc000_00b7,
    }
}

fn describe(personality: Personality, number: u32, frame: &TrapFrame) -> SeccompData {
    let halves = |value: u64| [value as u32, (value >> 32) as u32];
    let [pc_low, pc_high] = halves(frame.pc());
    let mut data = [0; 16];
    data[..4].copy_from_slice(&[number, audit_arch(personality), pc_low, pc_high]);
    for (words, argument) in data[4..].chunks_exact_mut(2).zip(frame.syscall_args()) {
        words.copy_from_slice(&halves(argument));
    }
    data
}

/// Says on the console what a filter did, a few times a second at most: a
/// process could ask for a line with every call.
fn report(number: u32, what: &str) {
    use core::sync::atomic::{AtomicU64, Ordering};

    const PER_SECOND: u64 = 5;
    static SECOND: AtomicU64 = AtomicU64::new(0);
    static LINES: AtomicU64 = AtomicU64::new(0);
    let now = crate::time::now().as_nanos() / 1_000_000_000;
    if SECOND.swap(now, Ordering::Relaxed) != now {
        LINES.store(0, Ordering::Relaxed);
    }
    if LINES.fetch_add(1, Ordering::Relaxed) < PER_SECOND {
        let pid = current().process().pid();
        kprintln!("Epitaph seccomp pid={pid} system call {number} {what}");
    }
}
