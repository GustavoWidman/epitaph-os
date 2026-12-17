//! The kernel owns signal selection, dispositions, masks and restart policy.
//! Only the translator knows the program registers and its frame layout.
use crate::{access, thread::Thread, ABI, GUEST, SP};
use abi::{Pod, SigactionFlags, Siginfo, Sysno};
use epitaph::translation::{self, Delivery};
use translate::{Arch, State};

#[cfg(target_arch = "aarch64")]
#[path = "signal/x86.rs"]
mod frame;
#[cfg(target_arch = "x86_64")]
#[path = "signal/arm.rs"]
mod frame;

fn fault_address(d: &Delivery) -> u64 {
    match d.info.si_signo {
        7 | 11 => d.info._sifields[0],
        _ => 0,
    }
}

pub fn fault(signo: i32, address: u64) -> Siginfo {
    let mut info = Siginfo {
        si_signo: signo,
        si_code: 1,
        ..Siginfo::zeroed()
    };
    info._sifields[0] = address;
    info
}

pub fn deliver(s: &mut State, raised: Option<&Siginfo>) {
    Thread::acknowledge();
    let (has, d) = translation::signal(raised, s.r[SP]).unwrap();
    match d.call {
        translation::FAILS => s.r[0] = (-4_i64) as u64,
        translation::REPEATS | translation::RESUMES => {
            if d.call == translation::RESUMES {
                let index = if GUEST == Arch::X86 { 0 } else { 8 };
                s.r[index] = u64::from(ABI.syscall_number(Sysno::restart_syscall).unwrap());
            }
            s.pc = s.pc.wrapping_sub(if GUEST == Arch::X86 { 2 } else { 4 });
        }
        _ => {}
    }
    if has && frame::push(s, &d).is_none() {
        if d.info.si_signo == 11 {
            crate::system::fatal(11, s.r[SP])
        }
        deliver(s, Some(&fault(11, s.r[SP])));
    }
}

pub fn restore(s: &mut State) {
    if frame::pop(s).is_none() {
        deliver(s, Some(&fault(11, s.r[SP])))
    }
}
