//! Epitaph enters here with the program and its interpreter in place.
#![no_std]
#![no_main]

extern crate alloc;

mod access;
mod archive;
mod arena;
mod cache;
mod calls;
mod dispatch;
mod heap;
mod intrinsics;
mod lock;
mod mappings;
mod process;
mod recover;
mod signal;
mod sources;
mod start;
mod system;
mod thread;
mod vdso;

use abi::Personality;
use thread::{Thread, Trap};
use translate::{Arch, Exit};

epitaph::native!();

#[cfg(target_arch = "aarch64")]
const HOST: Arch = Arch::Arm;
#[cfg(target_arch = "x86_64")]
const HOST: Arch = Arch::X86;
const GUEST: Arch = match HOST {
    Arch::Arm => Arch::X86,
    Arch::X86 => Arch::Arm,
};
const ABI: Personality = match GUEST {
    Arch::Arm => Personality::LinuxAarch64,
    Arch::X86 => Personality::LinuxX86_64,
};
const SP: usize = match GUEST {
    Arch::Arm => 31,
    Arch::X86 => 4,
};

const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;

#[panic_handler]
fn panic(message: &core::panic::PanicInfo<'_>) -> ! {
    system::log(format_args!("translator: {message}\n"));
    system::fatal(6, 0)
}

// SAFETY: _start has no caller. Pass the untouched kernel stack as
// argument zero and start Rust with the machine's C stack alignment.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".global _start","_start:","mov x0, sp","b {boot}",boot=sym boot);
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".global _start","_start:","mov rdi,rsp","and rsp,-16","call {boot}",boot=sym boot);

extern "C" fn boot(sp: *mut u64) -> ! {
    let start = start::read(sp);
    let ptr = Thread::new(start.state).unwrap();
    dispatch::initialize(
        start.features,
        start.log,
        ptr,
        start.images,
        start.directory,
    );
    let stack = Thread::stack(ptr);
    // SAFETY: the mapping owns a fresh aligned stack. No value from
    // this frame is used once control passes to run.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov sp, {stack}","b {run}",stack=in(reg) stack,in("x0")ptr,run=sym run,options(noreturn));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov rsp, {stack}","call {run}",stack=in(reg) stack,in("rdi")ptr,run=sym run,options(noreturn));
    }
}

extern "C" fn run(thread: &mut Thread) -> ! {
    thread.register();
    dispatch::initial();
    resume(thread)
}

extern "C" fn resume(thread: &mut Thread) -> ! {
    loop {
        let s = &mut thread.state;
        if thread.raised.si_signo != 0 {
            let info = thread.raised;
            thread.raised.si_signo = 0;
            signal::deliver(s, Some(&info));
            continue;
        }
        if Thread::pending() {
            signal::deliver(s, None);
            continue;
        }
        if vdso::handle(s) {
            continue;
        }
        let exit = match dispatch::execute(s, &thread.lookup, &thread.epoch) {
            Ok(exit) => exit,
            Err(signo) => {
                let mut info = signal::fault(signo, s.pc);
                thread.trap = if signo == 11 {
                    // The page can be there without holding code.
                    let present = access::value::<u8>(s.pc).is_some();
                    info.si_code = if present { SEGV_ACCERR } else { SEGV_MAPERR };
                    Trap::fetch(present)
                } else {
                    Trap::INVALID
                };
                signal::deliver(s, Some(&info));
                continue;
            }
        };
        match exit {
            Exit::Trap => calls::handle(s),
            Exit::Breakpoint => {
                let mut trap = signal::fault(5, 0);
                trap.si_code = 128; // SI_KERNEL
                thread.trap = Trap::BREAKPOINT;
                signal::deliver(s, Some(&trap));
            }
            Exit::Counter(register) => {
                let value = system::counter();
                match register {
                    Some(31) => {}
                    Some(dst) => s.r[usize::from(dst)] = value,
                    None => {
                        s.r[0] = value & 0xffff_ffff;
                        s.r[2] = value >> 32;
                    }
                }
            }
            Exit::Flush(register) => {
                dispatch::flush_line(if register == 31 {
                    0
                } else {
                    s.r[usize::from(register)]
                });
            }
            Exit::Divide(d) => {
                if d.complete(s).is_none() {
                    dispatch::divide(s.pc);
                    thread.trap = Trap::DIVIDE;
                    signal::deliver(s, Some(&signal::fault(8, s.pc)))
                }
            }
            Exit::Fma(op) => op.complete(s),
            Exit::X87(op) => op.complete(s),
            _ => {}
        }
    }
}
