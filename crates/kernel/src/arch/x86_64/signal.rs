//! The `x86_64` Linux signal frame, `struct rt_sigframe`:
//!
//! ```text
//! sp ->  pretcode     the restorer, which the handler's `ret` pops
//!        ucontext     uc_flags, uc_link, uc_stack, sigcontext, uc_sigmask
//!        siginfo
//!        ...
//!        fpstate      512-byte FXSAVE image, 64-byte aligned
//! ```
//!
//! The stack pointer the handler starts with is 8 below a multiple of 16,
//! as after a `call`. The frame starts 128 bytes below the interrupted
//! stack pointer, past the red zone, unless it goes on the alternate
//! signal stack.

use core::sync::atomic::{AtomicU32, Ordering};

use abi::{
    x86_64::{Fpstate, Sigcontext, Ucontext},
    Errno, Pod, SigactionFlags, Siginfo, Signal,
};

use super::{
    gdt::{USER_CODE_SELECTOR, USER_DATA_SELECTOR},
    user::{TrapFrame, UserContext, RFLAGS_DF, RFLAGS_RF, RFLAGS_TF},
    X86_64,
};
use crate::{
    arch::{contract::user::User, SignalDelivery, SignalReturn},
    mm::{user::AddressSpace, VirtAddr, USER_END},
};

const RED_ZONE: u64 = 128;
const FPSTATE_SIZE: u64 = size_of::<Fpstate>() as u64;
/// `pretcode`, `uc` and `info`.
const FRAME_SIZE: u64 = (8 + size_of::<Ucontext>() + size_of::<Siginfo>()) as u64;
const UCONTEXT_OFFSET: u64 = 8;
const INFO_OFFSET: u64 = UCONTEXT_OFFSET + size_of::<Ucontext>() as u64;
/// `UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS`: the frame saves `ss`, and
/// `rt_sigreturn` restores it. Without XSAVE there is no `UC_FP_XSTATE`.
const UC_FLAGS: u64 = 0x2 | 0x4;
/// The flags `rt_sigreturn` takes from the frame: AC, OF, DF, TF, SF, ZF,
/// AF, PF, CF and RF.
const RFLAGS_USER: u64 = 0x5_0dd5;
/// The `MXCSR_MASK` of a CPU whose FXSAVE image leaves the field zero.
const MXCSR_MASK_DEFAULT: u32 = 0xffbf;

/// Refuses a program counter past the user half. `iretq` to one that is
/// not canonical faults in the kernel, after the switch back to the user
/// GS base, so no frame may carry one to user mode.
fn check_user_pc(pc: u64) -> Result<(), Errno> {
    if pc < USER_END {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

fn copy_out(space: &mut AddressSpace, address: u64, bytes: &[u8]) -> Result<(), Errno> {
    space.copy_to_user(VirtAddr::new(address), bytes)
}

fn read<T: Pod>(space: &mut AddressSpace, address: u64) -> Result<T, Errno> {
    let mut value = T::zeroed();
    // SAFETY: `T` is `Pod`, so any bytes written over it form a valid value.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut((&raw mut value).cast::<u8>(), size_of::<T>()) };
    space.copy_from_user(VirtAddr::new(address), bytes)?;
    Ok(value)
}

pub(super) fn push(
    frame: &mut TrapFrame,
    space: &mut AddressSpace,
    delivery: &SignalDelivery,
) -> Result<(), Errno> {
    let action = &delivery.action;
    // `x86_64` has no kernel-provided return path: the C library names
    // one, as Linux requires.
    if action.sa_flags & SigactionFlags::SA_RESTORER.0 == 0 {
        return Err(Errno::EFAULT);
    }
    check_user_pc(action.sa_handler)?;
    let top = delivery
        .stack_top
        .unwrap_or(frame.rsp.wrapping_sub(RED_ZONE));
    let fpstate = top.checked_sub(FPSTATE_SIZE).ok_or(Errno::EFAULT)? & !63;
    let base = ((fpstate.checked_sub(FRAME_SIZE).ok_or(Errno::EFAULT)? + 8) & !15) - 8;

    let mut context = X86_64::new_user_context();
    // SAFETY: `context` is a local nothing else touches.
    unsafe { X86_64::save_user_context(&mut context) };
    let fxsave = context.fxsave_mut();
    fxsave[464..].fill(0);

    let ucontext = Ucontext {
        uc_flags: UC_FLAGS,
        uc_link: 0,
        uc_stack: delivery.altstack,
        uc_mcontext: Sigcontext {
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r11: frame.r11,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
            rdi: frame.rdi,
            rsi: frame.rsi,
            rbp: frame.rbp,
            rbx: frame.rbx,
            rdx: frame.rdx,
            rax: frame.rax,
            rcx: frame.rcx,
            rsp: frame.rsp,
            rip: frame.rip,
            eflags: frame.rflags,
            cs: frame.cs as u16,
            gs: 0,
            fs: 0,
            ss: frame.ss as u16,
            err: frame.error_code,
            trapno: frame.vector,
            oldmask: delivery.mask,
            cr2: fault_address(&delivery.info),
            fpstate,
            reserved1: [0; 8],
        },
        uc_sigmask: delivery.mask,
    };
    copy_out(space, fpstate, context.fxsave_mut())?;
    copy_out(space, base, &action.sa_restorer.to_ne_bytes())?;
    copy_out(space, base + UCONTEXT_OFFSET, ucontext.as_bytes())?;
    copy_out(space, base + INFO_OFFSET, delivery.info.as_bytes())?;

    frame.rdi = delivery.info.si_signo as u64;
    frame.rsi = base + INFO_OFFSET;
    frame.rdx = base + UCONTEXT_OFFSET;
    frame.rax = 0;
    frame.rsp = base;
    frame.rip = action.sa_handler;
    frame.rflags &= !(RFLAGS_TF | RFLAGS_DF | RFLAGS_RF);
    frame.cs = u64::from(USER_CODE_SELECTOR);
    frame.ss = u64::from(USER_DATA_SELECTOR);
    // The handler starts with a clean FPU, as on Linux.
    let fresh = X86_64::new_user_context();
    // SAFETY: `fresh` is a local; restoring it keeps the TLS base the
    // task already has.
    unsafe { X86_64::restore_user_context(&fresh.with_tls(X86_64::tls())) };
    Ok(())
}

pub(super) fn pop(frame: &mut TrapFrame, space: &mut AddressSpace) -> Result<SignalReturn, Errno> {
    // The handler's `ret` popped `pretcode`.
    let base = frame.rsp.wrapping_sub(8);
    let ucontext: Ucontext = read(space, base + UCONTEXT_OFFSET)?;
    let sc = ucontext.uc_mcontext;
    check_user_pc(sc.rip)?;

    let mut context = X86_64::new_user_context();
    if sc.fpstate != 0 {
        let fxsave = context.fxsave_mut();
        space.copy_from_user(VirtAddr::new(sc.fpstate), fxsave)?;
        // Reserved MXCSR bits would fault in FXRSTOR.
        let mut mxcsr = u32::from_le_bytes(fxsave[24..28].try_into().expect("4 bytes"));
        mxcsr &= mxcsr_mask();
        fxsave[24..28].copy_from_slice(&mxcsr.to_le_bytes());
    }

    frame.r8 = sc.r8;
    frame.r9 = sc.r9;
    frame.r10 = sc.r10;
    frame.r11 = sc.r11;
    frame.r12 = sc.r12;
    frame.r13 = sc.r13;
    frame.r14 = sc.r14;
    frame.r15 = sc.r15;
    frame.rdi = sc.rdi;
    frame.rsi = sc.rsi;
    frame.rbp = sc.rbp;
    frame.rbx = sc.rbx;
    frame.rdx = sc.rdx;
    frame.rax = sc.rax;
    frame.rcx = sc.rcx;
    frame.rsp = sc.rsp;
    frame.rip = sc.rip;
    frame.rflags = (frame.rflags & !RFLAGS_USER) | (sc.eflags & RFLAGS_USER);
    frame.cs = u64::from(USER_CODE_SELECTOR);
    frame.ss = u64::from(USER_DATA_SELECTOR);
    frame.orig_rax = u64::MAX;
    // SAFETY: `context` is a local; it keeps the TLS base the task has.
    unsafe { X86_64::restore_user_context(&context.with_tls(X86_64::tls())) };
    Ok(SignalReturn {
        mask: ucontext.uc_sigmask,
        altstack: ucontext.uc_stack,
    })
}

/// The `MXCSR` bits this CPU implements, from the `MXCSR_MASK` field of
/// an FXSAVE image, read once.
fn mxcsr_mask() -> u32 {
    static MASK: AtomicU32 = AtomicU32::new(0);
    match MASK.load(Ordering::Relaxed) {
        0 => {
            let mut context = X86_64::new_user_context();
            // SAFETY: `context` is a local nothing else touches.
            unsafe { X86_64::save_user_context(&mut context) };
            let mask =
                match u32::from_le_bytes(context.fxsave_mut()[28..32].try_into().expect("4 bytes"))
                {
                    0 => MXCSR_MASK_DEFAULT,
                    mask => mask,
                };
            MASK.store(mask, Ordering::Relaxed);
            mask
        }
        mask => mask,
    }
}

/// `cr2` of the frame: the faulting address of a memory fault.
fn fault_address(info: &Siginfo) -> u64 {
    match Signal(info.si_signo as u32) {
        Signal::SIGSEGV | Signal::SIGBUS => info._sifields[0],
        _ => 0,
    }
}

impl UserContext {
    fn fxsave_mut(&mut self) -> &mut [u8; 512] {
        &mut self.fxsave
    }

    fn with_tls(mut self, tls: u64) -> UserContext {
        self.tls = tls;
        self
    }
}
