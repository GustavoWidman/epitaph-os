//! The `x86_64` Linux signal frame, `struct rt_sigframe`:
//!
//! ```text
//! sp ->  pretcode     the restorer, which the handler's `ret` pops
//!        ucontext     uc_flags, uc_link, uc_stack, sigcontext, uc_sigmask
//!        siginfo
//!        ...
//!        fpstate      XSAVE image, 64-byte aligned, and a magic word;
//!                     without XSAVE a 512-byte FXSAVE image
//! ```
//!
//! The stack pointer the handler starts with is 8 below a multiple of 16,
//! as after a `call`. The frame starts 128 bytes below the interrupted
//! stack pointer, past the red zone, unless it goes on the alternate
//! signal stack.

use abi::{
    x86_64::{Fpstate, FpxSwBytes, Sigcontext, Ucontext, FP_XSTATE_MAGIC1, FP_XSTATE_MAGIC2},
    Errno, Pod, SigactionFlags, Siginfo, Signal,
};

use ptrace::xsave::{self, FXSAVE_SIZE, SSE, X87};

use super::{
    fpu::{self, Area},
    gdt::{USER_CODE_SELECTOR, USER_DATA_SELECTOR},
    user::{TrapFrame, RFLAGS_DF, RFLAGS_RF, RFLAGS_TF},
};
use crate::{
    arch::{SignalDelivery, SignalReturn},
    mm::USER_END,
    process::signal::SS_ONSTACK,
    uaccess::{copy_from_user, copy_to_user, read, write},
};

const RED_ZONE: u64 = 128;
/// `pretcode`, `uc` and `info`.
const FRAME_SIZE: u64 = (8 + size_of::<Ucontext>() + size_of::<Siginfo>()) as u64;
const UCONTEXT_OFFSET: u64 = 8;
const INFO_OFFSET: u64 = UCONTEXT_OFFSET + size_of::<Ucontext>() as u64;
/// Where `struct _fpstate_64` describes the image that it starts.
const NOTE: core::ops::Range<usize> = FXSAVE_SIZE - size_of::<FpxSwBytes>()..FXSAVE_SIZE;
/// The frame has an XSAVE image.
const UC_FP_XSTATE: u64 = 0x1;
/// `UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS`: the frame saves `ss`, and
/// `rt_sigreturn` restores it.
const UC_FLAGS: u64 = 0x2 | 0x4;
/// The flags `rt_sigreturn` takes from the frame: AC, OF, DF, TF, SF, ZF,
/// AF, PF, CF and RF.
const RFLAGS_USER: u64 = 0x5_0dd5;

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

/// The size of the image of the registers in a frame.
fn fpstate_size() -> u64 {
    let size = fpu::layout().map_or(FXSAVE_SIZE, |layout| layout.size() + size_of::<u32>());
    size as u64
}

/// What a stack needs for a frame, whatever it is aligned to.
pub(super) fn least_stack() -> u64 {
    (FRAME_SIZE + 15 + fpstate_size() + 63).next_multiple_of(16)
}

pub(super) fn push(frame: &mut TrapFrame, delivery: &SignalDelivery) -> Result<(), Errno> {
    let action = &delivery.action;
    // `x86_64` has no kernel-provided return path: the C library names
    // one, as Linux requires.
    if action.sa_flags & SigactionFlags::SA_RESTORER.0 == 0 {
        return Err(Errno::EFAULT);
    }
    check_user_pc(action.sa_handler).map_err(|_| Errno::EINVAL)?;
    let top = delivery
        .stack_top
        .unwrap_or(frame.rsp.wrapping_sub(RED_ZONE));
    let fpstate = top.checked_sub(fpstate_size()).ok_or(Errno::EFAULT)? & !63;
    let base = ((fpstate.checked_sub(FRAME_SIZE).ok_or(Errno::EFAULT)? + 8) & !15) - 8;
    let altstack = &delivery.altstack;
    let is_there = delivery.stack_top.is_some() || altstack.ss_flags & SS_ONSTACK != 0;
    if is_there && base <= altstack.ss_sp {
        return Err(Errno::EFAULT);
    }

    let mut registers = Area::current();
    let image = registers.bytes_mut();
    let mut uc_flags = UC_FLAGS;
    let mut size = FXSAVE_SIZE;
    if let Some(layout) = fpu::layout() {
        uc_flags |= UC_FP_XSTATE;
        size = layout.size();
        let note = FpxSwBytes {
            magic1: FP_XSTATE_MAGIC1,
            extended_size: fpstate_size() as u32,
            xfeatures: layout.features(),
            xstate_size: size as u32,
            padding: [0; 7],
        };
        image[NOTE].copy_from_slice(note.as_bytes());
        // Programs that know only these change them without a look here.
        xsave::set_features(image, xsave::features_of(image) | X87 | SSE);
        write(fpstate + size as u64, &FP_XSTATE_MAGIC2)?;
    }

    let ucontext = Ucontext {
        uc_flags,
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
    copy_to_user(fpstate, &image[..size])?;
    write(base, &action.sa_restorer)?;
    write(base + UCONTEXT_OFFSET, &ucontext)?;
    write(base + INFO_OFFSET, &delivery.info)?;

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
    fpu::reset();
    Ok(())
}

pub(super) fn pop(frame: &mut TrapFrame) -> Result<SignalReturn, Errno> {
    // The handler's `ret` popped `pretcode`.
    let base = frame.rsp.wrapping_sub(8);
    // The program may have put its stack pointer anywhere.
    base.checked_add(FRAME_SIZE).ok_or(Errno::EFAULT)?;
    let ucontext: Ucontext = read(base + UCONTEXT_OFFSET)?;
    let sc = ucontext.uc_mcontext;
    check_user_pc(sc.rip)?;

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
    let registers = match sc.fpstate {
        0 => Area::new(),
        fpstate => read_registers(fpstate)?,
    };
    registers.load();
    Ok(SignalReturn {
        mask: ucontext.uc_sigmask,
        altstack: ucontext.uc_stack,
    })
}

/// The registers that a signal frame has at `fpstate`. Those that it leaves
/// out are as in a new program.
fn read_registers(fpstate: u64) -> Result<Area, Errno> {
    let mut area = Area::new();
    let image = area.bytes_mut();
    let Fpstate { sw_reserved, .. } = read(fpstate)?;
    let FpxSwBytes {
        magic1,
        extended_size,
        xfeatures,
        xstate_size,
        ..
    } = sw_reserved;
    let layout = fpu::layout().filter(|layout| {
        let sizes = xsave::LEAST_SIZE..=layout.size().min(extended_size as usize);
        magic1 == FP_XSTATE_MAGIC1 && sizes.contains(&(xstate_size as usize))
    });
    // A program may have copied what `FXSAVE` knows and nothing else.
    let magic2 = layout.map(|_| read::<u32>(fpstate.wrapping_add(u64::from(xstate_size))));
    let there = match (layout, magic2.transpose()?) {
        (Some(layout), Some(FP_XSTATE_MAGIC2)) => {
            copy_from_user(fpstate, &mut image[..xstate_size as usize])?;
            if !layout.has_header_of(image) {
                return Err(Errno::EFAULT);
            }
            xsave::features_of(image) & xfeatures
        }
        _ => {
            copy_from_user(fpstate, &mut image[..FXSAVE_SIZE])?;
            X87 | SSE
        }
    };
    xsave::set_features(image, there);
    match xsave::is_mxcsr(image, fpu::mxcsr_mask()) {
        true => Ok(area),
        false => Err(Errno::EFAULT),
    }
}

/// `cr2` of the frame: the faulting address of a memory fault.
fn fault_address(info: &Siginfo) -> u64 {
    match Signal(info.si_signo as u32) {
        Signal::SIGSEGV | Signal::SIGBUS => info._sifields[0],
        _ => 0,
    }
}
