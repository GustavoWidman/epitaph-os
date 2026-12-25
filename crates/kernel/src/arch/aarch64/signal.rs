//! The `aarch64` Linux signal frame, `struct rt_sigframe`, and the frame
//! record above it:
//!
//! ```text
//! sp ->  siginfo
//!        ucontext     uc_flags, uc_link, uc_stack, uc_sigmask, sigcontext
//!                     sigcontext.__reserved: fpsimd_context, for a fault
//!                     esr_context, then an empty record that ends the list
//! x29 -> frame record the interrupted x29 and x30, for unwinders
//! ```
//!
//! Every boundary is 16-byte aligned. The handler returns to the action's
//! restorer, or to `__kernel_rt_sigreturn` in the vDSO, as on Linux.

use core::mem::offset_of;

use abi::{
    aarch64::{
        Aarch64Ctx, EsrContext, FpsimdContext, Sigcontext, Ucontext, ESR_MAGIC, FPSIMD_MAGIC,
    },
    Errno, SigactionFlags, SigaltStack, Siginfo, Signal,
};

use super::{
    user::{without_tag, TrapFrame},
    Aarch64,
};
use crate::{
    arch::{contract::user::User, SignalDelivery, SignalReturn},
    process::signal::SI_KERNEL,
    uaccess::{copy_to_user, read, write},
};

const INFO_SIZE: u64 = size_of::<Siginfo>() as u64;
const FRAME_SIZE: u64 = INFO_SIZE + size_of::<Ucontext>() as u64;
const FRAME_RECORD_SIZE: u64 = 16;
const FPSIMD_SIZE: usize = size_of::<FpsimdContext>();
const ESR_SIZE: usize = size_of::<EsrContext>();
/// Where the parts of the frame sit, from the frame base.
const UCONTEXT: u64 = INFO_SIZE;
const UC_STACK: u64 = UCONTEXT + offset_of!(Ucontext, uc_stack) as u64;
const UC_SIGMASK: u64 = UCONTEXT + offset_of!(Ucontext, uc_sigmask) as u64;
const SIGCONTEXT: u64 = UCONTEXT + offset_of!(Ucontext, uc_mcontext) as u64;
const RECORDS: u64 = SIGCONTEXT + offset_of!(Sigcontext, __reserved) as u64;
const RECORDS_SIZE: u64 = size_of::<Ucontext>() as u64 - (RECORDS - UCONTEXT);
/// `sigcontext` up to its records, as words: `fault_address`, `regs`,
/// `sp`, `pc`, `pstate` and padding.
const REGISTER_WORDS: usize = offset_of!(Sigcontext, __reserved) / 8;
const SP: usize = offset_of!(Sigcontext, sp) / 8;
const PC: usize = offset_of!(Sigcontext, pc) / 8;
const PSTATE: usize = offset_of!(Sigcontext, pstate) / 8;
/// The PSTATE bits user code owns: NZCV, DIT and SSBS. Anything else, and
/// any mode but EL0t, cannot come back from a signal frame.
const PSTATE_USER: u64 = 0xf000_0000 | (1 << 24) | (1 << 12);
const PSTATE_MODE: u64 = 0x1f;

/// Writes the frame part by part: the 4 KiB record area is mostly unused,
/// and assembling the whole `rt_sigframe` would cost as much kernel stack.
/// The area past the end marker is left as the stack held it, as on Linux.
pub(super) fn push(frame: &mut TrapFrame, delivery: &SignalDelivery) -> Result<(), Errno> {
    let action = &delivery.action;
    let return_address = if action.sa_flags & SigactionFlags::SA_RESTORER.0 != 0 {
        action.sa_restorer
    } else {
        delivery.sigreturn.ok_or(Errno::EFAULT)?
    };
    let top = delivery.stack_top.unwrap_or(frame.sp);
    let record = top.checked_sub(FRAME_RECORD_SIZE).ok_or(Errno::EFAULT)? & !15;
    let base = record.checked_sub(FRAME_SIZE).ok_or(Errno::EFAULT)? & !15;

    let mut context = Aarch64::new_user_context();
    // SAFETY: `context` is a local nothing else touches.
    unsafe { Aarch64::save_user_context(&mut context) };
    let fpsimd = FpsimdContext {
        head: Aarch64Ctx {
            magic: FPSIMD_MAGIC,
            size: FPSIMD_SIZE as u32,
        },
        fpsr: context.fpsr as u32,
        fpcr: context.fpcr as u32,
        vregs: context.v,
    };
    let mut registers = [0u64; REGISTER_WORDS];
    let fault = fault_address(&delivery.info);
    registers[0] = fault.unwrap_or(0);
    registers[1..32].copy_from_slice(&frame.x);
    registers[SP] = frame.sp;
    registers[PC] = frame.pc;
    registers[PSTATE] = frame.pstate;
    // `uc_flags` and `uc_link` are zero, and so is the rest of the
    // 1024-bit mask after the 64 signals.
    let mask_end = UC_SIGMASK + 8;

    // The program sees the top byte of an address only if it asks for it.
    let mut info = delivery.info;
    let wants_tag = action.sa_flags & SigactionFlags::SA_EXPOSE_TAGBITS.0 != 0;
    if wants_tag && fault == Some(without_tag(frame.fault_address)) {
        info._sifields[0] = frame.fault_address;
    }
    write(base, &info)?;
    write(base + UCONTEXT, &[0u64; 2])?;
    write(base + UC_STACK, &delivery.altstack)?;
    write(base + UC_SIGMASK, &delivery.mask)?;
    copy_to_user(
        base + mask_end,
        &[0; 256][..(SIGCONTEXT - mask_end) as usize],
    )?;
    write(base + SIGCONTEXT, &registers)?;
    write(base + RECORDS, &fpsimd)?;
    let mut end = base + RECORDS + FPSIMD_SIZE as u64;
    if fault.is_some() {
        let syndrome = EsrContext {
            head: Aarch64Ctx {
                magic: ESR_MAGIC,
                size: ESR_SIZE as u32,
            },
            esr: frame.syndrome,
        };
        write(end, &syndrome)?;
        end += ESR_SIZE as u64;
    }
    write(end, &[0u64; 2])?;
    write(record, &[frame.x[29], frame.x[30]])?;

    frame.x[0] = delivery.info.si_signo as u64;
    if action.sa_flags & SigactionFlags::SA_SIGINFO.0 != 0 {
        frame.x[1] = base;
        frame.x[2] = base + UCONTEXT;
    }
    frame.x[29] = record;
    frame.x[30] = return_address;
    frame.sp = base;
    frame.pc = action.sa_handler;
    Ok(())
}

pub(super) fn pop(frame: &mut TrapFrame) -> Result<SignalReturn, Errno> {
    let base = frame.sp;
    // The program may have put its stack pointer anywhere.
    if base & 15 != 0 || base.checked_add(FRAME_SIZE).is_none() {
        return Err(Errno::EFAULT);
    }
    let registers: [u64; REGISTER_WORDS] = read(base + SIGCONTEXT)?;
    if registers[PSTATE] & PSTATE_MODE != 0 {
        return Err(Errno::EINVAL);
    }
    let altstack: SigaltStack = read(base + UC_STACK)?;
    let mask: u64 = read(base + UC_SIGMASK)?;

    frame.x.copy_from_slice(&registers[1..32]);
    frame.sp = registers[SP];
    frame.pc = registers[PC];
    frame.pstate = registers[PSTATE] & PSTATE_USER;
    frame.number = u64::MAX;
    let fpsimd = fpsimd_record(base + RECORDS)?;
    let mut context = Aarch64::new_user_context();
    context.v = fpsimd.vregs;
    context.fpsr = u64::from(fpsimd.fpsr);
    context.fpcr = u64::from(fpsimd.fpcr);
    context.tls = Aarch64::tls();
    // SAFETY: `context` is a local; it keeps the TLS base the task has.
    unsafe { Aarch64::restore_user_context(&context) };
    Ok(SignalReturn { mask, altstack })
}

/// The FP/SIMD record in the record list at `records`, which must have
/// one before its end marker. Other well-formed records are skipped.
fn fpsimd_record(records: u64) -> Result<FpsimdContext, Errno> {
    let mut offset = 0;
    let mut found = None;
    while offset + size_of::<Aarch64Ctx>() as u64 <= RECORDS_SIZE {
        let head: Aarch64Ctx = read(records + offset)?;
        let size = u64::from(head.size);
        match (head.magic, head.size as usize) {
            (0, _) => return found.ok_or(Errno::EINVAL),
            (FPSIMD_MAGIC, FPSIMD_SIZE) => found = Some(read(records + offset)?),
            (_, _) if size >= size_of::<Aarch64Ctx>() as u64 && size.is_multiple_of(16) => {}
            _ => return Err(Errno::EINVAL),
        }
        offset += size;
    }
    Err(Errno::EINVAL)
}

/// The faulting address of a fault that the CPU found, and not of a signal that
/// a process or the kernel sent.
fn fault_address(info: &Siginfo) -> Option<u64> {
    let is_fault = matches!(
        Signal(info.si_signo as u32),
        Signal::SIGSEGV | Signal::SIGBUS
    ) && (1..SI_KERNEL).contains(&info.si_code);
    is_fault.then_some(info._sifields[0])
}
