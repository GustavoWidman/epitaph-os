//! The debug registers, and what a debugger reads and writes of a thread.

use alloc::vec::Vec;
use core::{arch::asm, array};

use abi::{
    ptrace::NoteType,
    x86_64::{self as layout, UserRegs},
    Errno, Pod, Siginfo, Signal,
};
use handover::{parts::X86Registers, Bytes, Record};
use ptrace::{
    x86_64::{checked, with_word, word, DebugCause, DebugRegisters, UserWord},
    xsave::{self, FXSAVE_SIZE, SSE, X87},
};

use super::{
    fpu::{self, Area},
    user::{TrapFrame, RFLAGS_RF},
    X86_64,
};
use crate::{
    arch::contract::debug::{Debug, Registers, Request, Shape},
    kexec::memory::push,
    mm::USER_END,
    process::{
        signal::{self, TRAP_BRKPT, TRAP_HWBKPT, TRAP_TRACE},
        trace,
    },
};

/// DR6 when nothing has happened.
const DR6_CLEAR: u64 = 0xffff_0ff0;

impl Debug for X86_64 {
    type Breakpoints = DebugRegisters;

    const CPU_STEPS: bool = false;
    const STEPS_OVER_EMULATED: bool = false;

    const OTHER_SETS: &'static [NoteType] = &[NoteType::NT_PRFPREG, NoteType::NT_X86_XSTATE];

    fn call_step_info(pc: u64) -> Siginfo {
        signal::info_fault(Signal::SIGTRAP, TRAP_BRKPT, pc)
    }

    fn is_armed(breakpoints: &DebugRegisters) -> bool {
        breakpoints.is_armed()
    }

    fn arm(breakpoints: &DebugRegisters, _steps: bool) {
        let [a, b, c, d] = breakpoints.addresses;
        // SAFETY: the addresses are the user's, so no kernel code stops at
        // them, and a kernel access that hits one is dropped.
        unsafe {
            asm!(
                "mov dr0, {}",
                "mov dr1, {}",
                "mov dr2, {}",
                "mov dr3, {}",
                in(reg) a,
                in(reg) b,
                in(reg) c,
                in(reg) d,
                options(nostack, preserves_flags)
            );
        }
        write_control(breakpoints.hardware_control());
    }

    fn disarm() {
        write_control(DebugRegisters::default().hardware_control());
    }

    fn register_set(note: NoteType) -> Option<Shape> {
        let size = match note {
            NoteType::NT_PRSTATUS => size_of::<UserRegs>(),
            NoteType::NT_PRFPREG => FXSAVE_SIZE,
            NoteType::NT_X86_XSTATE => fpu::layout()?.size(),
            _ => return None,
        };
        Some(Shape { unit: 8, size })
    }

    fn read_set(
        note: NoteType,
        registers: &Registers<X86_64>,
        _breakpoints: &DebugRegisters,
    ) -> Vec<u8> {
        let saved = registers.context.registers.bytes();
        match (note, fpu::layout()) {
            (NoteType::NT_PRFPREG, Some(layout)) => layout.read_fxsave(saved),
            (NoteType::NT_PRFPREG, None) => saved[..FXSAVE_SIZE].to_vec(),
            (NoteType::NT_X86_XSTATE, Some(layout)) => layout.read(saved),
            _ => general(registers).as_bytes().to_vec(),
        }
    }

    fn record(
        registers: &Registers<X86_64>,
        thread: i32,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let layout = fpu::layout();
        let note = match layout {
            Some(_) => NoteType::NT_X86_XSTATE,
            None => NoteType::NT_PRFPREG,
        };
        let general = general(registers);
        let mut words = general.as_bytes().as_chunks().0.iter();
        let registers = X86Registers {
            thread,
            general: array::from_fn(|_| {
                u64::from_le_bytes(*words.next().expect("as many as the record has"))
            }),
            features: layout.map_or(0, |layout| layout.features()),
            extended: Bytes(Self::read_set(note, registers, &DebugRegisters::default())),
        };
        push(&mut record.x86_registers, registers)
    }

    fn write_set(
        note: NoteType,
        registers: &mut Registers<X86_64>,
        _breakpoints: &mut DebugRegisters,
        bytes: &[u8],
    ) -> Result<(), Errno> {
        match (note, fpu::layout()) {
            (NoteType::NT_PRFPREG, _) => {
                if bytes.len() != FXSAVE_SIZE || !xsave::is_mxcsr(bytes, fpu::mxcsr_mask()) {
                    return Err(Errno::EINVAL);
                }
                let saved = registers.context.registers.bytes_mut();
                saved[..FXSAVE_SIZE].copy_from_slice(bytes);
                xsave::set_features(saved, xsave::features_of(saved) | X87 | SSE);
            }
            (NoteType::NT_X86_XSTATE, Some(layout)) => {
                if bytes.len() != layout.size() {
                    return Err(Errno::EFAULT);
                }
                let mut fresh = Area::new();
                layout.write(bytes, fresh.bytes_mut(), fpu::mxcsr_mask())?;
                registers.context.registers = fresh;
            }
            _ => {
                let old = general(registers);
                let mut whole = old.as_bytes().to_vec();
                whole[..bytes.len()].copy_from_slice(bytes);
                let new = UserRegs::read_from(&whole).expect("as many bytes");
                set_general(registers, &checked(&old, &new, USER_END)?);
            }
        }
        Ok(())
    }

    fn peek_user(
        registers: &Registers<X86_64>,
        breakpoints: &DebugRegisters,
        offset: u64,
    ) -> Result<u64, Errno> {
        Ok(match UserWord::at(offset).ok_or(Errno::EIO)? {
            UserWord::Register(n) => word(&general(registers), n),
            UserWord::Debug(n) => breakpoints.read(n),
            UserWord::Nothing => 0,
        })
    }

    fn poke_user(
        registers: &mut Registers<X86_64>,
        breakpoints: &mut DebugRegisters,
        offset: u64,
        value: u64,
    ) -> Result<(), Errno> {
        match UserWord::at(offset).ok_or(Errno::EIO)? {
            UserWord::Register(n) => {
                let old = general(registers);
                let new = checked(&old, &with_word(&old, n, value), USER_END)?;
                set_general(registers, &new);
                Ok(())
            }
            UserWord::Debug(n) => breakpoints.write(n, value, USER_END),
            UserWord::Nothing => Err(Errno::EIO),
        }
    }

    fn request(request: u64) -> Option<Request> {
        Some(match request {
            layout::PTRACE_GETREGS => Request::GetSet(NoteType::NT_PRSTATUS),
            layout::PTRACE_SETREGS => Request::SetSet(NoteType::NT_PRSTATUS),
            layout::PTRACE_GETFPREGS => Request::GetSet(NoteType::NT_PRFPREG),
            layout::PTRACE_SETFPREGS => Request::SetSet(NoteType::NT_PRFPREG),
            layout::PTRACE_ARCH_PRCTL => Request::ArchPrctl,
            layout::PTRACE_OLDSETOPTIONS => Request::SetOptions,
            _ => return None,
        })
    }
}

/// The registers as `struct user_regs_struct` has them. Programs run with
/// null data segments.
fn general(registers: &Registers<X86_64>) -> UserRegs {
    let frame = &registers.frame;
    UserRegs {
        r15: frame.r15,
        r14: frame.r14,
        r13: frame.r13,
        r12: frame.r12,
        rbp: frame.rbp,
        rbx: frame.rbx,
        r11: frame.r11,
        r10: frame.r10,
        r9: frame.r9,
        r8: frame.r8,
        rax: frame.rax,
        rcx: frame.rcx,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        orig_rax: frame.orig_rax,
        rip: frame.rip,
        cs: frame.cs,
        eflags: frame.rflags,
        rsp: frame.rsp,
        ss: frame.ss,
        fs_base: registers.context.tls,
        gs_base: registers.context.gs_base,
        ..UserRegs::zeroed()
    }
}

fn set_general(registers: &mut Registers<X86_64>, new: &UserRegs) {
    let frame = &mut registers.frame;
    frame.r15 = new.r15;
    frame.r14 = new.r14;
    frame.r13 = new.r13;
    frame.r12 = new.r12;
    frame.rbp = new.rbp;
    frame.rbx = new.rbx;
    frame.r11 = new.r11;
    frame.r10 = new.r10;
    frame.r9 = new.r9;
    frame.r8 = new.r8;
    frame.rax = new.rax;
    frame.rcx = new.rcx;
    frame.rdx = new.rdx;
    frame.rsi = new.rsi;
    frame.rdi = new.rdi;
    frame.orig_rax = new.orig_rax;
    frame.rip = new.rip;
    frame.rflags = new.eflags;
    frame.rsp = new.rsp;
    registers.context.tls = new.fs_base;
    registers.context.gs_base = new.gs_base;
}

/// The `si_code` of the `SIGTRAP` for a debug exception from user mode.
pub(super) fn user_trap(frame: &mut TrapFrame) -> i32 {
    let status: u64;
    // SAFETY: DR6 only says what happened; it has to be put back by hand.
    unsafe {
        asm!("mov {}, dr6", "mov dr6, {}", out(reg) status, in(reg) DR6_CLEAR, options(nostack, preserves_flags))
    };
    let (cause, before) = trace::with_breakpoints(|breakpoints| breakpoints.hit(status));
    if before {
        frame.rflags |= RFLAGS_RF;
    }
    match cause {
        DebugCause::Step => TRAP_TRACE,
        DebugCause::Breakpoint => TRAP_HWBKPT,
        DebugCause::Instruction => TRAP_BRKPT,
    }
}

fn write_control(control: u64) {
    // SAFETY: see `arm`.
    unsafe { asm!("mov dr7, {}", in(reg) control, options(nostack, preserves_flags)) };
}
