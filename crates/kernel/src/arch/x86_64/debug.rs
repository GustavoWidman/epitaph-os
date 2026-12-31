//! The debug registers, and what a debugger reads and writes of a thread.

use alloc::vec::Vec;
use core::{
    arch::asm,
    array,
    mem::{self, offset_of},
};

use abi::{
    ptrace::NoteType,
    x86_64::{self as layout, UserRegs},
    Errno, Pod, Siginfo, Signal,
};
use handover::{parts::X86Registers, Bytes, Record};
use ptrace::{
    x86_64::{checked, is_canonical, with_word, word, DebugCause, DebugRegisters, UserWord},
    xsave::{self, FXSAVE_SIZE, SSE, X87},
};

use super::{
    fpu::{self, Area},
    user::{TrapFrame, UserContext, RFLAGS_RF},
    X86_64,
};
use crate::{
    arch::contract::{
        debug::{Debug, Registers, Request, Shape},
        user::TrapFrame as _,
    },
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    mm::USER_END,
    process::{
        signal::{self, TRAP_BRKPT, TRAP_HWBKPT, TRAP_TRACE},
        trace,
    },
};

/// Where [`UserRegs`] has the bases of the segments, in words.
const FS_BASE: usize = offset_of!(UserRegs, fs_base) / size_of::<u64>();
const GS_BASE: usize = offset_of!(UserRegs, gs_base) / size_of::<u64>();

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
        set_addresses(breakpoints.addresses);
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
        let saved = registers.context.registers.bytes();
        let mut extended = list_of(layout.map_or(FXSAVE_SIZE, |layout| layout.size()))?;
        match layout {
            Some(layout) => layout.read_to(saved, &mut extended),
            None => extended.extend_from_slice(&saved[..FXSAVE_SIZE]),
        }
        let general = general(registers);
        let mut words = general.as_bytes().as_chunks().0.iter();
        let registers = X86Registers {
            thread,
            general: array::from_fn(|_| {
                u64::from_le_bytes(*words.next().expect("as many as the record has"))
            }),
            fault: [registers.frame.vector, registers.frame.error_code],
            features: layout.map_or(0, |layout| layout.features()),
            extended: Bytes(extended),
        };
        gone_on(&registers, Area::try_new()?)
            .map_err(|why| refused(&format_args!("thread {thread} has {why}")))?;
        push(&mut record.x86_registers, registers)
    }

    fn recorded(record: &Record, thread: i32) -> Result<Registers<X86_64>, &'static str> {
        // They are in the order of the threads.
        let all = &record.x86_registers;
        let left = all.binary_search_by_key(&thread, |registers| registers.thread);
        let left = left.map(|at| &all[at]);
        gone_on(
            left.map_err(|_| "the registers of another architecture")?,
            Area::new(),
        )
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

/// What a thread goes on with that left `left`, with `fresh` for its vector
/// registers. Says what is wrong with it if no program can have that. It takes
/// no memory for what this kernel has left itself.
fn gone_on(left: &X86Registers, fresh: Area) -> Result<Registers<X86_64>, &'static str> {
    // Without `..`, as whoever adds a register has to see to it here.
    let X86Registers {
        thread: _,
        general,
        fault: [vector, error_code],
        features,
        extended,
    } = left;
    let mut registers = Registers {
        frame: TrapFrame::new_user(0, 0),
        context: UserContext {
            registers: fresh,
            tls: 0,
            gs_base: 0,
        },
    };
    // A debugger may set the bases to addresses of programs only.
    let mut general = *general;
    let bases = [FS_BASE, GS_BASE].map(|base| mem::take(&mut general[base]));
    let new = general.map(u64::to_le_bytes);
    let new = UserRegs::read_from(new.as_flattened()).expect("as many bytes");
    let new = checked(&self::general(&registers), &new, USER_END);
    set_general(
        &mut registers,
        &new.map_err(|_| "registers that no program has")?,
    );
    if !bases.into_iter().all(is_canonical) {
        return Err("a segment with a base that no program has");
    }
    let layout = fpu::layout();
    // Both kernels ask the same CPU where it puts them.
    if features & !layout.map_or(0, |layout| layout.features()) != 0 {
        return Err("registers that this kernel does not save");
    }
    let extended = match layout.filter(|_| *features != 0) {
        Some(layout) => {
            let mut whole = Vec::new();
            let mut image = &extended.0;
            if image.len() < layout.size() {
                whole.extend_from_slice(image);
                whole.resize(layout.size(), 0);
                image = &whole;
            }
            match image.len() == layout.size() {
                true => {
                    let to = registers.context.registers.bytes_mut();
                    layout.write(image, to, fpu::mxcsr_mask())
                }
                false => Err(Errno::EFAULT),
            }
        }
        None => X86_64::write_set(
            NoteType::NT_PRFPREG,
            &mut registers,
            &mut DebugRegisters::default(),
            &extended.0,
        ),
    };
    extended.map_err(|_| "vector registers that no program has")?;
    [registers.context.tls, registers.context.gs_base] = bases;
    let frame = &mut registers.frame;
    (frame.vector, frame.error_code) = (*vector, *error_code);
    Ok(registers)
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

/// Has the CPU look for breakpoints here, once its control register says so.
pub(super) fn set_addresses([a, b, c, d]: [u64; 4]) {
    // SAFETY: the addresses are the user's, so no kernel code stops at them,
    // and a kernel access that hits one is dropped.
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
}

/// The addresses that the CPU has, of a guest that may have written them.
#[cfg(feature = "ktest")]
pub(super) fn addresses() -> [u64; 4] {
    let (a, b, c, d);
    // SAFETY: this only reads them.
    unsafe {
        asm!(
            "mov {}, dr0",
            "mov {}, dr1",
            "mov {}, dr2",
            "mov {}, dr3",
            out(reg) a,
            out(reg) b,
            out(reg) c,
            out(reg) d,
            options(nomem, nostack, preserves_flags)
        );
    }
    [a, b, c, d]
}

/// Has the CPU say that nothing happened, whatever a guest left there.
#[cfg(feature = "ktest")]
pub(super) fn clear_status() {
    // SAFETY: as in `user_trap`.
    unsafe { asm!("mov dr6, {}", in(reg) DR6_CLEAR, options(nostack, preserves_flags)) };
}

fn write_control(control: u64) {
    // SAFETY: see `set_addresses`.
    unsafe { asm!("mov dr7, {}", in(reg) control, options(nostack, preserves_flags)) };
}
