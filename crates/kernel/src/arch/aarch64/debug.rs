//! The debug registers, and what a debugger reads and writes of a thread.

use alloc::vec::Vec;
use core::{arch::asm, array};

use abi::{
    aarch64::{UserFpsimdState, UserPtRegs},
    ptrace::NoteType,
    Errno, Pod, Siginfo, Signal,
};
use handover::{parts::Aarch64Registers, Record};
use ptrace::aarch64::{checked_pstate, DebugRegisters, Kind};

use super::{
    user::{TrapFrame, UserContext},
    Aarch64,
};
use crate::{
    arch::contract::{
        debug::{Debug, Registers, Request, Shape},
        user::{TrapFrame as _, User},
    },
    kexec::{memory::push, programs::refused},
    mm::USER_END,
    process::signal,
};

/// `MDSCR_EL1`: step user code, and look for breakpoints and watchpoints.
/// Debug exceptions of the kernel's own stay off.
const MDSCR_SS: u64 = 1;
const MDSCR_MDE: u64 = 1 << 15;
/// Programs have no use of the channel to a debugger of the machine's.
const MDSCR_TDCC: u64 = 1 << 12;
/// The size of `NT_ARM_TLS`: the register, and one that only programs with
/// SME have.
const TLS_SIZE: usize = 16;

/// The breakpoints and watchpoints of a thread.
pub struct Breakpoints {
    breaks: DebugRegisters,
    watches: DebugRegisters,
}

impl Default for Breakpoints {
    fn default() -> Breakpoints {
        Breakpoints {
            breaks: DebugRegisters::new(Kind::Break),
            watches: DebugRegisters::new(Kind::Watch),
        }
    }
}

impl Debug for Aarch64 {
    type Breakpoints = Breakpoints;

    const CPU_STEPS: bool = true;
    const STEPS_OVER_EMULATED: bool = true;

    const OTHER_SETS: &'static [NoteType] = &[
        NoteType::NT_PRFPREG,
        NoteType::NT_ARM_TLS,
        NoteType::NT_ARM_HW_BREAK,
        NoteType::NT_ARM_HW_WATCH,
        NoteType::NT_ARM_SYSTEM_CALL,
    ];

    fn call_step_info(_pc: u64) -> Siginfo {
        signal::info(Signal::SIGTRAP, signal::SI_USER)
    }

    fn is_armed(breakpoints: &Breakpoints) -> bool {
        breakpoints.breaks.is_armed() || breakpoints.watches.is_armed()
    }

    fn arm(breakpoints: &Breakpoints, steps: bool) {
        let mut mdscr = 0;
        if Aarch64::is_armed(breakpoints) {
            mdscr |= MDSCR_MDE;
            let features = Features::read();
            let registers = |of: &DebugRegisters| of.registers().map(|(v, c)| (v, u64::from(c)));
            let breaks = registers(&breakpoints.breaks);
            for (n, &(value, control)) in breaks.iter().enumerate().take(features.breaks) {
                write_break(n, value, control);
            }
            let watches = registers(&breakpoints.watches);
            for (n, &(value, control)) in watches.iter().enumerate().take(features.watches) {
                write_watch(n, value, control);
            }
        }
        if steps {
            mdscr |= MDSCR_SS;
        }
        write_mdscr(mdscr);
    }

    fn disarm() {
        write_mdscr(0);
    }

    fn register_set(note: NoteType) -> Option<Shape> {
        let (unit, size) = match note {
            NoteType::NT_PRSTATUS => (8, size_of::<UserPtRegs>()),
            NoteType::NT_PRFPREG => (4, size_of::<UserFpsimdState>()),
            NoteType::NT_ARM_TLS => (8, TLS_SIZE),
            NoteType::NT_ARM_HW_BREAK | NoteType::NT_ARM_HW_WATCH => (4, 264),
            NoteType::NT_ARM_SYSTEM_CALL => (4, 4),
            _ => return None,
        };
        Some(Shape { unit, size })
    }

    fn read_set(
        note: NoteType,
        Registers { frame, context }: &Registers<Aarch64>,
        breakpoints: &Breakpoints,
    ) -> Vec<u8> {
        let features = Features::read();
        match note {
            NoteType::NT_PRFPREG => UserFpsimdState {
                vregs: context.v,
                fpsr: context.fpsr as u32,
                fpcr: context.fpcr as u32,
                __reserved: [0; 2],
            }
            .as_bytes()
            .to_vec(),
            NoteType::NT_ARM_TLS => [context.tls, 0].as_bytes().to_vec(),
            NoteType::NT_ARM_HW_BREAK => {
                let state = breakpoints.breaks.encode(features.breaks, features.version);
                state.as_bytes().to_vec()
            }
            NoteType::NT_ARM_HW_WATCH => {
                let state = breakpoints
                    .watches
                    .encode(features.watches, features.version);
                state.as_bytes().to_vec()
            }
            NoteType::NT_ARM_SYSTEM_CALL => (frame.number as u32).as_bytes().to_vec(),
            _ => UserPtRegs {
                regs: frame.x,
                sp: frame.sp,
                pc: frame.pc,
                pstate: frame.pstate,
            }
            .as_bytes()
            .to_vec(),
        }
    }

    fn record(
        registers: &Registers<Aarch64>,
        thread: i32,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let Registers { frame, context } = registers;
        // Without `..`, as whoever adds a register has to see to it here.
        let UserContext { v, fpsr, fpcr, tls } = context;
        let mut general = [0; 34];
        general[..31].copy_from_slice(&frame.x);
        general[31..].copy_from_slice(&[frame.sp, frame.pc, frame.pstate]);
        let registers = Aarch64Registers {
            thread,
            general,
            call: [frame.number, frame.orig_x0],
            fault: [frame.syndrome, frame.fault_address],
            thread_pointer: *tls,
            vectors: array::from_fn(|half| (v[half / 2] >> (64 * (half % 2))) as u64),
            fpsr: *fpsr as u32,
            fpcr: *fpcr as u32,
        };
        gone_on(&registers).map_err(|why| refused(&format_args!("thread {thread} has {why}")))?;
        push(&mut record.aarch64_registers, registers)
    }

    fn recorded(record: &Record, thread: i32) -> Result<Registers<Aarch64>, &'static str> {
        let mut all = record.aarch64_registers.iter();
        let left = all.find(|registers| registers.thread == thread);
        gone_on(left.ok_or("the registers of another architecture")?)
    }

    fn write_set(
        note: NoteType,
        registers: &mut Registers<Aarch64>,
        breakpoints: &mut Breakpoints,
        bytes: &[u8],
    ) -> Result<(), Errno> {
        let features = Features::read();
        match note {
            NoteType::NT_ARM_HW_BREAK => {
                return breakpoints.breaks.decode(bytes, features.breaks, USER_END)
            }
            NoteType::NT_ARM_HW_WATCH => {
                return breakpoints
                    .watches
                    .decode(bytes, features.watches, USER_END)
            }
            _ => {}
        }
        // What `bytes` leaves out stays as it is.
        let mut whole = Aarch64::read_set(note, registers, breakpoints);
        whole[..bytes.len()].copy_from_slice(bytes);
        let Registers { frame, context } = registers;
        match note {
            NoteType::NT_PRFPREG => {
                let state = UserFpsimdState::read_from(&whole).expect("as many bytes");
                context.v = state.vregs;
                context.fpsr = u64::from(state.fpsr);
                context.fpcr = u64::from(state.fpcr);
            }
            NoteType::NT_ARM_TLS => context.tls = u64::read_from(&whole).expect("16 bytes"),
            NoteType::NT_ARM_SYSTEM_CALL => {
                let number = i32::read_from(&whole).expect("4 bytes");
                frame.number = number as i64 as u64;
            }
            _ => {
                let state = UserPtRegs::read_from(&whole).expect("as many bytes");
                frame.pstate = checked_pstate(state.pstate)?;
                frame.x = state.regs;
                frame.sp = state.sp;
                frame.pc = state.pc;
            }
        }
        Ok(())
    }

    /// The architecture has no `struct user`.
    fn peek_user(
        _registers: &Registers<Aarch64>,
        _breakpoints: &Breakpoints,
        _offset: u64,
    ) -> Result<u64, Errno> {
        Err(Errno::EIO)
    }

    fn poke_user(
        _registers: &mut Registers<Aarch64>,
        _breakpoints: &mut Breakpoints,
        _offset: u64,
        _value: u64,
    ) -> Result<(), Errno> {
        Err(Errno::EIO)
    }

    fn request(_request: u64) -> Option<Request> {
        None
    }
}

/// What the processor has of the debug architecture.
struct Features {
    version: u8,
    breaks: usize,
    watches: usize,
}

impl Features {
    fn read() -> Features {
        let value: u64;
        // SAFETY: the register only describes the processor.
        unsafe {
            asm!("mrs {}, id_aa64dfr0_el1", out(reg) value, options(nomem, nostack, preserves_flags))
        };
        let field = |shift: u64| (value >> shift & 0xf) as usize;
        Features {
            version: field(0) as u8,
            breaks: field(12) + 1,
            watches: field(20) + 1,
        }
    }
}

/// Lets the kernel use the debug registers, which are locked after a reset
/// and hold anything. Runs on each CPU.
pub(super) fn init_cpu() {
    // SAFETY: no debugger of the machine's own uses the registers.
    unsafe {
        asm!(
            "msr osdlr_el1, xzr",
            "msr oslar_el1, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        )
    };
    write_mdscr(0);
    let features = Features::read();
    for n in 0..features.breaks {
        write_break(n, 0, 0);
    }
    for n in 0..features.watches {
        write_watch(n, 0, 0);
    }
}

fn write_mdscr(value: u64) {
    let value = value | MDSCR_TDCC;
    // SAFETY: it only concerns user mode, as `KDE` stays clear.
    unsafe { asm!("msr mdscr_el1, {}", "isb", in(reg) value, options(nostack, preserves_flags)) };
}

/// Writes a debug register and its control register, whose number is part of
/// the instruction.
macro_rules! write_pair {
    ($value_register:expr, $control_register:expr, $value:expr, $control:expr) => {
        // SAFETY: the registers only look at user mode.
        unsafe {
            asm!(
                concat!("msr ", $value_register, "_el1, {}"),
                concat!("msr ", $control_register, "_el1, {}"),
                in(reg) $value,
                in(reg) $control,
                options(nomem, nostack, preserves_flags)
            )
        }
    };
}

/// Defines the function that writes register `n` of one of the two kinds.
macro_rules! write_registers {
    ($name:ident, $value_register:literal, $control_register:literal) => {
        write_registers!($name, $value_register, $control_register,
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    };
    ($name:ident, $value_register:literal, $control_register:literal, $($index:literal)*) => {
        fn $name(n: usize, value: u64, control: u64) {
            match n {
                $($index => write_pair!(
                    concat!($value_register, $index),
                    concat!($control_register, $index),
                    value,
                    control
                ),)*
                _ => unreachable!("the architecture has 16 at most"),
            }
        }
    };
}

write_registers!(write_break, "dbgbvr", "dbgbcr");
write_registers!(write_watch, "dbgwvr", "dbgwcr");

/// What a thread goes on with that left `left`. Says what is wrong with it if no
/// program can have that.
fn gone_on(left: &Aarch64Registers) -> Result<Registers<Aarch64>, &'static str> {
    // Without `..`, as whoever adds a register has to see to it here.
    let Aarch64Registers {
        thread: _,
        general,
        call: [number, orig_x0],
        fault: [syndrome, fault_address],
        thread_pointer,
        vectors,
        fpsr,
        fpcr,
    } = left;
    let vector = |at: usize| u128::from(vectors[2 * at]) | u128::from(vectors[2 * at + 1]) << 64;
    let vectors = UserFpsimdState {
        vregs: array::from_fn(vector),
        fpsr: *fpsr,
        fpcr: *fpcr,
        __reserved: [0; 2],
    };
    let mut registers = Registers {
        frame: TrapFrame::new_user(0, 0),
        context: Aarch64::new_user_context(),
    };
    let mut breakpoints = Breakpoints::default();
    for (note, bytes) in [
        (NoteType::NT_PRSTATUS, general.as_bytes()),
        (NoteType::NT_PRFPREG, vectors.as_bytes()),
        (NoteType::NT_ARM_TLS, thread_pointer.as_bytes()),
    ] {
        Aarch64::write_set(note, &mut registers, &mut breakpoints, bytes)
            .map_err(|_| "registers that no program has")?;
    }
    let frame = &mut registers.frame;
    (frame.number, frame.orig_x0) = (*number, *orig_x0);
    (frame.syndrome, frame.fault_address) = (*syndrome, *fault_address);
    Ok(registers)
}
