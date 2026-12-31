//! What the CPU lets a program find out that it may not read: the registers
//! that keep some of it from that, and what is left.

#[cfg(feature = "ktest")]
use core::sync::atomic::{AtomicU64, Ordering};
use core::{
    arch::{
        asm,
        x86_64::{__cpuid, __cpuid_count, CpuidResult},
    },
    fmt::{self, Write},
};

use errata::{
    branches::Step,
    leaks::Leak,
    x86_64::leaks::{Facts, Registers, Threads, STIBP},
};
use spin::Once;

use super::{
    control::IA32_EFER,
    cpu::{identity, read_msr, write_msr},
};
use crate::{arch::BranchGuesses, cmdline, syscall};

const IA32_SPEC_CTRL: u32 = 0x48;
pub(super) const IA32_PRED_CMD: u32 = 0x49;
const IA32_ARCH_CAPABILITIES: u32 = 0x10a;
const IA32_MCU_OPT_CTRL: u32 = 0x123;
const DE_CFG: u32 = 0xc001_1029;
/// AMD's, which has the revision of the microcode in the lower half.
const PATCH_LEVEL: u32 = 0x8b;

/// What the first CPU is, and what was set on it.
static FIRST: Once<(Facts, Registers)> = Once::new();

/// A leaf of `cpuid`, zeros if the CPU does not have it.
pub(super) fn leaf(leaf: u32, subleaf: u32) -> CpuidResult {
    let last = __cpuid(leaf & 0x8000_0000).eax;
    if leaf > last {
        return CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        };
    }
    __cpuid_count(leaf, subleaf)
}

fn facts() -> Facts {
    const HAS_CAPABILITIES: u32 = 1 << 29;
    let leaf7 = leaf(7, 0);
    let cpu = identity();
    let capabilities = match leaf7.edx & HAS_CAPABILITIES {
        0 => 0,
        _ => read_msr(IA32_ARCH_CAPABILITIES),
    };
    Facts {
        cpu,
        leaf1_ecx: __cpuid(1).ecx,
        leaf7_ebx: leaf7.ebx,
        leaf7_edx: leaf7.edx,
        leaf7_2_edx: match leaf7.eax {
            0 | 1 => 0,
            _ => leaf(7, 2).edx,
        },
        leaf1a_eax: leaf(0x1a, 0).eax,
        extended8_ebx: leaf(0x8000_0008, 0).ebx,
        extended21_eax: leaf(0x8000_0021, 0).eax,
        extended21_ecx: leaf(0x8000_0021, 0).ecx,
        // The threads of a core, and those of an AMD core by its own leaf.
        has_threads: leaf(0xb, 0).ebx & 0xffff > 1 || leaf(0x8000_001e, 0).ebx >> 8 & 0xff != 0,
        microcode: match cpu.is_zen2() {
            true => read_msr(PATCH_LEVEL) as u32,
            false => 0,
        },
        capabilities,
        options: match Facts::has_options(leaf7.edx, capabilities) {
            true => read_msr(IA32_MCU_OPT_CTRL),
            false => 0,
        },
    }
}

/// `mitigations=off` wants none of the guards that cost time.
pub(super) fn guards() -> bool {
    cmdline::value("mitigations") != Some("off")
}

/// Runs on each CPU, the first one before the others.
pub(super) fn init_cpu() {
    let facts = facts();
    let registers = facts.registers(guards());
    let set = |msr, bits| {
        if bits != 0 {
            write_msr(msr, read_msr(msr) | bits);
        }
    };
    set(IA32_SPEC_CTRL, registers.speculation);
    set(IA32_EFER, registers.efer);
    set(DE_CFG, registers.decode);
    FIRST.call_once(|| (facts, registers));
}

/// Whether the first CPU has `leak`.
pub(super) fn has(leak: Leak) -> bool {
    FIRST.get().is_some_and(|(facts, _)| facts.has(leak))
}

/// What the CPU does with the branches of programs.
pub(super) fn branch_guesses() -> BranchGuesses {
    match FIRST.get() {
        Some((_, registers)) if registers.programs.can_ask() => BranchGuesses::ByThread,
        _ if has(Leak::SpectreV2) => BranchGuesses::Always,
        _ => BranchGuesses::Never,
    }
}

/// How often this machine had a CPU forget the targets of branches.
#[cfg(feature = "ktest")]
pub(crate) static BARRIERS: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "ktest")]
pub(crate) fn has_barrier() -> bool {
    FIRST
        .get()
        .is_some_and(|(_, registers)| registers.programs.barrier)
}

/// Does `step` on this CPU, whose interrupts are masked, as far as it can.
pub(super) fn guard_branches(step: Step, is_guarded: bool) {
    let Some((_, registers)) = FIRST.get() else {
        return;
    };
    let programs = &registers.programs;
    if step.forgets {
        forget_branches();
    }
    if step.turns && programs.threads == Threads::Ask {
        let others = read_msr(IA32_SPEC_CTRL) & !STIBP;
        let mine = if is_guarded { STIBP } else { 0 };
        write_msr(IA32_SPEC_CTRL, others | mine);
    }
}

/// Has this CPU forget the targets of branches and where calls return to, if
/// it can.
pub(super) fn forget_branches() {
    const IBPB: u64 = 1 << 0;
    let programs = FIRST.get().map(|(_, registers)| &registers.programs);
    let Some(programs) = programs.filter(|programs| programs.barrier) else {
        return;
    };
    write_msr(IA32_PRED_CMD, IBPB);
    if programs.keeps_returns {
        push_out_returns();
    }
    #[cfg(feature = "ktest")]
    BARRIERS.fetch_add(1, Ordering::Relaxed);
}

/// Fills the CPU's list of where calls return to, of 32 entries at most, with
/// places that lead nowhere.
fn push_out_returns() {
    // SAFETY: the calls put 16 bytes on the stack each time around, which go
    // away unread.
    unsafe {
        asm!(
            "2:",
            "call 3f",
            "int3",
            "3:",
            "call 4f",
            "int3",
            "4:",
            "add rsp, 16",
            "dec {rounds:e}",
            "jnz 2b",
            // The CPU could guess that the loop ends early.
            "lfence",
            rounds = inout(reg) 16 => _,
        );
    }
}

/// Writes how it is with `leak`, in Linux's words.
pub(crate) fn tell(leak: Leak, out: &mut dyn Write) -> fmt::Result {
    let (facts, registers) = FIRST.get().ok_or(fmt::Error)?;
    let programs_load_bpf = syscall::bpf::unprivileged_disabled() == 0;
    facts.tell(leak, registers, programs_load_bpf, out)
}

/// The name of a register of this CPU that lacks a bit [`init_cpu`] set, or that
/// has another value than [`super::control::init_cpu`] wrote.
#[cfg(feature = "ktest")]
pub(crate) fn unlike_written() -> Option<&'static str> {
    let registers = facts().registers(guards());
    [
        ("IA32_SPEC_CTRL", IA32_SPEC_CTRL, registers.speculation),
        ("DE_CFG", DE_CFG, registers.decode),
    ]
    .into_iter()
    .find(|&(_, msr, bits)| bits != 0 && read_msr(msr) & bits != bits)
    .map(|(name, ..)| name)
    .or_else(|| super::control::unlike_written(registers.efer))
}
