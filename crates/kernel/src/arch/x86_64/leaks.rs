//! What the CPU lets a program find out that it may not read: the registers
//! that keep some of it from that, and what is left.

#[cfg(feature = "ktest")]
use core::sync::atomic::AtomicU64;
use core::{
    arch::{
        asm,
        x86_64::{__cpuid, __cpuid_count, CpuidResult},
    },
    fmt::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use errata::{
    branches::Step,
    leaks::Leak,
    x86_64::{
        buffers::{Wish, Wishes},
        leaks::{Facts, Registers, Threads, STIBP},
        Vendor,
    },
};
use spin::Once;

use super::{
    control::{read_cr0, write_cr0, CR0_WP, IA32_EFER},
    cpu::{identity, read_msr, write_msr},
    microcode,
};
use crate::{arch::BranchGuesses, cmdline, syscall};

const IA32_SPEC_CTRL: u32 = 0x48;
pub(super) const IA32_PRED_CMD: u32 = 0x49;
const IA32_ARCH_CAPABILITIES: u32 = 0x10a;
const IA32_MCU_OPT_CTRL: u32 = 0x123;
const DE_CFG: u32 = 0xc001_1029;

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
        microcode: match cpu.vendor {
            Vendor::Amd => microcode::revision(),
            _ => 0,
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
    let registers = Registers {
        buffers: facts.buffers(guards(), &wishes()),
        ..facts.registers(guards())
    };
    let set = |msr, bits| {
        if bits != 0 {
            write_msr(msr, read_msr(msr) | bits);
        }
    };
    set(IA32_SPEC_CTRL, registers.speculation);
    set(IA32_EFER, registers.efer);
    set(DE_CFG, registers.decode);
    FIRST.call_once(|| {
        if !registers.buffers.programs {
            leave_buffers_to_programs();
        }
        CLEARS_BEFORE_HALT.store(registers.buffers.halts, Ordering::Relaxed);
        (facts, registers)
    });
}

/// What the command line says of the leaks that [`clear_buffers`] guards
/// against.
fn wishes() -> Wishes {
    let wish = |option| cmdline::value(option).map_or(Wish::None, Wish::read);
    Wishes {
        mds: wish("mds"),
        tsx_async_abort: wish("tsx_async_abort"),
        mmio_stale_data: wish("mmio_stale_data"),
        reg_file_data_sampling: wish("reg_file_data_sampling"),
        tsa: wish("tsa"),
    }
}

unsafe extern "C" {
    static x86_64_any_segment: u16;
    static x86_64_clear_before_iretq: u8;
    static x86_64_clear_before_sysretq: u8;
    static x86_64_clear_after_nmi: u8;
}

static CLEARS_BEFORE_HALT: AtomicBool = AtomicBool::new(false);

/// Where the kernel clears the buffers on the way to a program.
fn exits() -> [*const u8; 3] {
    [
        &raw const x86_64_clear_before_iretq,
        &raw const x86_64_clear_before_sysretq,
        &raw const x86_64_clear_after_nmi,
    ]
}

/// The first 4 bytes of an instruction of 7, as long as the `verw`, that does
/// nothing. The others are zeros.
const NOTHING: u32 = 0x0080_1f0f;

/// Puts [`NOTHING`] in place of each `verw` on the way to a program. The first
/// CPU does so before there are programs or other CPUs.
fn leave_buffers_to_programs() {
    let control = read_cr0();
    // SAFETY: the kernel's code cannot be written without. It is written at the
    // addresses that it runs at. No other CPU runs, and this one gets to the
    // code that changes after the `cpuid`, which has it forget what it fetched.
    // An NMI may come earlier, and finds one of the two instructions whole.
    unsafe {
        write_cr0(control & !CR0_WP);
        for exit in exits() {
            asm!(
                "mov dword ptr [{at}], {first:e}",
                "mov dword ptr [{at} + 3], 0",
                at = in(reg) exit,
                first = in(reg) NOTHING,
                options(nostack, preserves_flags)
            );
        }
        write_cr0(control);
    }
    __cpuid(0);
}

/// Has this CPU clear what is left in the buffers of its core, if its microcode
/// can.
fn clear_buffers() {
    // SAFETY: this reads a descriptor and changes ZF.
    unsafe { asm!("verw word ptr [rip + {}]", sym x86_64_any_segment, options(nostack)) };
}

/// Clears them if the CPU is about to halt and others would see them then.
pub(super) fn clear_before_halt() {
    if CLEARS_BEFORE_HALT.load(Ordering::Relaxed) {
        clear_buffers();
    }
}

/// Whether to clear them, with a `verw` of a word in memory, just before a guest
/// goes on.
#[cfg(feature = "ktest")]
pub(super) fn clears_for_guests() -> bool {
    buffers().guests
}

#[cfg(feature = "ktest")]
fn buffers() -> errata::x86_64::buffers::Buffers {
    let first = FIRST.get();
    first
        .map(|(_, registers)| registers.buffers)
        .unwrap_or_default()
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
    let clears = |exit: *const u8| {
        // SAFETY: the code is there, and nobody changes it any more.
        let first = unsafe { exit.cast::<u32>().read_unaligned() };
        first != NOTHING
    };
    if exits()
        .into_iter()
        .any(|exit| clears(exit) != buffers().programs)
    {
        return Some("a way to programs");
    }
    [
        ("IA32_SPEC_CTRL", IA32_SPEC_CTRL, registers.speculation),
        ("DE_CFG", DE_CFG, registers.decode),
    ]
    .into_iter()
    .find(|&(_, msr, bits)| bits != 0 && read_msr(msr) & bits != bits)
    .map(|(name, ..)| name)
    .or_else(|| super::control::unlike_written(registers.efer))
}
