//! The registers that say what a CPU lets programs do. A reset leaves most of
//! their bits unknown, and a CPU that `CPU_ON` starts comes from one, so each
//! is written as a whole. The values are Linux's.

use core::arch::asm;

use abi::aarch64::cache;

/// The MMU and the caches are on.
const SCTLR_MMU: u64 = 1 << 0 | 1 << 2 | 1 << 12;
/// EL1 and EL0 fault on a stack pointer that is not aligned.
const SCTLR_STACK_ALIGNMENT: u64 = 1 << 3 | 1 << 4;
/// What the architecture has as ones on CPUs without the features that gave
/// the bits a meaning. On the others, `EIS` and `EOS` have exceptions synchronize
/// the CPU, `TSCXT` keeps `SCXTNUM_EL0` from EL0, and `LSMAOE` and `nTLSMD`
/// leave AArch32 as it was. `SED` is of AArch32 too, which no program uses.
const SCTLR_ONES: u64 = 1 << 8 | 1 << 11 | 1 << 20 | 1 << 22 | 1 << 28 | 1 << 29;
/// EL0 may use `DC ZVA`, run cache maintenance, and `WFE`.
const SCTLR_EL0_ACCESS: u64 = 1 << 14 | 1 << 18 | 1 << 26;
/// `nTWI`: EL0 may wait for an interrupt. Clear, its `WFI` traps.
#[cfg(feature = "ktest")]
const SCTLR_NTWI: u64 = 1 << 16;
/// EL0 may read `CTR_EL0`.
const SCTLR_UCT: u64 = 1 << 15;
/// `IESB` and `ITFSB`: an exception to EL1 first waits for the errors and the
/// tag faults of what came before.
const SCTLR_SYNC_ERRORS: u64 = 1 << 21 | 1 << 37;
/// `DSSBS`: what `PSTATE.SSBS` is after an exception to EL1. It stays clear, so
/// that no load of the kernel runs ahead of an earlier store with an unknown
/// address.
#[cfg(feature = "ktest")]
const SCTLR_DSSBS: u64 = 1 << 44;
/// Clear, an exception to EL1 sets `PSTATE.PAN`.
const SCTLR_SPAN: u64 = 1 << 23;
/// `ITD`: no `IT` blocks in AArch32. A CPU whose EL0 runs AArch64 alone has it
/// as a one that no write clears.
#[cfg(feature = "ktest")]
const SCTLR_ITD: u64 = 1 << 7;
/// `PSTATE.PAN` holds for pages too that EL0 may only run.
const SCTLR_EPAN: u64 = 1 << 57;

/// What a CPU without the features they belong to may read back as zero.
#[cfg(feature = "ktest")]
const SCTLR_BY_FEATURE: u64 = SCTLR_ONES | SCTLR_SYNC_ERRORS | SCTLR_EPAN;

/// EL0 and EL1 use the FP and SIMD registers without a trap. SVE and SME,
/// whose registers no switch saves, trap.
const CPACR: u64 = 0b11 << 20;
/// EL0 may read the virtual counter and its frequency, and no timer.
const CNTKCTL_EL0VCTEN: u64 = 1 << 1;

const MMFR1_PAN_SHIFT: u64 = 20;
const PFR1_SSBS_SHIFT: u64 = 4;
/// The level of `SSBS` with an instruction that writes the bit.
const SSBS_WRITABLE: u64 = 2;
const DFR0_PMUVER_SHIFT: u64 = 8;
const PMUVER_NOT_ARM: u64 = 0xf;
const PFR0_AMU_SHIFT: u64 = 44;
#[cfg(feature = "ktest")]
const PFR0_EL0_SHIFT: u64 = 0;
/// EL0 runs AArch64, and no AArch32.
#[cfg(feature = "ktest")]
const EL0_AARCH64: u64 = 1;

macro_rules! read {
    ($name:literal) => {{
        let value: u64;
        // SAFETY: reading the register has no effect.
        unsafe {
            asm!(
                concat!("mrs {}, ", $name),
                out(reg) value,
                options(nomem, nostack, preserves_flags)
            )
        };
        value
    }};
}

macro_rules! write {
    ($name:literal, $value:expr) => {
        asm!(concat!("msr ", $name, ", {}"), in(reg) $value, options(nostack, preserves_flags))
    };
}

/// What this CPU has of the features that the registers are about.
struct Features {
    /// `PSTATE.PAN`.
    pan: bool,
    /// Counters of events as Arm has them, with `PMUSERENR_EL0`.
    event_counters: bool,
    /// Counters of activity, with `AMUSERENR_EL0`.
    activity_counters: bool,
    /// `PSTATE.SSBS` and an instruction to write it.
    ssbs: bool,
    /// Programs may see `CTR_EL0` as it is.
    plain_cache_type: bool,
    /// EL0 may run AArch32.
    #[cfg(feature = "ktest")]
    aarch32: bool,
}

impl Features {
    fn read() -> Features {
        let field = |register: u64, shift: u64| register >> shift & 0xf;
        let event_counters = field(read!("id_aa64dfr0_el1"), DFR0_PMUVER_SHIFT);
        Features {
            pan: field(read!("id_aa64mmfr1_el1"), MMFR1_PAN_SHIFT) != 0,
            event_counters: event_counters != 0 && event_counters != PMUVER_NOT_ARM,
            activity_counters: field(read!("id_aa64pfr0_el1"), PFR0_AMU_SHIFT) != 0,
            ssbs: field(read!("id_aa64pfr1_el1"), PFR1_SSBS_SHIFT) >= SSBS_WRITABLE,
            plain_cache_type: cache_type() == read!("ctr_el0"),
            #[cfg(feature = "ktest")]
            aarch32: field(read!("id_aa64pfr0_el1"), PFR0_EL0_SHIFT) != EL0_AARCH64,
        }
    }

    fn sctlr(&self) -> u64 {
        let span = if self.pan { 0 } else { SCTLR_SPAN };
        let cache_type = if self.plain_cache_type { SCTLR_UCT } else { 0 };
        SCTLR_MMU
            | SCTLR_STACK_ALIGNMENT
            | SCTLR_ONES
            | SCTLR_EL0_ACCESS
            | SCTLR_SYNC_ERRORS
            | SCTLR_EPAN
            | span
            | cache_type
    }
}

/// What a program finds in `CTR_EL0` on this CPU.
pub(super) fn cache_type() -> u64 {
    cache::for_programs(read!("ctr_el0"), read!("midr_el1"))
}

/// Runs on each CPU.
pub(super) fn init_cpu() {
    let features = Features::read();
    #[cfg(feature = "ktest")]
    leave_unknown(&features);
    // SAFETY: the kernel runs under these values, whose MMU and caches are on
    // already. It uses no address that `EPAN` or `PAN` take away.
    unsafe {
        write!("cpacr_el1", CPACR);
        write!("cntkctl_el1", CNTKCTL_EL0VCTEN);
        // EL0 can read it, and nobody else writes it.
        write!("tpidrro_el0", 0u64);
        if features.event_counters {
            write!("pmuserenr_el0", 0u64);
        }
        if features.activity_counters {
            write!("S3_3_C13_C2_3", 0u64);
        }
        write!("sctlr_el1", features.sctlr());
        // The TLB may hold what some of the bits said.
        asm!(
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            options(nostack, preserves_flags)
        );
        if features.pan {
            // msr pan, #1
            asm!(".inst 0xd500419f", options(nostack, preserves_flags));
        }
        if features.ssbs {
            // msr ssbs, #0, for what runs before the first exception. Some
            // CPUs go on with the old value for a while without the barriers
            // (Arm's erratum 3194386).
            asm!(
                ".inst 0xd503403f",
                "dsb nsh",
                "isb",
                options(nostack, preserves_flags)
            );
        }
    }
}

/// Turns on what a reset may leave on and no program may have: `SCTLR_EL1.UMA`
/// and `nTWI`, SVE and SME, the timers, and the counters; and `DSSBS`.
#[cfg(feature = "ktest")]
fn leave_unknown(features: &Features) {
    let sctlr = read!("sctlr_el1");
    // SAFETY: the bits only concern programs, and none runs yet.
    unsafe {
        write!("sctlr_el1", sctlr | 1 << 9 | SCTLR_NTWI | SCTLR_DSSBS);
        write!("cpacr_el1", 0b11u64 << 16 | 0b11 << 24);
        write!("cntkctl_el1", 0x303u64);
        write!("tpidrro_el0", u64::MAX);
        if features.event_counters {
            write!("pmuserenr_el0", 0xfu64);
        }
        if features.activity_counters {
            write!("S3_3_C13_C2_3", 0xfu64);
        }
    }
}

/// The name of a register of this CPU that has another value than
/// [`init_cpu`] wrote.
#[cfg(feature = "ktest")]
pub(crate) fn unlike_written() -> Option<&'static str> {
    let features = Features::read();
    // PSTATE.SSBS, in the place it has in SPSR_EL1.
    let ssbs = match features.ssbs {
        true => read!("S3_3_C4_C2_6"),
        false => 0,
    };
    [
        ("pstate.ssbs", ssbs, 0),
        ("sctlr_el1", read!("sctlr_el1"), features.sctlr()),
        ("cpacr_el1", read!("cpacr_el1"), CPACR),
        ("cntkctl_el1", read!("cntkctl_el1"), CNTKCTL_EL0VCTEN),
        ("tpidrro_el0", read!("tpidrro_el0"), 0),
        (
            "pmuserenr_el0",
            match features.event_counters {
                true => read!("pmuserenr_el0"),
                false => 0,
            },
            0,
        ),
        (
            "amuserenr_el0",
            match features.activity_counters {
                true => read!("S3_3_C13_C2_3"),
                false => 0,
            },
            0,
        ),
    ]
    .into_iter()
    .find(|&(name, value, written)| {
        let (may_miss, may_add) = match (name, features.aarch32) {
            ("sctlr_el1", false) => (SCTLR_BY_FEATURE, SCTLR_ITD),
            ("sctlr_el1", true) => (SCTLR_BY_FEATURE, 0),
            _ => (0, 0),
        };
        value & !written & !may_add != 0 || written & !value & !may_miss != 0
    })
    .map(|(name, ..)| name)
}
