//! AArch64 capabilities shared by exec, procfs and trapped MRS instructions.

use core::{
    arch::asm,
    fmt::{self, Write},
};

use abi::aarch64::hwcap::{Register::*, Registers, Source};
use errata::{
    aarch64 as leaky,
    leaks::{Leak, NOT_AFFECTED, VULNERABLE},
};
use spin::Once;

use crate::{
    arch::StoreBypass,
    percpu::{self, MAX_CPUS},
};

struct Cpu {
    midr: u64,
    ids: Registers,
    store_bypass: StoreBypass,
}

static CPUS: [Once<Cpu>; MAX_CPUS] = [const { Once::new() }; MAX_CPUS];

/// Called after TPIDR_EL1 is installed and before this CPU goes online.
pub(super) fn init_cpu() {
    CPUS[percpu::this().id].call_once(identify);
}

fn identify() -> Cpu {
    macro_rules! read {
        ($name:literal) => {{
            let value: u64;
            // SAFETY: reading an ID register has no effect.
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
    let midr = read!("midr_el1");
    let mut ids = Registers::default();
    ids.set(Pfr0, read!("id_aa64pfr0_el1"));
    ids.set(Pfr1, read!("id_aa64pfr1_el1"));
    ids.set(Fpfr0, read!("S3_0_C0_C4_7"));
    ids.set(Isar0, read!("id_aa64isar0_el1"));
    ids.set(Isar1, read!("id_aa64isar1_el1"));
    ids.set(Isar2, read!("S3_0_C0_C6_2"));
    ids.set(Isar3, read!("S3_0_C0_C6_3"));
    ids.set(Mmfr0, read!("id_aa64mmfr0_el1"));
    ids.set(Mmfr1, read!("id_aa64mmfr1_el1"));
    ids.set(Mmfr2, read!("id_aa64mmfr2_el1"));

    let store_bypass = store_bypass_of(midr, &ids);
    apply_errata(&mut ids, midr, || read!("revidr_el1"));
    Cpu {
        midr,
        ids,
        store_bypass,
    }
}

/// What one CPU does, by Linux's list of those that never do it.
fn store_bypass_of(midr: u64, ids: &Registers) -> StoreBypass {
    let has_ssbs = ids.0[Pfr1 as usize] >> 4 & 0xf != 0;
    match (midr >> 24 & 0xff, midr >> 4 & 0xfff) {
        // Cortex-A35, A53 and A55, Brahma-B53, and two of Kryo's.
        (0x41, 0xd03..=0xd05) | (0x42, 0x100) | (0x51, 0x803 | 0x805) => StoreBypass::Never,
        _ if has_ssbs => StoreBypass::ByThread,
        _ => StoreBypass::Always,
    }
}

fn apply_errata(ids: &mut Registers, midr: u64, revision: impl FnOnce() -> u64) {
    let implementer = midr >> 24 & 0xff;
    let part = midr >> 4 & 0xfff;
    // Arm 3194386: writes to SSBS need extra synchronization.
    if matches!((implementer, part),
            (0x41, 0xd0b..=0xd0d | 0xd40 | 0xd41 | 0xd44 | 0xd47..=0xd49 |
                0xd4b..=0xd4f | 0xd81..=0xd85 | 0xd87 | 0xd89 | 0xd8e) | (0x6d, 0xd49))
    {
        ids.0[Pfr1 as usize] &= !(15 << 4);
    }
    // Arm 2658417: affected Cortex-A510 revisions can give incorrect BF16 results.
    if (implementer, part) == (0x41, 0xd46) {
        let version = (midr >> 16 & 0xf0) | (midr & 15);
        if version < 0x11 || version == 0x11 && revision() & (1 << 25) == 0 {
            ids.0[Isar1 as usize] &= !(15 << 44);
        }
    }
}

/// The first exec follows CPU bring-up. No CPUs join after it.
fn common() -> &'static Registers {
    static COMMON: Once<Registers> = Once::new();
    COMMON.call_once(|| {
        let online = percpu::online();
        let cpus = CPUS
            .iter()
            .enumerate()
            .filter(|(id, _)| online.contains(*id));
        Registers::common(cpus.map(|(_, cpu)| &cpu.get().unwrap().ids))
    })
}

/// What holds for a thread that may run on any CPU.
pub(super) fn store_bypass() -> StoreBypass {
    static ALL: Once<StoreBypass> = Once::new();
    *ALL.call_once(|| {
        let online = percpu::online();
        let any = |wanted| {
            let mut cpus = online.iter().filter_map(|cpu| CPUS[cpu].get());
            cpus.any(|cpu| cpu.store_bypass == wanted)
        };
        if any(StoreBypass::Always) {
            StoreBypass::Always
        } else if any(StoreBypass::ByThread) {
            StoreBypass::ByThread
        } else {
            StoreBypass::Never
        }
    })
}

/// Writes how it is with `leak` on the CPU that has the most of it, in Linux's
/// words.
pub(crate) fn tell_leak(leak: Leak, out: &mut dyn Write) -> fmt::Result {
    let online = percpu::online();
    let cpus = || {
        let cpus = online.iter().filter_map(|cpu| CPUS[cpu].get());
        cpus.map(|cpu| leaky::Cpu {
            midr: cpu.midr,
            pfr0: cpu.ids.0[Pfr0 as usize],
            mmfr1: cpu.ids.0[Mmfr1 as usize],
        })
    };
    out.write_str(match leak {
        Leak::Meltdown if cpus().any(|cpu| cpu.has_meltdown()) => VULNERABLE,
        Leak::SpectreV1 => "Mitigation: __user pointer sanitization",
        Leak::SpectreV2 => match cpus().map(|cpu| cpu.branches()).max() {
            Some(branches) => branches.text(),
            None => VULNERABLE,
        },
        Leak::StoreBypass => match store_bypass() {
            StoreBypass::Never => NOT_AFFECTED,
            StoreBypass::ByThread => "Mitigation: Speculative Store Bypass disabled via prctl",
            StoreBypass::Always => VULNERABLE,
        },
        _ => NOT_AFFECTED,
    })
}

/// Whether every CPU has the CRC32 instructions.
pub(crate) fn has_crc32() -> bool {
    common().supports(Source::Id(Isar0, 16, 1))
}

/// Whether every CPU has the AES instructions.
pub(crate) fn has_aes() -> bool {
    common().supports(Source::Id(Isar0, 4, 1))
}

pub(crate) fn hwcaps() -> [u64; 3] {
    static WORDS: Once<[u64; 3]> = Once::new();
    *WORDS.call_once(|| common().hwcaps())
}

pub(crate) fn midr(cpu: usize) -> u64 {
    CPUS[cpu].get().unwrap().midr
}

pub(super) fn read_id(crm: u32, op2: u32) -> Option<u64> {
    match (crm, op2) {
        (0, 0) => Some(midr(percpu::this().id)),
        (0, 5) => Some(1 << 31), // MPIDR without affinity information.
        (0, 6) | (2..=3, _) => Some(0),
        (4..=7, _) => Some(common().0[((crm - 4) * 8 + op2) as usize]),
        _ => None,
    }
}
