//! The bases of FS and GS that programs have. While the kernel runs, GS has the
//! CPU's block and `IA32_KERNEL_GS_BASE` the program's base, which each
//! `swapgs` exchanges.
//!
//! With `CR4.FSGSBASE` a program writes both by itself, with any canonical
//! address, so only the CPU knows them. The kernel then uses the same
//! instructions, which cost less than the registers do. Without it a program
//! gets a base from the kernel, or 0 from a segment that it loads.

use core::{arch::asm, mem::offset_of, sync::atomic::Ordering};

use super::{
    context::IA32_KERNEL_GS_BASE,
    control::programs_write_bases,
    cpu::{read_msr, write_msr, Cpu},
};
use crate::{
    arch::Cpu as _,
    percpu::{self, PerCpu},
};

const IA32_FS_BASE: u32 = 0xc000_0100;

pub(super) fn fs() -> u64 {
    if !programs_write_bases() {
        return read_msr(IA32_FS_BASE);
    }
    let base;
    // SAFETY: this only reads the base, and `CR4` allows it.
    unsafe { asm!("rdfsbase {}", out(reg) base, options(nomem, nostack, preserves_flags)) };
    base
}

/// Takes a canonical address.
pub(super) fn set_fs(base: u64) {
    if !programs_write_bases() {
        return write_msr(IA32_FS_BASE, base);
    }
    // SAFETY: the kernel does not use FS, and `CR4` allows it.
    unsafe { asm!("wrfsbase {}", in(reg) base, options(nostack, preserves_flags)) };
}

pub(super) fn gs() -> u64 {
    if !programs_write_bases() {
        return match known_gs() {
            0 => 0,
            _ => masked(|| {
                let base = read_msr(IA32_KERNEL_GS_BASE);
                percpu::this().arch.gs_base.store(base, Ordering::Relaxed);
                base
            }),
        };
    }
    masked(|| {
        let base;
        // SAFETY: an interrupt would find the program's base, and none comes.
        // The entries of the exceptions that may come look for themselves.
        unsafe {
            asm!(
                "swapgs",
                "rdgsbase {}",
                "swapgs",
                out(reg) base,
                options(nomem, nostack, preserves_flags),
            )
        };
        base
    })
}

/// Takes a canonical address, or a user one if programs do not write the base.
/// It writes nothing if the CPU has the base already, which without
/// `CR4.FSGSBASE` only [`gs`] finds out, but for 0.
pub(super) fn set_gs(base: u64) {
    if !programs_write_bases() {
        if known_gs() != base {
            masked(|| {
                write_msr(IA32_KERNEL_GS_BASE, base);
                percpu::this().arch.gs_base.store(base, Ordering::Relaxed);
            });
        }
        return;
    }
    masked(|| {
        // SAFETY: as in `gs`.
        unsafe {
            asm!(
                "swapgs",
                "rdgsbase {old}",
                "cmp {old}, {base}",
                "je 2f",
                "wrgsbase {base}",
                "2:",
                "swapgs",
                old = out(reg) _,
                base = in(reg) base,
                options(nostack),
            )
        };
    });
}

/// `CpuLocal::gs_base` of the CPU that runs the caller, in one instruction, as
/// the task may move to another CPU between two. The CPU itself has this base
/// or 0: a program may load a segment into GS, and the base of each is 0.
fn known_gs() -> u64 {
    let base;
    // SAFETY: GS is the CPU's block.
    unsafe {
        asm!(
            "mov {}, gs:[{}]",
            out(reg) base,
            const offset_of!(PerCpu, arch.gs_base),
            options(readonly, nostack, preserves_flags),
        )
    };
    base
}

fn masked<T>(work: impl FnOnce() -> T) -> T {
    let enabled = Cpu.disable_interrupts();
    let result = work();
    Cpu.restore_interrupts(enabled);
    result
}
