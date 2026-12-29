//! What KVM offers the machines it runs, to spare them exits to it.

use core::{
    arch::{asm, x86_64::__cpuid},
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};

use spin::Once;

use super::cpu::{feature_ecx, write_msr};
use crate::{
    dma::Shared,
    mm::{frame, PhysAddr, PAGE_SIZE},
    percpu::{self, MAX_CPUS},
    sched::stolen_time,
};

const CPUID_HYPERVISOR: u32 = 1 << 31;
/// Where the leaves of a hypervisor may start, and how far apart those of
/// several that a machine looks like are.
const LEAVES: core::ops::Range<u32> = 0x4000_0000..0x4001_0000;
const LEAVES_APART: usize = 0x100;
const FEATURE_CLOCK: u32 = 1 << 3;
const MSR_CLOCK: u32 = 0x4b56_4d01;
const CLOCK_ENABLE: u64 = 1 << 0;
const FEATURE_STEAL_TIME: u32 = 1 << 5;
const MSR_STEAL_TIME: u32 = 0x4b56_4d03;
const STEAL_TIME_ENABLE: u64 = 1 << 0;
const FEATURE_PV_EOI: u32 = 1 << 6;
const MSR_PV_EOI: u32 = 0x4b56_4d04;
const PV_EOI_ENABLE: u64 = 1 << 0;
/// KVM flushes the TLB of a CPU whose area of stolen time asks for it.
const FEATURE_PV_TLB_FLUSH: u32 = 1 << 9;

/// Each CPU's word is in a cache line of its own.
const WORDS_APART: usize = PAGE_SIZE / MAX_CPUS;

/// The page with a word for each CPU, or 0.
static WORDS: AtomicUsize = AtomicUsize::new(0);

/// What KVM offers, none of it if something else runs the machine.
fn features() -> u32 {
    if feature_ecx() & CPUID_HYPERVISOR == 0 {
        return 0;
    }
    let is_kvm = |leaf: &u32| {
        let name = __cpuid(*leaf);
        [name.ebx, name.ecx, name.edx].map(u32::to_le_bytes) == [*b"KVMK", *b"VMKV", *b"M\0\0\0"]
    };
    let found = LEAVES.step_by(LEAVES_APART).find(is_kvm);
    found.map_or(0, |leaf| __cpuid(leaf + 1).eax)
}

/// How many times a second the TSC counts, from what KVM tells clocks that
/// follow it: a count of the TSC, shifted left by `shift` and multiplied with
/// `scale / 2^32`, is nanoseconds.
pub(super) fn tsc_hz() -> Option<u64> {
    const LEN: usize = 32;
    const SCALE: usize = 24;
    const SHIFT: usize = 28;
    if features() & FEATURE_CLOCK == 0 {
        return None;
    }
    let clock = Shared::new(LEN).ok()?;
    // KVM writes it before the CPU runs on, and no more once it is off.
    write_msr(MSR_CLOCK, clock.address(0) | CLOCK_ENABLE);
    let scale = u64::from(clock.load::<u32>(SCALE));
    let mut shift = [0];
    clock.read(SHIFT, &mut shift);
    write_msr(MSR_CLOCK, 0);

    let hz = (1_000_000_000u64 << 32).checked_div(scale)?;
    match i8::from_ne_bytes(shift) {
        shift @ ..0 => hz.checked_shl(u32::from(shift.unsigned_abs())),
        shift => hz.checked_shr(u32::from(shift.unsigned_abs())),
    }
}

/// Shares a word of memory with KVM for this CPU, in which the CPU can
/// acknowledge most interrupts. The boot CPU calls it first.
pub(super) fn share_acknowledgements() {
    if features() & FEATURE_PV_EOI == 0 {
        return;
    }
    let page = match WORDS.load(Ordering::Relaxed) {
        0 => match frame::alloc_zeroed_frames(0) {
            Some(page) => page.to_virt().as_u64() as usize,
            None => return,
        },
        page => page,
    };
    let word = percpu::this().id * WORDS_APART;
    let address = PhysAddr::from_direct((page + word) as u64);
    write_msr(MSR_PV_EOI, address.as_u64() | PV_EOI_ENABLE);
    WORDS.store(page, Ordering::Relaxed);
}

/// Has KVM say how much time it steals from this CPU, and when it has the CPU
/// off the host's. The boot CPU calls it first, and each other one before it is
/// online. KVM stops at [`stop_sharing`], and when the CPU is reset.
pub(super) fn count_stolen_time() {
    static AREAS: Once<Option<PhysAddr>> = Once::new();
    const _: () = assert!(size_of::<[stolen_time::Area; MAX_CPUS]>() <= PAGE_SIZE);

    let features = features();
    if features & FEATURE_STEAL_TIME == 0 {
        return;
    }
    let Some(areas) = AREAS.call_once(|| frame::alloc_zeroed_frames(0)) else {
        return;
    };
    let cpu = percpu::this().id;
    let area = areas.as_u64() + (cpu * size_of::<stolen_time::Area>()) as u64;
    if let Some(area) = NonNull::new(PhysAddr::new(area).to_virt().as_ptr()) {
        // SAFETY: nobody else has the page, and it is never freed.
        unsafe { stolen_time::tell(cpu, area) };
    }
    write_msr(MSR_STEAL_TIME, area | STEAL_TIME_ENABLE);
    stolen_time::tell_flushes(cpu, features & FEATURE_PV_TLB_FLUSH != 0);
}

/// Has KVM write no more to this CPU's word, nor to where it counts the
/// time it steals.
pub(super) fn stop_sharing() {
    if WORDS.load(Ordering::Relaxed) != 0 {
        write_msr(MSR_PV_EOI, 0);
    }
    if features() & FEATURE_STEAL_TIME != 0 {
        stolen_time::tell_flushes(percpu::this().id, false);
        write_msr(MSR_STEAL_TIME, 0);
    }
}

/// Acknowledges the interrupt being served, if KVM said that it looks for
/// that in the CPU's word.
pub(super) fn acknowledge() -> bool {
    let page = WORDS.load(Ordering::Relaxed);
    if page == 0 {
        return false;
    }
    let word = page + percpu::this().id * WORDS_APART;
    let was_set: u8;
    // SAFETY: the word is this CPU's. KVM changes it only while the CPU does
    // not run, which is never amid an instruction.
    unsafe {
        asm!("btr dword ptr [{}], 0", "setc {}", in(reg) word, out(reg_byte) was_set, options(nostack))
    };
    was_set != 0
}
