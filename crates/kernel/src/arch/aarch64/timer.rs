//! The generic timer as the clock and the EL1 virtual timer as each CPU's
//! one-shot deadline, and the PL031 real-time clock.

use core::{
    arch::asm,
    sync::atomic::{AtomicBool, Ordering},
};

use efi::table::Supported;

use crate::{
    acpi::Madt,
    firmware,
    mm::{paging::map_mmio, PhysAddr},
    mmio,
};

/// The PL031 of QEMU's `virt`, and whether this is one.
const RTC_PHYS: u64 = 0x0901_0000;
static IS_VIRT: AtomicBool = AtomicBool::new(false);
const RTC_DATA: usize = 0x000;
const TIMER_ENABLE: u64 = 1;

pub(super) fn ticks() -> u64 {
    let ticks: u64;
    unsafe {
        asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks, options(nomem, nostack, preserves_flags))
    };
    ticks
}

/// [`ticks`] without waiting for what came before.
#[inline(always)]
pub(super) fn ticks_unordered() -> u64 {
    let ticks: u64;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) ticks, options(nomem, nostack, preserves_flags)) };
    ticks
}

pub(super) fn hz() -> u64 {
    let hz: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack, preserves_flags)) };
    hz
}

/// Interrupts once the virtual count reaches `ticks`; at once if it has.
pub(super) fn arm(ticks: u64) {
    unsafe {
        asm!(
            "msr cntv_cval_el0, {ticks}",
            "msr cntv_ctl_el0, {enable}",
            "isb",
            ticks = in(reg) ticks,
            enable = in(reg) TIMER_ENABLE,
            options(nomem, nostack, preserves_flags)
        )
    };
}

/// Stops the timer, which also drops its level-triggered interrupt.
pub(super) fn disarm() {
    unsafe {
        asm!(
            "msr cntv_ctl_el0, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        )
    };
}

/// Remembers whether the machine has a clock at an address that is known.
pub(super) fn find_clock(madt: &Madt) {
    IS_VIRT.store(madt.is_by_qemu, Ordering::Relaxed);
}

/// Whether the machine is QEMU's `virt`, by its ACPI tables.
pub(super) fn is_on_virt() -> bool {
    IS_VIRT.load(Ordering::Relaxed)
}

/// The time of the PL031, unless the firmware tells the time: the clock is
/// its own then. Only the byte code of ACPI names a clock, which the kernel
/// does not run, so it knows none but that of QEMU's `virt`.
pub(super) fn rtc_unix_seconds() -> Option<u64> {
    if firmware::supports(Supported::GET_TIME) || !is_on_virt() {
        return None;
    }
    let rtc = map_mmio(PhysAddr::new(RTC_PHYS), 4096).expect("cannot map the RTC");
    let seconds = unsafe { mmio::read::<u32>(rtc.as_u64() as usize + RTC_DATA) };
    Some(seconds.into())
}
