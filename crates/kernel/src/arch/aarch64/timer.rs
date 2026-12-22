//! The generic timer as the clock and the EL1 virtual timer as each CPU's
//! one-shot deadline, and the PL031 real-time clock.

use core::arch::asm;

use efi::table::Supported;

use crate::{
    firmware,
    mm::{paging::map_mmio, PhysAddr},
    mmio,
};

/// PL031 on QEMU `virt`.
const RTC_PHYS: u64 = 0x0901_0000;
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

/// The time of the PL031, unless the firmware tells the time: the clock is
/// its own then, and no table of the machine names it.
pub(super) fn rtc_unix_seconds() -> Option<u64> {
    if firmware::supports(Supported::GET_TIME) {
        return None;
    }
    let rtc = map_mmio(PhysAddr::new(RTC_PHYS), 4096).expect("cannot map the RTC");
    let seconds = unsafe { mmio::read::<u32>(rtc.as_u64() as usize + RTC_DATA) };
    Some(seconds.into())
}
