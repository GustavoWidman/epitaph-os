//! The generic timer as the clock and the EL1 virtual timer as each CPU's
//! one-shot deadline, and the PL031 real-time clock.

use core::arch::asm;

use crate::mm::{paging::map_mmio, PhysAddr};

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

pub(super) fn rtc_unix_seconds() -> u64 {
    let rtc = map_mmio(PhysAddr::new(RTC_PHYS), 4096).expect("cannot map the RTC");
    let seconds = (rtc.as_u64() as usize + RTC_DATA) as *const u32;
    u64::from(unsafe { seconds.read_volatile() })
}
