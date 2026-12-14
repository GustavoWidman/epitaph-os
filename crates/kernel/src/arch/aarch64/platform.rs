use core::arch::asm;

use super::{gic, serial, timer, Aarch64};
use crate::{
    acpi::{Fadt, Madt, PsciConduit},
    arch::contract::platform::Platform,
    time::{self, Instant},
};

impl Platform for Aarch64 {
    fn init_platform(madt: &Madt) {
        timer::disarm();
        gic::init(madt);
        serial::serial().enable_receive_interrupt();
        gic::enable_uart_interrupt();
    }

    fn clock_ticks() -> u64 {
        timer::ticks()
    }

    fn clock_hz() -> u64 {
        timer::hz()
    }

    fn arm_timer(deadline: Option<Instant>) {
        match deadline {
            Some(deadline) => timer::arm(time::ticks_at(deadline)),
            None => timer::disarm(),
        }
    }

    fn rtc_unix_seconds() -> u64 {
        timer::rtc_unix_seconds()
    }

    fn reset(fadt: &Fadt) {
        const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
        psci_call(fadt, PSCI_SYSTEM_RESET);
    }

    fn power_off(fadt: &Fadt) {
        const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
        psci_call(fadt, PSCI_SYSTEM_OFF);
    }
}

/// Makes the PSCI call `function` through the conduit the FADT names.
fn psci_call(fadt: &Fadt, function: u64) {
    match fadt.psci {
        Some(PsciConduit::Hvc) => unsafe {
            asm!("hvc #0", inout("x0") function => _, clobber_abi("C"), options(nostack))
        },
        Some(PsciConduit::Smc) => unsafe {
            asm!("smc #0", inout("x0") function => _, clobber_abi("C"), options(nostack))
        },
        None => {}
    }
}
