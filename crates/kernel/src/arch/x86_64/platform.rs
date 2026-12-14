use super::{apic, clock, cpu, serial, X86_64};
use crate::{
    acpi::Madt,
    arch::contract::platform::Platform,
    time::{self, Instant},
};

impl Platform for X86_64 {
    fn init_platform(madt: &Madt) {
        apic::init(madt);
        clock::calibrate();
        serial::serial().enable_receive_interrupt();
    }

    fn clock_ticks() -> u64 {
        cpu::read_tsc()
    }

    fn clock_hz() -> u64 {
        clock::tsc_hz()
    }

    fn arm_timer(deadline: Option<Instant>) {
        let Some(deadline) = deadline else {
            apic::stop_timer();
            return;
        };
        let nanos = deadline.as_nanos().saturating_sub(time::now().as_nanos());
        let count = u128::from(nanos) * u128::from(clock::apic_timer_hz()) / 1_000_000_000;
        apic::start_timer(count.clamp(1, u128::from(u32::MAX)) as u32);
    }

    fn rtc_unix_seconds() -> u64 {
        clock::rtc_unix_seconds()
    }
}
