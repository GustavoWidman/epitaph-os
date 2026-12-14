use super::{gic, serial, timer, Aarch64};
use crate::{
    acpi::Madt,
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
}
