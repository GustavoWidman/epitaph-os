use super::{apic, clock, cpu, serial, X86_64};
use crate::{
    acpi::{Fadt, Madt},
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

    /// The FADT reset register, then the keyboard controller's reset line,
    /// which every PC chipset QEMU emulates still wires up.
    fn reset(fadt: &Fadt) {
        const KEYBOARD_CONTROLLER: u16 = 0x64;
        const PULSE_RESET: u8 = 0xfe;
        if let Some((port, value)) = fadt.reset {
            cpu::outb(port, value);
        }
        cpu::outb(KEYBOARD_CONTROLLER, PULSE_RESET);
    }

    fn power_off(fadt: &Fadt) {
        const SCI_EN: u16 = 1 << 0;
        const SLP_TYP: u16 = 0b111 << 10;
        const SLP_EN: u16 = 1 << 13;
        let Some(soft_off) = fadt.soft_off else {
            return;
        };
        let control = soft_off.pm1a_control;
        let handover = soft_off
            .acpi_enable
            .filter(|_| cpu::inw(control) & SCI_EN == 0);
        if let Some((smi_command, acpi_enable)) = handover {
            cpu::outb(smi_command, acpi_enable);
            // The firmware sets SCI_EN once it has handed ACPI over. This
            // counts reads rather than time, which may not run yet.
            for _ in 0..1_000_000 {
                if cpu::inw(control) & SCI_EN != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        let enter = |port: u16, sleep_type: u16| {
            let kept = cpu::inw(port) & !(SLP_TYP | SLP_EN);
            cpu::outw(port, kept | (sleep_type << 10 & SLP_TYP) | SLP_EN);
        };
        enter(control, soft_off.sleep_type_a);
        if let Some(port) = soft_off.pm1b_control {
            enter(port, soft_off.sleep_type_b);
        }
    }
}
