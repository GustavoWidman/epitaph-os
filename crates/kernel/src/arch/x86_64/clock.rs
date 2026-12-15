//! The TSC as the clock, calibrated with the local APIC timer against PIT
//! channel 2, and the CMOS real-time clock.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    apic,
    cpu::{has_rdtscp, inb, outb, read_tsc},
};

const PIT_HZ: u64 = 1_193_182;
const CALIBRATION_MS: u64 = 20;
const PIT_CHANNEL_2: u16 = 0x42;
const PIT_COMMAND: u16 = 0x43;
/// Bit 0 gates PIT channel 2, bit 1 drives the speaker, bit 5 reads the
/// channel's output.
const SYSTEM_CONTROL: u16 = 0x61;

static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static APIC_TIMER_HZ: AtomicU64 = AtomicU64::new(0);

pub(super) fn calibrate() {
    assert!(has_rdtscp(), "the CPU has no RDTSCP");
    let count = PIT_HZ * CALIBRATION_MS / 1000;
    let control = inb(SYSTEM_CONTROL);
    outb(SYSTEM_CONTROL, (control & !0x02) | 0x01);
    // Channel 2, low then high byte, mode 0: the output rises at zero.
    outb(PIT_COMMAND, 0b1011_0000);
    outb(PIT_CHANNEL_2, count as u8);
    outb(PIT_CHANNEL_2, (count >> 8) as u8);
    apic::start_masked_timer();
    let tsc_start = read_tsc();
    while inb(SYSTEM_CONTROL) & 0x20 == 0 {
        spin_loop();
    }
    let tsc_end = read_tsc();
    let apic_ticks = u64::from(u32::MAX - apic::timer_count());
    apic::stop_timer();
    outb(SYSTEM_CONTROL, control);

    TSC_HZ.store(
        (tsc_end - tsc_start) * 1000 / CALIBRATION_MS,
        Ordering::Relaxed,
    );
    APIC_TIMER_HZ.store(apic_ticks * 1000 / CALIBRATION_MS, Ordering::Relaxed);
}

pub(super) fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

pub(super) fn apic_timer_hz() -> u64 {
    APIC_TIMER_HZ.load(Ordering::Relaxed)
}

const CMOS_SELECT: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;
const CMOS_STATUS_A_UPDATING: u8 = 0x80;
const CMOS_STATUS_B_BINARY: u8 = 0x04;
const CMOS_STATUS_B_24_HOUR: u8 = 0x02;
const CMOS_HOUR_PM: u8 = 0x80;

fn cmos(register: u8) -> u8 {
    outb(CMOS_SELECT, register);
    inb(CMOS_DATA)
}

/// Seconds, minutes, hours, day, month, year, century.
fn cmos_time() -> [u8; 7] {
    while cmos(0x0a) & CMOS_STATUS_A_UPDATING != 0 {
        spin_loop();
    }
    [0x00, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32].map(cmos)
}

pub(super) fn rtc_unix_seconds() -> u64 {
    // Two equal reads in a row did not straddle an update.
    let mut time = cmos_time();
    loop {
        let again = cmos_time();
        if again == time {
            break;
        }
        time = again;
    }
    let status = cmos(0x0b);
    let decode = |value: u8| {
        if status & CMOS_STATUS_B_BINARY != 0 {
            u64::from(value)
        } else {
            u64::from(value >> 4) * 10 + u64::from(value & 0x0f)
        }
    };
    let [second, minute, hour, day, month, year, century] = time;
    let mut hour_value = decode(hour & !CMOS_HOUR_PM);
    if status & CMOS_STATUS_B_24_HOUR == 0 {
        hour_value %= 12;
        if hour & CMOS_HOUR_PM != 0 {
            hour_value += 12;
        }
    }
    let century = match decode(century) {
        0 => 20,
        century => century,
    };
    let days = days_from_civil(century * 100 + decode(year), decode(month), decode(day));
    days * 86_400 + hour_value * 3600 + decode(minute) * 60 + decode(second)
}

/// Days from 1970-01-01 to a proleptic Gregorian date in 1970 or later.
fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}
