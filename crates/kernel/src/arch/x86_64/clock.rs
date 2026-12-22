//! The TSC as the clock, whose rate the hypervisor or the CPU tells or a timer
//! of the machine is the measure for, and the CMOS real-time clock.

use core::{
    arch::x86_64::__cpuid,
    hint::spin_loop,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    apic,
    cpu::{has_rdtscp, inb, inl, outb, read_msr, read_tsc, write_msr},
    kvm,
};
use crate::power;

const PIT_HZ: u64 = 1_193_182;
const CALIBRATION_MS: u64 = 20;
const PIT_CHANNEL_2: u16 = 0x42;
const PIT_COMMAND: u16 = 0x43;
/// Bit 0 gates PIT channel 2, bit 1 drives the speaker, bit 5 reads the
/// channel's output.
const SYSTEM_CONTROL: u16 = 0x61;

static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static APIC_TIMER_HZ: AtomicU64 = AtomicU64::new(0);

/// Finds out how fast the TSC and the timers of the local APICs count.
pub(super) fn calibrate() {
    assert!(has_rdtscp(), "the CPU has no RDTSCP");
    let told = kvm::tsc_hz().or_else(tsc_hz_of_cpu);
    let rates = match told {
        Some(tsc) if apic::timer_can_take_deadlines() => Rates { tsc, apic: 0 },
        _ => measure_by_acpi_timer()
            .or_else(measure_by_pit)
            .expect("no timer to measure the CPU's clock with"),
    };
    TSC_HZ.store(told.unwrap_or(rates.tsc), Ordering::Relaxed);
    APIC_TIMER_HZ.store(rates.apic, Ordering::Relaxed);
}

/// What Intel's CPUs say of their TSC, if they know their crystal.
fn tsc_hz_of_cpu() -> Option<u64> {
    const LEAF: u32 = 0x15;
    if __cpuid(0).eax < LEAF {
        return None;
    }
    let ratio = __cpuid(LEAF);
    (u64::from(ratio.ecx) * u64::from(ratio.ebx))
        .checked_div(u64::from(ratio.eax))
        .filter(|&hz| hz != 0)
}

/// Counts a second.
struct Rates {
    tsc: u64,
    apic: u64,
}

impl Rates {
    /// From what was counted in `ticks` of a timer of `hz`. A machine may have
    /// the ports of a timer and no timer behind them: a rate that no CPU has
    /// does not count.
    fn of(tsc: u64, apic: u64, ticks: u64, hz: u64) -> Option<Rates> {
        let rate = |count: u64| (count * hz).checked_div(ticks);
        let [tsc, apic] = [rate(tsc)?, rate(apic)?];
        (SLOWEST_HZ..=FASTEST_HZ)
            .contains(&tsc)
            .then_some(Rates { tsc, apic })
    }
}

const SLOWEST_HZ: u64 = 200_000_000;
const FASTEST_HZ: u64 = 20_000_000_000;
/// The TSC's ticks after which any CPU has waited longer than a calibration
/// takes.
const LONGEST: u64 = FASTEST_HZ * CALIBRATION_MS / 1000;

fn apic_ticks() -> u64 {
    u64::from(u32::MAX - apic::timer_count())
}

/// Measures by ACPI's timer, which counts up and has at least 24 bits.
fn measure_by_acpi_timer() -> Option<Rates> {
    const HZ: u64 = 3_579_545;
    const BITS: u32 = 0xff_ffff;
    let port = power::fadt().timer?;
    // What each counted at one moment: the quickest of several looks, as
    // something else may come between two of the reads.
    let look = || {
        let looks = (0..8).map(|_| {
            let before = read_tsc();
            let timer = inl(port);
            let took = read_tsc() - before;
            (took, before + took / 2, timer, apic_ticks())
        });
        looks.min_by_key(|&(took, ..)| took)
    };
    apic::start_masked_timer();
    let (_, tsc, timer, apic) = look()?;
    let passed = |now: u32| u64::from(now.wrapping_sub(timer) & BITS);
    while passed(inl(port)) < HZ * CALIBRATION_MS / 1000 && read_tsc() - tsc < LONGEST {
        spin_loop();
    }
    let (_, tsc_end, timer_end, apic_end) = look()?;
    apic::stop_timer();
    Rates::of(tsc_end - tsc, apic_end - apic, passed(timer_end), HZ)
}

/// Measures by the second channel of the 8254, which counts down to an output
/// that rises.
fn measure_by_pit() -> Option<Rates> {
    let count = PIT_HZ * CALIBRATION_MS / 1000;
    let control = inb(SYSTEM_CONTROL);
    outb(SYSTEM_CONTROL, (control & !0x02) | 0x01);
    // Channel 2, low then high byte, mode 0: the output rises at zero.
    outb(PIT_COMMAND, 0b1011_0000);
    outb(PIT_CHANNEL_2, count as u8);
    apic::start_masked_timer();
    outb(PIT_CHANNEL_2, (count >> 8) as u8);
    let tsc = read_tsc();
    while inb(SYSTEM_CONTROL) & 0x20 == 0 && read_tsc() - tsc < LONGEST {
        spin_loop();
    }
    let passed = read_tsc() - tsc;
    let apic = apic_ticks();
    apic::stop_timer();
    outb(SYSTEM_CONTROL, control);
    Rates::of(passed, apic, count, PIT_HZ)
}

/// What firmware or a driver before the kernel moved the boot CPU's TSC by.
static ADJUSTMENT: AtomicU64 = AtomicU64::new(0);
const IA32_TSC_ADJUST: u32 = 0x3b;

/// Whether the CPU tells, and takes, how far its TSC is from where it started.
fn has_adjustment() -> bool {
    const LEAF: u32 = 7;
    __cpuid(0).eax >= LEAF && __cpuid(LEAF).ebx & 1 << 1 != 0
}

pub(super) fn share_adjustment() {
    if has_adjustment() {
        ADJUSTMENT.store(read_msr(IA32_TSC_ADJUST), Ordering::Relaxed);
    }
}

/// Puts the TSC of this CPU in step with the boot CPU's. All of them start at
/// the same moment, but some firmware moves them apart after that.
pub(super) fn take_adjustment() {
    let adjustment = ADJUSTMENT.load(Ordering::Relaxed);
    if has_adjustment() && read_msr(IA32_TSC_ADJUST) != adjustment {
        write_msr(IA32_TSC_ADJUST, adjustment);
    }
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
    // An update takes 2 ms at most, and reading a port close to 1 us. Without
    // a clock every bit reads as one.
    for _ in 0..10_000 {
        if cmos(0x0a) & CMOS_STATUS_A_UPDATING == 0 {
            break;
        }
        spin_loop();
    }
    [0x00, 0x02, 0x04, 0x07, 0x08, 0x09, 0x32].map(cmos)
}

/// The time of the CMOS clock. Without one, every bit reads as set.
pub(super) fn rtc_unix_seconds() -> Option<u64> {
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
    let (month, day) = (decode(month), decode(day));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(century * 100 + decode(year), month, day);
    Some(days * 86_400 + hour_value * 3600 + decode(minute) * 60 + decode(second))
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
