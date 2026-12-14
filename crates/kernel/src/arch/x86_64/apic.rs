//! The legacy PIC (masked), the local APIC and the I/O APIC.
//!
//! Vectors: 0x20-0x2f the remapped, masked PIC (only its spurious IRQs 7
//! and 15 can land there), 0x30 + n I/O APIC input n, 0xf0 the local
//! APIC timer, 0xff the local APIC spurious vector.

use alloc::vec::Vec;
use core::{
    ops::RangeInclusive,
    sync::atomic::{AtomicU8, AtomicUsize, Ordering},
};

use super::cpu::{self, outb, read_msr, write_msr};
use crate::{
    acpi::{IoApic, Madt},
    mm::{paging::map_mmio, PhysAddr},
};

const PIC_VECTORS: RangeInclusive<u8> = 0x20..=0x2f;
const GSI_VECTOR_BASE: u8 = 0x30;
const TIMER_VECTOR: u8 = 0xf0;
const SPURIOUS_VECTOR: u8 = 0xff;
const COM1_ISA_IRQ: u8 = 4;

const IA32_APIC_BASE: u32 = 0x1b;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const CPUID_X2APIC: u32 = 1 << 21;
const X2APIC_MSR_BASE: u32 = 0x800;

const ID: u32 = 0x20;
const EOI: u32 = 0xb0;
const SPURIOUS: u32 = 0xf0;
const LVT_TIMER: u32 = 0x320;
const LVT_LINT0: u32 = 0x350;
const LVT_ERROR: u32 = 0x370;
const TIMER_INITIAL_COUNT: u32 = 0x380;
const TIMER_CURRENT_COUNT: u32 = 0x390;
const TIMER_DIVIDE: u32 = 0x3e0;
const LVT_MASKED: u32 = 1 << 16;
const SOFTWARE_ENABLE: u32 = 1 << 8;
const DIVIDE_BY_16: u32 = 0b0011;

const IOREGSEL: usize = 0x00;
const IOWIN: usize = 0x10;
const IOAPIC_VERSION: u32 = 0x01;
const IOREDTBL: u32 = 0x10;
const REDIRECT_ACTIVE_LOW: u32 = 1 << 13;
const REDIRECT_LEVEL: u32 = 1 << 15;
const REDIRECT_MASKED: u32 = 1 << 16;

/// The local APIC's MMIO mapping, or zero in x2APIC mode.
static XAPIC_BASE: AtomicUsize = AtomicUsize::new(0);
static CONSOLE_VECTOR: AtomicU8 = AtomicU8::new(0);

pub(super) fn init(madt: &Madt) {
    mask_pic();
    init_local_apic();
    let io_apics: Vec<MappedIoApic> = madt.io_apics.iter().map(MappedIoApic::new).collect();
    route_console(madt, &io_apics);
}

/// An I/O APIC with every input masked until something routes it.
struct MappedIoApic {
    mmio: usize,
    gsi_base: u32,
    inputs: u32,
}

impl MappedIoApic {
    fn new(io_apic: &IoApic) -> Self {
        let mmio = map_mmio(PhysAddr::new(io_apic.address), 0x20)
            .expect("cannot map an I/O APIC")
            .as_u64() as usize;
        let inputs = ((io_apic_read(mmio, IOAPIC_VERSION) >> 16) & 0xff) + 1;
        for input in 0..inputs {
            io_apic_write(mmio, IOREDTBL + 2 * input, REDIRECT_MASKED);
        }
        Self {
            mmio,
            gsi_base: io_apic.gsi_base,
            inputs,
        }
    }
}

fn mask_pic() {
    for (command, data, base, cascade) in [(0x20, 0x21, 0x20, 4), (0xa0, 0xa1, 0x28, 2)] {
        outb(command, 0x11);
        outb(data, base);
        outb(data, cascade);
        outb(data, 0x01);
        outb(data, 0xff);
    }
}

fn init_local_apic() {
    let base = read_msr(IA32_APIC_BASE);
    if cpu::feature_ecx() & CPUID_X2APIC != 0 {
        write_msr(IA32_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
    } else {
        write_msr(IA32_APIC_BASE, base | APIC_BASE_ENABLE);
        let mmio = map_mmio(PhysAddr::new(base & APIC_BASE_ADDRESS), 4096)
            .expect("cannot map the local APIC");
        XAPIC_BASE.store(mmio.as_u64() as usize, Ordering::Relaxed);
    }
    write(LVT_LINT0, LVT_MASKED);
    write(LVT_ERROR, LVT_MASKED);
    write(LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
    write(TIMER_DIVIDE, DIVIDE_BY_16);
    write(SPURIOUS, SOFTWARE_ENABLE | u32::from(SPURIOUS_VECTOR));
}

/// Sends the console's ISA IRQ, through any MADT override, to this CPU.
fn route_console(madt: &Madt, io_apics: &[MappedIoApic]) {
    let (gsi, flags) = madt
        .isa_overrides
        .iter()
        .find(|o| o.source == COM1_ISA_IRQ)
        .map_or((u32::from(COM1_ISA_IRQ), 0), |o| (o.gsi, o.flags));
    let io_apic = io_apics
        .iter()
        .find(|io_apic| (io_apic.gsi_base..io_apic.gsi_base + io_apic.inputs).contains(&gsi))
        .expect("no I/O APIC serves the console IRQ");
    let (mmio, input) = (io_apic.mmio, gsi - io_apic.gsi_base);

    // MPS INTI flags: polarity 0b11 is active low and trigger 0b11 is
    // level; anything else keeps the ISA default, active high and edge.
    let mut low = u32::from(GSI_VECTOR_BASE) + gsi;
    if flags & 0b11 == 0b11 {
        low |= REDIRECT_ACTIVE_LOW;
    }
    if (flags >> 2) & 0b11 == 0b11 {
        low |= REDIRECT_LEVEL;
    }
    io_apic_write(mmio, IOREDTBL + 2 * input + 1, id() << 24);
    io_apic_write(mmio, IOREDTBL + 2 * input, low);
    CONSOLE_VECTOR.store(low as u8, Ordering::Relaxed);
}

fn io_apic_read(mmio: usize, register: u32) -> u32 {
    unsafe {
        ((mmio + IOREGSEL) as *mut u32).write_volatile(register);
        ((mmio + IOWIN) as *const u32).read_volatile()
    }
}

fn io_apic_write(mmio: usize, register: u32, value: u32) {
    unsafe {
        ((mmio + IOREGSEL) as *mut u32).write_volatile(register);
        ((mmio + IOWIN) as *mut u32).write_volatile(value);
    }
}

fn read(register: u32) -> u32 {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => read_msr(X2APIC_MSR_BASE + (register >> 4)) as u32,
        base => unsafe { ((base + register as usize) as *const u32).read_volatile() },
    }
}

fn write(register: u32, value: u32) {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => write_msr(X2APIC_MSR_BASE + (register >> 4), u64::from(value)),
        base => unsafe { ((base + register as usize) as *mut u32).write_volatile(value) },
    }
}

fn id() -> u32 {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => read(ID),
        _ => read(ID) >> 24,
    }
}

/// Starts the one-shot timer; it interrupts after `count` ticks at the
/// rate `clock::calibrate` measured.
pub(super) fn start_timer(count: u32) {
    write(LVT_TIMER, u32::from(TIMER_VECTOR));
    write(TIMER_INITIAL_COUNT, count);
}

/// Starts the timer from its largest count with its interrupt masked, for
/// calibration.
pub(super) fn start_masked_timer() {
    write(LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
    write(TIMER_INITIAL_COUNT, u32::MAX);
}

pub(super) fn timer_count() -> u32 {
    read(TIMER_CURRENT_COUNT)
}

pub(super) fn stop_timer() {
    write(TIMER_INITIAL_COUNT, 0);
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_irq_entry(vector: u64) {
    let vector = vector as u8;
    if vector == SPURIOUS_VECTOR || PIC_VECTORS.contains(&vector) {
        return;
    }
    if vector == TIMER_VECTOR {
        crate::sched::on_timer_interrupt();
    } else if vector == CONSOLE_VECTOR.load(Ordering::Relaxed) {
        crate::console::on_input_interrupt();
    }
    write(EOI, 0);
}
