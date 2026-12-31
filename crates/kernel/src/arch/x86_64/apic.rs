//! The legacy PIC (masked), the local APIC and the I/O APIC.
//!
//! Vectors: 0x20-0x2f the remapped, masked PIC (only its spurious IRQs 7
//! and 15 can land there), 0x30 + n I/O APIC input n, 0x50-0xef device
//! MSIs, 0xf0 the local APIC timer, 0xf1 the reschedule IPI, 0xff the
//! local APIC spurious vector.

use alloc::{boxed::Box, vec::Vec};
use core::{
    arch::asm,
    ops::{Range, RangeInclusive},
    sync::atomic::{fence, AtomicBool, AtomicU8, AtomicUsize, Ordering},
};

use spin::Once;

use super::{
    cpu::{self, outb, read_msr, write_msr},
    kvm,
};
use crate::{
    acpi::{IoApic, IsaOverride, Madt},
    irq::{self, Handler, LineHandler, Msi},
    log,
    mm::{paging::map_mmio, PhysAddr},
    mmio, percpu,
    sync::IrqSpinLock,
};

const PIC_VECTORS: RangeInclusive<u8> = 0x20..=0x2f;
const GSI_VECTOR_BASE: u8 = 0x30;
/// Vectors for message-signalled interrupts, past the I/O APIC inputs.
const MSI_VECTORS: Range<u8> = 0x50..0xf0;
/// Where a message to the local APIC goes; the destination APIC ID sits
/// in bits 12 to 19.
const MSI_ADDRESS: u64 = 0xfee0_0000;
const TIMER_VECTOR: u8 = 0xf0;
const KICK_VECTOR: u8 = 0xf1;
const SPURIOUS_VECTOR: u8 = 0xff;
const COM1_ISA_IRQ: u8 = 4;

const IA32_APIC_BASE: u32 = 0x1b;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const CPUID_X2APIC: u32 = 1 << 21;
const CPUID_TSC_DEADLINE: u32 = 1 << 24;
const X2APIC_MSR_BASE: u32 = 0x800;
const IA32_TSC_DEADLINE: u32 = 0x6e0;

const ID: u32 = 0x20;
const EOI: u32 = 0xb0;
const ICR_LOW: u32 = 0x300;
const ICR_HIGH: u32 = 0x310;
const ICR_DELIVERY_PENDING: u32 = 1 << 12;
const ICR_ASSERT: u32 = 1 << 14;
const ICR_TO_SELF: u32 = 0b01 << 18;
const ICR_LEVEL: u32 = 1 << 15;
const ICR_INIT: u32 = 0b101 << 8;
const ICR_STARTUP: u32 = 0b110 << 8;
const SPURIOUS: u32 = 0xf0;
/// The first of eight registers with a bit for each interrupt being served.
const IN_SERVICE: u32 = 0x100;
const TASK_PRIORITY: u32 = 0x80;
const VERSION: u32 = 0x30;
const LVT_TIMER: u32 = 0x320;
const LVT_THERMAL: u32 = 0x330;
const LVT_COUNTERS: u32 = 0x340;
const LVT_LINT0: u32 = 0x350;
const LVT_LINT1: u32 = 0x360;
const LVT_ERROR: u32 = 0x370;
const TIMER_INITIAL_COUNT: u32 = 0x380;
const TIMER_CURRENT_COUNT: u32 = 0x390;
const TIMER_DIVIDE: u32 = 0x3e0;
const LVT_MASKED: u32 = 1 << 16;
/// An NMI, in the interrupt command register too.
const LVT_NMI: u32 = 0b100 << 8;
const LVT_DELIVERY: u32 = 0b111 << 8;
const LVT_SMI: u32 = 0b010 << 8;
const LVT_TSC_DEADLINE: u32 = 0b10 << 17;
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
/// Whether the timers wait for a value of the TSC and not for a count.
static TIMER_TAKES_DEADLINES: AtomicBool = AtomicBool::new(false);
static CONSOLE_VECTOR: AtomicU8 = AtomicU8::new(0);
static LINES: Once<Lines> = Once::new();
/// Held while an I/O APIC is told a register and then what to do with it.
static SELECTED: IrqSpinLock<()> = IrqSpinLock::new(());
static NEXT_MSI_VECTOR: AtomicU8 = AtomicU8::new(MSI_VECTORS.start);

pub(super) fn init(madt: &Madt) {
    mask_pic();
    init_local_apic();
    LINES.call_once(|| Lines {
        io_apics: madt.io_apics.iter().map(MappedIoApic::new).collect(),
        overrides: madt.isa_overrides.clone(),
    });
    route_console();
}

/// What the lines of old devices go through.
struct Lines {
    io_apics: Vec<MappedIoApic>,
    overrides: Vec<IsaOverride>,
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

/// Enables this CPU's local APIC, in x2APIC mode when the CPU has it,
/// with its timer and error interrupts masked. The boot CPU takes the NMIs of
/// the board.
pub(super) fn init_local_apic() {
    let base = read_msr(IA32_APIC_BASE);
    if cpu::feature_ecx() & CPUID_X2APIC != 0 {
        write_msr(IA32_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
    } else {
        write_msr(IA32_APIC_BASE, base | APIC_BASE_ENABLE);
        // Every CPU's local APIC answers at the same address.
        if XAPIC_BASE.load(Ordering::Relaxed) == 0 {
            let mmio = map_mmio(PhysAddr::new(base & APIC_BASE_ADDRESS), 4096)
                .expect("cannot map the local APIC");
            XAPIC_BASE.store(mmio.as_u64() as usize, Ordering::Relaxed);
        }
    }
    write(LVT_LINT0, LVT_MASKED);
    write(LVT_LINT1, LVT_MASKED);
    write(LVT_ERROR, LVT_MASKED);
    // Older local APICs lack these two.
    let entries = (read(VERSION) >> 16) & 0xff;
    if entries >= 4 {
        write(LVT_COUNTERS, LVT_MASKED);
    }
    // The cooling of the machine may depend on an SMI to the firmware.
    if entries >= 5 && read(LVT_THERMAL) & LVT_DELIVERY != LVT_SMI {
        write(LVT_THERMAL, LVT_MASKED);
    }
    write(LVT_TIMER, LVT_MASKED | u32::from(TIMER_VECTOR));
    write(TIMER_DIVIDE, DIVIDE_BY_16);
    write(SPURIOUS, SOFTWARE_ENABLE | u32::from(SPURIOUS_VECTOR));
    // Off, as a kernel leaves it that starts another one, the APIC keeps every
    // entry masked whatever is written there.
    if percpu::this().id == 0 {
        write(LVT_LINT1, LVT_NMI);
    }
    end_served();
}

/// Ends the interrupts that whatever ran before took and did not end. Lower
/// ones would never come in. One that waited is served in its place and
/// takes a turn of its own.
fn end_served() {
    let is_serving = || (0..8).any(|word| read(IN_SERVICE + word * 0x10) != 0);
    for _ in 0..=u8::MAX {
        if !is_serving() {
            return;
        }
        write(EOI, 0);
    }
}

/// Masks every line, and with them the interrupts that old devices send.
pub(super) fn mask_lines() {
    for io_apic in LINES.get().iter().flat_map(|lines| &lines.io_apics) {
        for input in 0..io_apic.inputs {
            io_apic_write(io_apic.mmio, IOREDTBL + 2 * input, REDIRECT_MASKED);
        }
    }
}

/// Has this CPU take no more interrupts but for the ones that start it. Its
/// local APIC stays on for those.
pub(super) fn stop_cpu() {
    if timer_takes_deadlines() {
        start_timer_until(0);
    }
    stop_timer();
    for entry in [LVT_TIMER, LVT_LINT0, LVT_ERROR] {
        write(entry, LVT_MASKED);
    }
    end_served();
    write(SPURIOUS, u32::from(SPURIOUS_VECTOR));
}

/// Has `handler` run on this CPU for each interrupt of `device`, whose line is
/// `isa_irq` on a PC. The handler quiets the device, if the line says so by
/// its level.
pub(super) fn serve_line(
    isa_irq: u8,
    device: &'static str,
    handler: Handler,
) -> Result<(), &'static str> {
    let (input, vector) = find_line(isa_irq)?;
    let handler = move || {
        handler();
        true
    };
    if irq::serve(usize::from(vector), device, Box::new(handler)) {
        input.lead_to(vector, id());
    }
    Ok(())
}

/// Has `handler` run on the first CPU for the PCI interrupt pins that lead to
/// `isa_irq`, by what the firmware left in the functions' configuration.
///
/// The inputs of the I/O APIC that the pins have for themselves are in the
/// byte code of ACPI, which the kernel does not run. QEMU's chipsets raise the
/// line of a PC as well, and its tables say of the lines that pins lead to
/// that a level raises them. Without that nothing may ever come.
pub(super) fn serve_pin(
    isa_irq: u8,
    device: &'static str,
    handler: LineHandler,
) -> Result<(), &'static str> {
    const UNKNOWN: &str = "no known line for the interrupt pin";
    let (input, vector) = find_line(isa_irq).map_err(|_| UNKNOWN)?;
    if input.signal & REDIRECT_LEVEL == 0 {
        return Err(UNKNOWN);
    }
    let first = percpu::get(0).ok_or("no first CPU")?.hardware_id;
    if irq::serve(usize::from(vector), device, handler) {
        input.lead_to(vector, first as u32);
    }
    Ok(())
}

/// An input of an I/O APIC, and how the line at it speaks.
struct Input {
    mmio: usize,
    number: u32,
    signal: u32,
}

impl Input {
    /// Sends what comes in to the CPU with the local APIC `apic_id`.
    fn lead_to(&self, vector: u8, apic_id: u32) {
        let entry = IOREDTBL + 2 * self.number;
        let _selected = SELECTED.lock();
        io_apic_write(self.mmio, entry + 1, apic_id << 24);
        io_apic_write(self.mmio, entry, u32::from(vector) | self.signal);
    }
}

/// Has the line that raises `vector` interrupt no more, on whichever CPU that
/// was.
fn mask_line(vector: u8) {
    let gsi = u32::from(vector - GSI_VECTOR_BASE);
    let io_apics = LINES.get().into_iter().flat_map(|lines| &lines.io_apics);
    for io_apic in io_apics {
        let input = gsi.checked_sub(io_apic.gsi_base);
        if let Some(input) = input.filter(|&input| input < io_apic.inputs) {
            let entry = IOREDTBL + 2 * input;
            let _selected = SELECTED.lock();
            let now = io_apic_read(io_apic.mmio, entry);
            io_apic_write(io_apic.mmio, entry, now | REDIRECT_MASKED);
        }
    }
}

/// Where the line `isa_irq` of a PC ends, which the firmware may have moved,
/// and the vector for it.
fn find_line(isa_irq: u8) -> Result<(Input, u8), &'static str> {
    let Lines {
        io_apics,
        overrides,
    } = LINES.get().ok_or("no I/O APIC yet")?;
    let (gsi, flags) = overrides
        .iter()
        .find(|o| o.source == isa_irq)
        .map_or((u32::from(isa_irq), 0), |o| (o.gsi, o.flags));
    let io_apic = io_apics
        .iter()
        .find(|io_apic| (io_apic.gsi_base..io_apic.gsi_base + io_apic.inputs).contains(&gsi))
        .ok_or("no I/O APIC serves the line")?;
    let vector = u8::try_from(gsi)
        .ok()
        .and_then(|gsi| gsi.checked_add(GSI_VECTOR_BASE))
        .filter(|&vector| vector < MSI_VECTORS.start)
        .ok_or("no vector for the line")?;

    // MPS INTI flags: polarity 0b11 is active low and trigger 0b11 is
    // level; anything else keeps the ISA default, active high and edge.
    let mut signal = 0;
    if flags & 0b11 == 0b11 {
        signal |= REDIRECT_ACTIVE_LOW;
    }
    if (flags >> 2) & 0b11 == 0b11 {
        signal |= REDIRECT_LEVEL;
    }
    let input = Input {
        mmio: io_apic.mmio,
        number: gsi - io_apic.gsi_base,
        signal,
    };
    Ok((input, vector))
}

/// Sends the console's interrupts to this CPU.
fn route_console() {
    match find_line(COM1_ISA_IRQ) {
        Ok((input, vector)) => {
            CONSOLE_VECTOR.store(vector, Ordering::Relaxed);
            input.lead_to(vector, id());
        }
        Err(why) => log!(Warning, "Epitaph serial input: {why}"),
    }
}

/// Whether [`route_console`] found a way.
pub(super) fn routes_console() -> bool {
    CONSOLE_VECTOR.load(Ordering::Relaxed) != 0
}

fn io_apic_read(mmio: usize, register: u32) -> u32 {
    unsafe {
        mmio::write::<u32>(mmio + IOREGSEL, register);
        mmio::read::<u32>(mmio + IOWIN)
    }
}

fn io_apic_write(mmio: usize, register: u32, value: u32) {
    unsafe {
        mmio::write::<u32>(mmio + IOREGSEL, register);
        mmio::write::<u32>(mmio + IOWIN, value);
    }
}

fn read(register: u32) -> u32 {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => read_msr(X2APIC_MSR_BASE + (register >> 4)) as u32,
        base => unsafe { mmio::read::<u32>(base + register as usize) },
    }
}

fn write(register: u32, value: u32) {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => write_msr(X2APIC_MSR_BASE + (register >> 4), u64::from(value)),
        base => unsafe { mmio::write::<u32>(base + register as usize, value) },
    }
}

fn id() -> u32 {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => read(ID),
        _ => read(ID) >> 24,
    }
}

/// Lets this CPU's timer interrupt once it is started, at a value of the TSC
/// where the CPU can do that: that takes one write, which hypervisors are
/// quick about, and no conversion between two clocks.
pub(super) fn enable_timer() {
    let takes_deadlines = timer_can_take_deadlines();
    let mode = if takes_deadlines { LVT_TSC_DEADLINE } else { 0 };
    write(LVT_TIMER, mode | u32::from(TIMER_VECTOR));
    // A deadline written before the mode takes effect is lost.
    fence(Ordering::SeqCst);
    TIMER_TAKES_DEADLINES.store(takes_deadlines, Ordering::Relaxed);
}

pub(super) fn timer_can_take_deadlines() -> bool {
    cpu::feature_ecx() & CPUID_TSC_DEADLINE != 0
}

pub(super) fn timer_takes_deadlines() -> bool {
    TIMER_TAKES_DEADLINES.load(Ordering::Relaxed)
}

/// Has the timer interrupt once the TSC reads `deadline`, at once if it does.
pub(super) fn start_timer_until(deadline: u64) {
    write_msr(IA32_TSC_DEADLINE, deadline);
}

/// Has the timer interrupt after `count` ticks at the rate
/// `clock::calibrate` measured.
pub(super) fn start_timer(count: u32) {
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

/// `user` says whether the interrupt came in user mode.
pub(super) fn handle_irq(vector: u8, user: bool) {
    if vector == SPURIOUS_VECTOR || PIC_VECTORS.contains(&vector) {
        return;
    }
    if vector == TIMER_VECTOR {
        crate::irq::count::timer();
        #[cfg(feature = "kvm")]
        let user = user || percpu::this().has_run_guest.load(Ordering::Relaxed);
        crate::sched::on_timer_interrupt(user);
    } else if vector == KICK_VECTOR {
        // Acknowledged first: the handler may kick back.
        acknowledge();
        super::nmi::report();
        crate::smp::on_kick();
        return;
    } else if vector == CONSOLE_VECTOR.load(Ordering::Relaxed) {
        crate::console::on_interrupt();
    } else if irq::dispatch(usize::from(vector)) {
        mask_line(vector);
    }
    acknowledge();
}

/// Has this CPU take only the interrupts with the highest vectors, which are
/// the timer's and the one between CPUs, and forget those that it serves.
pub(super) fn let_only_timer_in() {
    end_served();
    write(TASK_PRIORITY, u32::from(MSI_VECTORS.end - 1));
}

#[cfg(feature = "ktest")]
pub(super) fn let_all_in() {
    write(TASK_PRIORITY, 0);
}

/// Ends an interrupt that came after [`let_only_timer_in`], and does nothing
/// else for it.
pub(super) fn end_last(vector: u8) {
    if matches!(vector, TIMER_VECTOR | KICK_VECTOR) {
        acknowledge();
    }
}

/// Says that this CPU has served the interrupt it was last sent.
fn acknowledge() {
    if !kvm::acknowledge() {
        write(EOI, 0);
    }
}

/// A vector for each CPU in `cpus`, as the message that raises it there:
/// fixed delivery, edge triggered, physical destination. The slot of each
/// is its vector.
pub(super) fn allocate_msi(cpus: &[usize]) -> Result<Vec<(Msi, usize)>, &'static str> {
    let count = u8::try_from(cpus.len()).map_err(|_| "too many MSI vectors")?;
    let first = NEXT_MSI_VECTOR
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(count)
                .filter(|&end| end <= MSI_VECTORS.end)
        })
        .map_err(|_| "out of MSI vectors")?;
    cpus.iter()
        .zip(first..)
        .map(|(&cpu, vector)| {
            let apic_id = percpu::get(cpu).ok_or("no such CPU")?.hardware_id;
            if apic_id > 0xff {
                return Err("an MSI cannot reach an APIC ID above 255");
            }
            let message = Msi {
                address: MSI_ADDRESS | apic_id << 12,
                data: u32::from(vector),
            };
            Ok((message, usize::from(vector)))
        })
        .collect()
}

/// Sends the reschedule IPI to the CPU whose local APIC is `apic_id`.
pub(super) fn send_kick(apic_id: u32) {
    send(apic_id, u32::from(KICK_VECTOR) | ICR_ASSERT);
}

/// Sends the reschedule IPI to this CPU from an NMI, which may have come in the
/// middle of [`send`]. The destination that wrote stays, as this names none.
pub(super) fn kick_self() {
    const PATIENCE: u32 = 100_000;
    let command = u32::from(KICK_VECTOR) | ICR_ASSERT | ICR_TO_SELF;
    if XAPIC_BASE.load(Ordering::Relaxed) != 0 {
        for _ in 0..PATIENCE {
            if read(ICR_LOW) & ICR_DELIVERY_PENDING == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        write(ICR_LOW, command);
    } else if read_msr(IA32_APIC_BASE) & APIC_BASE_X2APIC != 0 {
        write_msr(X2APIC_MSR_BASE + (ICR_LOW >> 4), command.into());
    }
}

/// Has this CPU take an NMI. The shorthand for itself goes with none.
#[cfg(feature = "ktest")]
pub(super) fn send_nmi_to_self() {
    send(id(), LVT_NMI | ICR_ASSERT);
}

/// Sends INIT, which resets the CPU into waiting for a startup IPI.
pub(super) fn send_init(apic_id: u32) {
    send(apic_id, ICR_INIT | ICR_ASSERT | ICR_LEVEL);
}

/// Sends a startup IPI: the CPU starts in real mode at `page * 4096`.
pub(super) fn send_startup(apic_id: u32, page: u8) {
    send(apic_id, ICR_STARTUP | ICR_ASSERT | u32::from(page));
}

/// Writes the interrupt command register: one 64-bit write in x2APIC
/// mode, the destination then the command in xAPIC mode, which no
/// interrupt on this CPU may split. What this CPU stored before is there for
/// the one that gets the interrupt. The write in xAPIC mode sees to that, as
/// one to device memory, but `wrmsr` does not wait for stores.
fn send(apic_id: u32, command: u32) {
    match XAPIC_BASE.load(Ordering::Relaxed) {
        0 => {
            // SAFETY: the instructions only wait.
            unsafe { asm!("mfence", "lfence", options(nostack, preserves_flags)) };
            write_msr(
                X2APIC_MSR_BASE + (ICR_LOW >> 4),
                (u64::from(apic_id) << 32) | u64::from(command),
            );
        }
        _ => {
            let interrupts = <cpu::Cpu as crate::arch::Cpu>::disable_interrupts(cpu::Cpu);
            write(ICR_HIGH, apic_id << 24);
            write(ICR_LOW, command);
            while read(ICR_LOW) & ICR_DELIVERY_PENDING != 0 {
                core::hint::spin_loop();
            }
            <cpu::Cpu as crate::arch::Cpu>::restore_interrupts(cpu::Cpu, interrupts);
        }
    }
}
