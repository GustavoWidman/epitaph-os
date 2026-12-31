//! GICv3: the distributor, this CPU's redistributor and the system-register
//! CPU interface.
//!
//! INTIDs: 0 the reschedule IPI (an SGI), 27 the EL1 virtual timer (a
//! PPI), the SPI of the serial port that ACPI names, and 35 to 38 the PCI
//! interrupt pins of QEMU's `virt`. Device MSIs are LPIs,
//! 8192 and up (see `its`), or where there is no ITS other SPIs (see
//! `gicv2m`).

use alloc::vec::Vec;
use core::{
    arch::asm,
    ops::Range,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};

use super::{firmware, gicv2m, its, timer, uaccess::KernelFrame};
use crate::{
    acpi::{Madt, MPIDR_AFFINITY},
    irq::{self, LineHandler, SLOTS},
    mm::{paging::map_mmio, PhysAddr},
    mmio,
    percpu::{self, MAX_CPUS},
    profile::Interrupted,
    sync::IrqSpinLock,
};

pub(super) const VIRTUAL_TIMER_INTID: u32 = 27;
const KICK_INTID: u32 = 0;
const PRIORITY: u8 = 0xa0;
/// More urgent than all others.
const URGENT: u8 = 0x80;
/// INTIDs 1020 to 1023 are special: no interrupt to handle.
const SPECIAL_INTIDS: Range<u32> = 1020..1024;

/// The interrupt pins of the root's bus on QEMU's `virt`.
const PINS: Range<u32> = 35..39;
/// The `irq` slots of messages. The pins have those after them.
pub(super) const MESSAGES: usize = SLOTS - 4;

const GICD_SIZE: usize = 0x1_0000;
const GICD_CTLR: usize = 0x0000;
const GICD_TYPER: usize = 0x0004;
const GICD_ICENABLER: usize = 0x0180;
const GICD_IGROUPR: usize = 0x0080;
const GICD_ISENABLER: usize = 0x0100;
const GICD_ICPENDR: usize = 0x0280;
const GICD_ICACTIVER: usize = 0x0380;
const GICD_IPRIORITYR: usize = 0x0400;
const GICD_ICFGR: usize = 0x0c00;
const GICD_IROUTER: usize = 0x6000;
const GICD_CTLR_RWP: u32 = 1 << 31;
/// Affinity routing and group 1 enable, in either security view.
const GICD_CTLR_ARE_GRP1: u32 = (1 << 4) | GICD_CTLR_GRP1;
const GICD_CTLR_GRP1: u32 = 1 << 1;

/// Each redistributor is an RD frame and an SGI frame, 64 KiB each, plus
/// two more frames when it supports virtual LPIs.
const GICR_FRAME: usize = 0x1_0000;
const GICR_TYPER: usize = 0x0008;
const GICR_WAKER: usize = 0x0014;
const GICR_TYPER_VLPIS: u64 = 1 << 1;
const GICR_TYPER_LAST: u64 = 1 << 4;
const GICR_WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;
const GICR_IGROUPR0: usize = GICR_FRAME + 0x0080;
const GICR_ISENABLER0: usize = GICR_FRAME + 0x0100;
const GICR_ICENABLER0: usize = GICR_FRAME + 0x0180;
const GICR_ICPENDR0: usize = GICR_FRAME + 0x0280;
const GICR_ISACTIVER0: usize = GICR_FRAME + 0x0300;
const GICR_ICACTIVER0: usize = GICR_FRAME + 0x0380;
pub(super) const GICR_CTLR: usize = 0x0000;
pub(super) const GICR_CTLR_RWP: u32 = 1 << 3;
const GICR_IPRIORITYR: usize = GICR_FRAME + 0x0400;

static DISTRIBUTOR: AtomicUsize = AtomicUsize::new(0);
/// The INTID of the serial port, or 0, which is none of a device.
static CONSOLE_INTID: AtomicU32 = AtomicU32::new(0);
/// The MADT's redistributor ranges, mapped whole once for every CPU to
/// find its own in: virtual address, physical address and length.
static REDISTRIBUTORS: IrqSpinLock<Vec<(usize, u64, usize)>> = IrqSpinLock::new(Vec::new());
/// Where each CPU's own is mapped.
static FRAMES: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];
/// The interrupt that a CPU took and leaves after [`let_only_timer_in`], or
/// [`NO_INTID`].
static LEFT: AtomicU32 = AtomicU32::new(NO_INTID);
const NO_INTID: u32 = 1023;

pub(super) fn init(madt: &Madt) {
    let gicd = map_mmio(
        PhysAddr::new(
            madt.gic_distributor
                .expect("the MADT lists no GIC distributor"),
        ),
        GICD_SIZE,
    )
    .expect("cannot map the GIC distributor")
    .as_u64() as usize;
    DISTRIBUTOR.store(gicd, Ordering::Relaxed);
    let typer = read32(gicd + GICD_TYPER);
    // Start with every SPI disabled; the console enables its own. One that
    // whatever ran before left pending or active would come in then, or
    // never again.
    let words = (typer & 0x1f) as usize + 1;
    for register in [GICD_ICENABLER, GICD_ICPENDR, GICD_ICACTIVER] {
        for word in 1..words {
            write32(gicd + register + word * 4, u32::MAX);
        }
        wait_while_set(gicd + GICD_CTLR, GICD_CTLR_RWP);
    }
    write32(
        gicd + GICD_CTLR,
        read32(gicd + GICD_CTLR) | GICD_CTLR_ARE_GRP1,
    );
    wait_while_set(gicd + GICD_CTLR, GICD_CTLR_RWP);
    *REDISTRIBUTORS.lock() = madt
        .gic_redistributors
        .iter()
        .map(|&(base, length)| {
            let mapped = map_mmio(PhysAddr::new(base), length as usize)
                .expect("cannot map the GIC redistributors");
            (mapped.as_u64() as usize, base, length as usize)
        })
        .collect();
    its::init_lpis(typer, &madt.gic_its, find_redistributor().0);
    init_cpu();
    its::init_its(&madt.gic_its);
    gicv2m::init(&madt.gic_msi_frames);
}

/// Wakes this CPU's redistributor, enables its reschedule SGI and timer
/// PPI, and turns on its CPU interface.
pub(super) fn init_cpu() {
    let (gicr, phys) = find_redistributor();
    FRAMES[percpu::this().id].store(gicr, Ordering::Relaxed);
    write32(
        gicr + GICR_WAKER,
        read32(gicr + GICR_WAKER) & !GICR_WAKER_PROCESSOR_SLEEP,
    );
    wait_while_set(gicr + GICR_WAKER, GICR_WAKER_CHILDREN_ASLEEP);
    write32(gicr + GICR_ICENABLER0, u32::MAX);
    wait_while_set(gicr + GICR_CTLR, GICR_CTLR_RWP);
    write32(gicr + GICR_ICPENDR0, u32::MAX);
    write32(gicr + GICR_ICACTIVER0, u32::MAX);
    let bits = (1 << VIRTUAL_TIMER_INTID) | (1 << KICK_INTID);
    write32(gicr + GICR_IGROUPR0, read32(gicr + GICR_IGROUPR0) | bits);
    for intid in [VIRTUAL_TIMER_INTID, KICK_INTID] {
        write8(gicr + GICR_IPRIORITYR + intid as usize, PRIORITY);
    }
    write32(gicr + GICR_ISENABLER0, bits);
    let typer = unsafe { mmio::read::<u64>(gicr + GICR_TYPER) };
    its::init_cpu(gicr, phys, typer);

    enable_cpu_interface();
}

/// What raises an SPI.
pub(super) enum Trigger {
    Level,
    Edge,
}

/// Routes the SPI `intid` of the serial port to this CPU.
pub(super) fn enable_console_interrupt(intid: u32) {
    CONSOLE_INTID.store(intid, Ordering::Relaxed);
    enable_spi(intid, affinity(), Trigger::Level);
}

/// Routes the SPI `intid` to the CPU with MPIDR affinity `affinity`, and lets
/// it through.
pub(super) fn enable_spi(intid: u32, affinity: u64, trigger: Trigger) {
    // SPIs share the registers that have less than a byte for each.
    static SHARED: IrqSpinLock<()> = IrqSpinLock::new(());
    let _shared = SHARED.lock();
    let gicd = DISTRIBUTOR.load(Ordering::Relaxed);
    let (word, bit) = ((intid / 32) as usize * 4, 1 << (intid % 32));
    write32(
        gicd + GICD_IGROUPR + word,
        read32(gicd + GICD_IGROUPR + word) | bit,
    );
    write8(gicd + GICD_IPRIORITYR + intid as usize, PRIORITY);
    let config = gicd + GICD_ICFGR + (intid / 16) as usize * 4;
    let shift = (intid % 16) * 2;
    let kind = match trigger {
        Trigger::Level => 0b00,
        Trigger::Edge => 0b10,
    };
    write32(config, read32(config) & !(0b11 << shift) | kind << shift);
    let router = gicd + GICD_IROUTER + intid as usize * 8;
    unsafe { mmio::write::<u64>(router, affinity) };
    write32(gicd + GICD_ISENABLER + word, bit);
}

/// Has the distributor pass the SPI `intid` on no more.
fn disable_spi(intid: u32) {
    let gicd = DISTRIBUTOR.load(Ordering::Relaxed);
    let word = (intid / 32) as usize * 4;
    write32(gicd + GICD_ICENABLER + word, 1 << (intid % 32));
    wait_while_set(gicd + GICD_CTLR, GICD_CTLR_RWP);
}

/// Has `handler` run on the first CPU while the PCI interrupt pin `pin` of the
/// root's bus is up. Where the pins lead is in the byte code of ACPI, which
/// the kernel does not run, so it knows that of QEMU's `virt` alone.
pub(super) fn serve_pin(
    pin: u8,
    device: &'static str,
    handler: LineHandler,
) -> Result<(), &'static str> {
    if !timer::is_on_virt() {
        return Err("no known line for the interrupt pin");
    }
    let first = percpu::get(0).ok_or("no first CPU")?.hardware_id;
    let pin = pin % 4;
    if irq::serve(MESSAGES + usize::from(pin), device, handler) {
        enable_spi(PINS.start + u32::from(pin), first, Trigger::Level);
    }
    Ok(())
}

/// This CPU's redistributor: its mapping and its physical address.
fn find_redistributor() -> (usize, u64) {
    let affinity = affinity();
    let wanted = ((affinity >> 32) << 24) | (affinity & 0xff_ffff);
    let ranges = REDISTRIBUTORS.lock().clone();
    for (base, phys, length) in ranges {
        let mut offset = 0;
        while offset < length {
            let frame = base + offset;
            let typer = unsafe { mmio::read::<u64>(frame + GICR_TYPER) };
            if typer >> 32 == wanted {
                return (frame, phys + offset as u64);
            }
            if typer & GICR_TYPER_LAST != 0 {
                break;
            }
            let frames = if typer & GICR_TYPER_VLPIS != 0 { 4 } else { 2 };
            offset += frames * GICR_FRAME;
        }
    }
    panic!("no GIC redistributor for this CPU");
}

/// MPIDR_EL1 affinity in the GICD_IROUTER layout: Aff3 at bits 32-39,
/// Aff2 to Aff0 at bits 0-23.
pub(super) fn affinity() -> u64 {
    let mpidr: u64;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack, preserves_flags)) };
    mpidr & MPIDR_AFFINITY
}

/// Sends the reschedule SGI to the CPU with MPIDR affinity `affinity`.
/// ICC_SGI1R_EL1 names a cluster by Aff3 to Aff1 and CPUs in it by a bit
/// per Aff0 below 16.
pub(super) fn send_kick(affinity: u64) {
    let aff0 = affinity & 0xff;
    let aff1 = (affinity >> 8) & 0xff;
    let aff2 = (affinity >> 16) & 0xff;
    let aff3 = (affinity >> 32) & 0xff;
    let value =
        (aff3 << 48) | (aff2 << 32) | (u64::from(KICK_INTID) << 24) | (aff1 << 16) | (1 << aff0);
    unsafe {
        asm!(
            "dsb ishst",
            "msr icc_sgi1r_el1, {}",
            "isb",
            in(reg) value,
            options(nostack, preserves_flags)
        )
    };
}

fn enable_cpu_interface() {
    clear_active_priorities();
    // SAFETY: the registers are this CPU's, which takes no interrupts yet.
    unsafe {
        asm!(
            "mov {tmp}, #0xff",
            "msr icc_pmr_el1, {tmp}",
            "msr icc_bpr1_el1, xzr",
            "mov {tmp}, #1",
            "msr icc_igrpen1_el1, {tmp}",
            "isb",
            tmp = out(reg) _,
            options(nomem, nostack, preserves_flags)
        )
    };
}

/// Forgets the interrupts that this CPU took and did not end, after which it
/// takes none of the same priority.
fn clear_active_priorities() {
    let control: u64;
    // SAFETY: the registers are this CPU's, which takes no interrupts yet.
    // There are more of them the more bits a priority has.
    unsafe {
        asm!(
            "mrs {control}, icc_sre_el1",
            "orr {control}, {control}, #1",
            "msr icc_sre_el1, {control}",
            "isb",
            "mrs {control}, icc_ctlr_el1",
            control = out(reg) control,
            options(nomem, nostack, preserves_flags)
        );
        let priority_bits = (control >> 8 & 0b111) + 1;
        if priority_bits > 6 {
            asm!(
                "msr icc_ap1r2_el1, xzr",
                "msr icc_ap1r3_el1, xzr",
                options(nomem, nostack, preserves_flags)
            );
        }
        if priority_bits > 5 {
            asm!(
                "msr icc_ap1r1_el1, xzr",
                options(nomem, nostack, preserves_flags)
            );
        }
        asm!(
            "msr icc_ap1r0_el1, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Has this CPU take no more interrupts, and its redistributor raise none.
pub(super) fn stop_cpu() {
    // SAFETY: the register is this CPU's.
    unsafe {
        asm!(
            "msr icc_igrpen1_el1, xzr",
            "isb",
            options(nomem, nostack, preserves_flags)
        )
    };
    let gicr = FRAMES[percpu::this().id].load(Ordering::Relaxed);
    write32(gicr + GICR_ICENABLER0, u32::MAX);
    its::stop_lpis(gicr);
}

/// Has the distributor pass nothing on, and the translation service none of
/// the devices' messages. Reports whether they stopped.
pub(super) fn stop() -> bool {
    let its = its::stop();
    let gicd = DISTRIBUTOR.load(Ordering::Relaxed);
    write32(gicd + GICD_CTLR, read32(gicd + GICD_CTLR) & !GICD_CTLR_GRP1);
    its::wait_until(|| read32(gicd + GICD_CTLR) & GICD_CTLR_RWP == 0) && its
}

fn wait_while_set(register: usize, bits: u32) {
    while read32(register) & bits != 0 {
        core::hint::spin_loop();
    }
}

fn read32(address: usize) -> u32 {
    unsafe { mmio::read::<u32>(address) }
}

fn write32(address: usize, value: u32) {
    unsafe { mmio::write::<u32>(address, value) };
}

fn write8(address: usize, value: u8) {
    unsafe { mmio::write::<u8>(address, value) };
}

/// An interrupt of the kernel, whose frame pointer was `frame_pointer`.
#[unsafe(no_mangle)]
extern "C" fn aarch64_irq_entry(frame: &mut KernelFrame, frame_pointer: u64) {
    if crate::firmware::makes_last_calls() {
        take_last();
        if let Some(status) = crate::firmware::overdue(firmware::is_called()) {
            firmware::end_call(frame, status);
        }
        return;
    }
    let from = Interrupted::Kernel {
        pc: frame.elr,
        link: Some(frame.lr),
        frame: frame_pointer,
    };
    crate::irq::on_interrupt_stack(&from, || handle_irq(false));
}

/// Acknowledges, handles and ends one pending interrupt. `user` says
/// whether it came in user mode.
pub(super) fn handle_irq(user: bool) {
    if let Some(intid) = acknowledge() {
        serve(intid, user);
    }
}

/// Takes a pending interrupt, if there is one.
fn acknowledge() -> Option<u32> {
    let intid: u64;
    unsafe {
        asm!("mrs {}, icc_iar1_el1", out(reg) intid, options(nomem, nostack, preserves_flags))
    };
    let intid = (intid & 0xff_ffff) as u32;
    (!SPECIAL_INTIDS.contains(&intid)).then_some(intid)
}

/// Handles and ends an interrupt that was taken.
fn serve(intid: u32, user: bool) {
    match intid {
        VIRTUAL_TIMER_INTID => {
            timer::disarm();
            crate::irq::count::timer();
            crate::sched::on_timer_interrupt(user);
        }
        KICK_INTID => {
            // Ended first: the handler may kick back.
            end(intid);
            crate::smp::on_kick();
            return;
        }
        _ if intid == CONSOLE_INTID.load(Ordering::Relaxed) => crate::console::on_interrupt(),
        its::FIRST_LPI.. => {
            // Messages, which are nothing to turn off.
            let _ = irq::dispatch((intid - its::FIRST_LPI) as usize);
        }
        _ => {
            let pin = || {
                PINS.contains(&intid)
                    .then(|| MESSAGES + (intid - PINS.start) as usize)
            };
            if let Some(slot) = gicv2m::slot(intid).or_else(pin) {
                if irq::dispatch(slot) {
                    disable_spi(intid);
                }
            }
        }
    }
    end(intid);
}

/// Makes the timer's interrupt more urgent than the others, of which this CPU
/// then takes no more than one and leaves it at that. If it is the timer's that
/// this CPU serves, that ends, as it would not come again before.
pub(super) fn let_only_timer_in() {
    let gicr = FRAMES[percpu::this().id].load(Ordering::Relaxed);
    if read32(gicr + GICR_ISACTIVER0) & 1 << VIRTUAL_TIMER_INTID != 0 {
        end(VIRTUAL_TIMER_INTID);
    }
    write8(
        gicr + GICR_IPRIORITYR + VIRTUAL_TIMER_INTID as usize,
        URGENT,
    );
}

/// Takes an interrupt that came after [`let_only_timer_in`]. One that is not
/// the timer's stays unserved, which keeps the others away.
fn take_last() {
    match acknowledge() {
        Some(VIRTUAL_TIMER_INTID) => {
            timer::disarm();
            end(VIRTUAL_TIMER_INTID);
        }
        Some(intid) => LEFT.store(intid, Ordering::Relaxed),
        None => {}
    }
}

#[cfg(feature = "ktest")]
pub(super) fn let_all_in() {
    let gicr = FRAMES[percpu::this().id].load(Ordering::Relaxed);
    write8(
        gicr + GICR_IPRIORITYR + VIRTUAL_TIMER_INTID as usize,
        PRIORITY,
    );
    let left = LEFT.swap(NO_INTID, Ordering::Relaxed);
    if left != NO_INTID {
        serve(left, false);
    }
}

fn end(intid: u32) {
    unsafe {
        asm!("msr icc_eoir1_el1, {}", in(reg) u64::from(intid), options(nomem, nostack, preserves_flags))
    };
}
