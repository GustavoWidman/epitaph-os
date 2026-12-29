//! LPIs and the GICv3 interrupt translation service, which turn a PCI
//! device's MSI-X writes into interrupts.
//!
//! A device writes its event number to the ITS's `GITS_TRANSLATER`, and the
//! bus tags the write with the device's ID, which on QEMU `virt` (whose IORT
//! maps root-complex requester IDs one to one) is its PCI requester ID. The
//! ITS looks the device up in its device table, the event in that device's
//! interrupt translation table, and raises the LPI found there on the
//! redistributor of the collection the event belongs to. The kernel keeps
//! one collection per CPU, numbered like the CPU.
//!
//! Every redistributor shares one LPI configuration table, a byte per LPI
//! with its priority and enable bit, and has a pending table of its own.
//! The kernel hands out LPIs from 8192 up, and names each by its distance
//! from 8192 as its `irq` slot.
//!
//! A redistributor may refuse to let go of its two tables until it is reset.
//! So a kernel that starts another one marks their memory as
//! `MEMORY_TYPE_INTERRUPT_TABLES`, and the next kernel goes on with them.

use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use epitaph_boot::{map::is_all, MEMORY_TYPE_INTERRUPT_TABLES};
use spin::Once;

use super::{
    gic::{GICR_CTLR, GICR_CTLR_RWP, MESSAGES},
    timer,
};
use crate::{
    arch::{CurrentArch, Platform},
    irq::Msi,
    log,
    mm::{self, frame, paging::map_mmio, PhysAddr},
    mmio,
    percpu::MAX_CPUS,
    sync::IrqSpinLock,
};

pub(super) const FIRST_LPI: u32 = 8192;
/// With fewer bits in an interrupt ID there are no LPIs.
const MIN_ID_BITS: u32 = 14;
/// LPI IDs have this many bits, so the configuration table covers
/// `FIRST_LPI..1 << LPI_ID_BITS`.
const LPI_ID_BITS: u32 = MIN_ID_BITS;
const LPI_COUNT: usize = (1 << LPI_ID_BITS) - FIRST_LPI as usize;
const LPI_PRIORITY: u8 = 0xa0;
const LPI_ENABLE: u8 = 1;
/// Bit 1 of a configuration byte is reserved, one.
const LPI_RES1: u8 = 1 << 1;

pub(super) const GICD_TYPER_LPIS: u32 = 1 << 17;
const GICR_CTLR_ENABLE_LPIS: u32 = 1;
const GICR_PROPBASER: usize = 0x70;
const GICR_PENDBASER: usize = 0x78;
const PENDBASER_PTZ: u64 = 1 << 62;
/// The bits of an interrupt ID, less one.
const PROPBASER_ID_BITS: u64 = 0b1_1111;
/// The addresses in the two registers.
const PROPBASER_TABLE: u64 = 0x000f_ffff_ffff_f000;
const PENDBASER_TABLE: u64 = 0x000f_ffff_ffff_0000;
/// The block of frames for a configuration table.
const PROPERTIES_ORDER: usize = LPI_COUNT
    .div_ceil(PAGE)
    .next_power_of_two()
    .trailing_zeros() as usize;

const GITS_SIZE: usize = 0x2_0000;
const GITS_CTLR: usize = 0x0000;
const GITS_TYPER: usize = 0x0008;
const GITS_CBASER: usize = 0x0080;
const GITS_CWRITER: usize = 0x0088;
const GITS_CREADR: usize = 0x0090;
const GITS_BASER: usize = 0x0100;
const GITS_TRANSLATER: u64 = 0x1_0040;
const GITS_CTLR_ENABLED: u32 = 1;
const GITS_CTLR_QUIESCENT: u32 = 1 << 31;
const GITS_TYPER_PTA: u64 = 1 << 19;
const BASER_TYPE_DEVICES: u64 = 1;
const BASER_TYPE_COLLECTIONS: u64 = 4;
/// The page size of a table, which reads back as the one the ITS uses.
const BASER_PAGE_SIZE: u64 = 0b11 << 8;
const BASER_PAGE_16K: u64 = 0b01 << 8;
const BASER_PAGE_64K: u64 = 0b10 << 8;
const BASER_LARGEST_PAGE: u64 = 64 << 10;
/// The bytes of the command queue. An ITS may read address bits 12 to 15 as
/// zero, so the queue is a block of 64 KiB.
const QUEUE_SIZE: usize = 64 << 10;

const VALID: u64 = 1 << 63;
/// Normal memory, inner write-back read- and write-allocate, inner
/// shareable: the attributes of every table the GIC reads, in the field
/// layout of the redistributor registers (`PROPBASER`, `PENDBASER`) and of
/// the ITS registers (`CBASER`, `BASER`).
const REDIST_CACHEABLE: u64 = (0b111 << 7) | (0b01 << 10);
const ITS_CACHEABLE: u64 = (0b111 << 59) | (0b01 << 10);

const PAGE: usize = 4096;
/// Events each device may have: its translation table's size.
const EVENTS_PER_DEVICE: u32 = 64;
/// The device table covers device IDs below this, bus 0 to 31.
const DEVICE_IDS: u64 = 1 << 13;

/// The physical address of the LPI configuration table, zero while the
/// kernel uses no LPIs.
static PROPERTIES: AtomicU64 = AtomicU64::new(0);
/// How many bits the interrupt IDs in the tables have.
static ID_BITS: AtomicU32 = AtomicU32::new(LPI_ID_BITS);
/// The physical address of each CPU's pending table.
static PENDING: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Each CPU's redistributor as an ITS command may name it: its physical
/// address and its processor number. `GITS_TYPER.PTA` says which.
static REDISTRIBUTORS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(u64::MAX) }; MAX_CPUS];
static PROCESSORS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(u64::MAX) }; MAX_CPUS];
static ITS: Once<Its> = Once::new();

struct Its {
    mmio: usize,
    phys: u64,
    physical_targets: bool,
    itt_entry_size: usize,
    /// The command queue, through the direct map.
    queue: IrqSpinLock<usize>,
    state: IrqSpinLock<State>,
}

#[derive(Default)]
struct State {
    /// Events handed out so far per mapped device.
    devices: BTreeMap<u32, u32>,
    /// The collections already mapped to their CPU, a bit each.
    collections: u64,
}

static NEXT_LPI: AtomicU32 = AtomicU32::new(FIRST_LPI);

/// Finds the LPI configuration table every redistributor shares, all LPIs
/// disabled, when the distributor supports LPIs and an ITS exists. `gicr` is
/// this CPU's redistributor.
pub(super) fn init_lpis(gicd_typer: u32, its_bases: &[u64], gicr: usize) {
    if gicd_typer & GICD_TYPER_LPIS == 0 || its_bases.is_empty() {
        return;
    }
    let table = match kept_properties(read64(gicr + GICR_PROPBASER)) {
        Some((table, id_bits)) => {
            let len = properties_len(id_bits) as usize;
            // SAFETY: the table is this long, and only the redistributors
            // read it.
            unsafe { table.to_virt().as_ptr::<u8>().write_bytes(0, len) };
            ID_BITS.store(id_bits, Ordering::Relaxed);
            Some(table)
        }
        None => frame::alloc_zeroed_frames(PROPERTIES_ORDER),
    };
    if let Some(table) = table {
        PROPERTIES.store(table.as_u64(), Ordering::Relaxed);
    }
}

/// The bytes of a configuration table, with one for each LPI.
fn properties_len(id_bits: u32) -> u64 {
    (1 << id_bits) - u64::from(FIRST_LPI)
}

/// The bytes of a pending table, with a bit for each interrupt ID.
fn pending_len(id_bits: u32) -> u64 {
    (1 << id_bits) / 8
}

/// The block of frames for a pending table, which must be 64 KiB aligned. A
/// block from the buddy allocator is aligned as it is long.
fn pending_order(id_bits: u32) -> usize {
    let pages = pending_len(id_bits).div_ceil(PAGE as u64).max(16);
    pages.next_power_of_two().trailing_zeros() as usize
}

/// The configuration table that a redistributor has in `propbaser`, and the
/// bits of an interrupt ID in it, if the kernel that ran before this one left
/// it for this one. That kernel may have used more LPIs than this one does,
/// and the redistributors go by its number. Every such table has enough.
fn kept_properties(propbaser: u64) -> Option<(PhysAddr, u32)> {
    const { assert!(MESSAGES + FIRST_LPI as usize <= 1 << MIN_ID_BITS) };
    let id_bits = (propbaser & PROPBASER_ID_BITS) as u32 + 1;
    if id_bits < MIN_ID_BITS {
        return None;
    }
    let table = kept_table(propbaser & PROPBASER_TABLE, properties_len(id_bits))?;
    Some((table, id_bits))
}

/// The table of `len` bytes at `address`, if the kernel that ran before this
/// one left all of it for this one.
fn kept_table(address: u64, len: u64) -> Option<PhysAddr> {
    let map = mm::memory_map(mm::boot_info());
    is_all(map, MEMORY_TYPE_INTERRUPT_TABLES, address, len).then(|| PhysAddr::new(address))
}

/// Points this CPU's redistributor at the configuration table and its
/// pending table, enables its LPIs, and records how the ITS names it.
/// `gicr` is its mapping and `phys` its physical address.
pub(super) fn init_cpu(gicr: usize, phys: u64, typer: u64) {
    let properties = PROPERTIES.load(Ordering::Relaxed);
    if properties == 0 {
        return;
    }
    let id_bits = ID_BITS.load(Ordering::Relaxed);
    let pending = read64(gicr + GICR_PENDBASER) & PENDBASER_TABLE;
    let kept = kept_table(pending, pending_len(id_bits));
    let is_kept = kept.is_some();
    // One that does not let go must have the tables that the others get.
    let propbaser = read64(gicr + GICR_PROPBASER);
    let has_ours = propbaser & PROPBASER_TABLE == properties
        && propbaser & PROPBASER_ID_BITS == u64::from(id_bits - 1);
    if !disable_lpis(gicr) && !(is_kept && has_ours) {
        log!(
            Error,
            "Epitaph GIC: a redistributor keeps tables that this kernel cannot use, \
             so its CPU gets no messages"
        );
        return;
    }
    let Some(pending) = kept.or_else(|| frame::alloc_zeroed_frames(pending_order(id_bits))) else {
        return;
    };
    // A redistributor that still has its LPIs on ignores these two.
    write64(
        gicr + GICR_PROPBASER,
        properties | REDIST_CACHEABLE | u64::from(id_bits - 1),
    );
    let empty = if is_kept { 0 } else { PENDBASER_PTZ };
    write64(
        gicr + GICR_PENDBASER,
        pending.as_u64() | REDIST_CACHEABLE | empty,
    );
    write32(
        gicr + GICR_CTLR,
        read32(gicr + GICR_CTLR) | GICR_CTLR_ENABLE_LPIS,
    );
    let cpu = crate::percpu::this().id;
    PENDING[cpu].store(pending.as_u64(), Ordering::Relaxed);
    PROCESSORS[cpu].store((typer >> 8) & 0xffff, Ordering::Release);
    REDISTRIBUTORS[cpu].store(phys, Ordering::Release);
}

/// Has the redistributor at `gicr` stop using its tables, and reports whether
/// it did.
fn disable_lpis(gicr: usize) -> bool {
    let control = read32(gicr + GICR_CTLR);
    if control & GICR_CTLR_ENABLE_LPIS == 0 {
        return true;
    }
    write32(gicr + GICR_CTLR, control & !GICR_CTLR_ENABLE_LPIS);
    wait_until(|| read32(gicr + GICR_CTLR) & GICR_CTLR_RWP == 0)
        && read32(gicr + GICR_CTLR) & GICR_CTLR_ENABLE_LPIS == 0
}

/// Has the redistributor at `gicr`, this CPU's, raise no more LPIs. The next
/// kernel leaves it its tables if it does not let go of them.
pub(super) fn stop_lpis(gicr: usize) {
    if PROPERTIES.load(Ordering::Relaxed) != 0 {
        disable_lpis(gicr);
    }
}

/// The memory that the redistributors may go on using, as addresses and
/// lengths. What the kernel before this one left is among it, even if no
/// CPU of this one uses it: a redistributor may have it all the same.
pub(super) fn tables() -> impl Iterator<Item = (PhysAddr, u64)> {
    let id_bits = ID_BITS.load(Ordering::Relaxed);
    let new = |address: &AtomicU64, len: u64| {
        let address = address.load(Ordering::Relaxed);
        let is_new = address != 0 && kept_table(address, len).is_none();
        is_new.then(|| (PhysAddr::new(address), len.next_multiple_of(PAGE as u64)))
    };
    let pending = PENDING
        .iter()
        .filter_map(move |address| new(address, pending_len(id_bits)));
    let kept = mm::memory_map(mm::boot_info())
        .filter(|range| range.memory_type == MEMORY_TYPE_INTERRUPT_TABLES)
        .map(|range| {
            let start = PhysAddr::new(range.physical_start);
            (start, range.end() - range.physical_start)
        });
    new(&PROPERTIES, properties_len(id_bits))
        .into_iter()
        .chain(pending)
        .chain(kept)
}

/// Has the ITS translate nothing more, and waits until it is done with its
/// tables and its queue.
fn disable_its(mmio: usize) -> bool {
    write32(
        mmio + GITS_CTLR,
        read32(mmio + GITS_CTLR) & !GITS_CTLR_ENABLED,
    );
    wait_until(|| read32(mmio + GITS_CTLR) & GITS_CTLR_QUIESCENT != 0)
}

/// Stops the ITS, and reports whether it did.
pub(super) fn stop() -> bool {
    ITS.get().is_none_or(|its| disable_its(its.mmio))
}

/// Waits up to a second, as Linux does.
pub(super) fn wait_until(done: impl Fn() -> bool) -> bool {
    let start = timer::ticks();
    while !done() {
        if timer::ticks() - start > timer::hz() {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// Brings up the first ITS: its device and collection tables and its
/// command queue.
pub(super) fn init_its(its_bases: &[u64]) {
    if PROPERTIES.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(&phys) = its_bases.first() else {
        return;
    };
    let Ok(mmio) = map_mmio(PhysAddr::new(phys), GITS_SIZE) else {
        return;
    };
    let mmio = mmio.as_u64() as usize;
    // One that runs may write to the tables of whoever set it up.
    if !disable_its(mmio) {
        log!(Error, "Epitaph GIC: the translation service does not stop");
        return;
    }
    let typer = read64(mmio + GITS_TYPER);
    for index in 0..8 {
        let register = mmio + GITS_BASER + index * 8;
        let baser = read64(register);
        let entry_size = ((baser >> 48) & 0x1f) + 1;
        let entries = match (baser >> 56) & 0b111 {
            BASER_TYPE_DEVICES => DEVICE_IDS.min(1 << (((typer >> 13) & 0x1f) + 1)),
            BASER_TYPE_COLLECTIONS => MAX_CPUS as u64,
            _ => continue,
        };
        // An ITS may support only one page size, and reads the address as it
        // aligns to that. The largest size suits all of them.
        let bytes = (entries * entry_size).next_multiple_of(BASER_LARGEST_PAGE);
        let order = (bytes / PAGE as u64).next_power_of_two().trailing_zeros() as usize;
        let Some(table) = frame::alloc_zeroed_frames(order) else {
            return;
        };
        let value = VALID | ITS_CACHEABLE | table.as_u64() | BASER_PAGE_64K;
        write64(register, value);
        let page_size = read64(register) & BASER_PAGE_SIZE;
        let page = match page_size {
            0 => 4 << 10,
            BASER_PAGE_16K => 16 << 10,
            _ => BASER_LARGEST_PAGE,
        };
        let pages = ((PAGE as u64) << order) / page;
        write64(
            register,
            (value & !BASER_PAGE_SIZE) | page_size | (pages - 1),
        );
    }
    // The buddy allocator aligns a block to its size.
    let pages = QUEUE_SIZE / PAGE;
    let Some(queue) = frame::alloc_zeroed_frames(pages.trailing_zeros() as usize) else {
        return;
    };
    write64(
        mmio + GITS_CBASER,
        VALID | ITS_CACHEABLE | queue.as_u64() | (pages - 1) as u64,
    );
    write64(mmio + GITS_CWRITER, 0);
    write32(
        mmio + GITS_CTLR,
        read32(mmio + GITS_CTLR) | GITS_CTLR_ENABLED,
    );
    ITS.call_once(|| Its {
        mmio,
        phys,
        physical_targets: typer & GITS_TYPER_PTA != 0,
        itt_entry_size: (((typer >> 4) & 0xf) + 1) as usize,
        queue: IrqSpinLock::new(queue.to_virt().as_u64() as usize),
        state: IrqSpinLock::new(State::default()),
    });
}

/// Whether there is an ITS that the kernel uses.
pub(super) fn exists() -> bool {
    ITS.is_completed()
}

/// LPIs for the device `device_id`, one per entry of `cpus`, each in the
/// collection of that CPU: the messages that raise them and their slots.
pub(super) fn allocate_msi(
    device_id: u32,
    cpus: &[usize],
) -> Result<Vec<(Msi, usize)>, &'static str> {
    let its = ITS.get().ok_or("no GIC ITS")?;
    if u64::from(device_id) >= DEVICE_IDS {
        return Err("device ID past the ITS device table");
    }
    let mut state = its.state.lock();
    let first_event = match state.devices.get(&device_id) {
        Some(&used) => used,
        None => {
            let itt_bytes = EVENTS_PER_DEVICE as usize * its.itt_entry_size;
            let order = itt_bytes
                .div_ceil(PAGE)
                .next_power_of_two()
                .trailing_zeros() as usize;
            let itt = frame::alloc_zeroed_frames(order).ok_or("out of memory for an ITT")?;
            let event_bits = EVENTS_PER_DEVICE.trailing_zeros();
            its.command([
                0x08 | u64::from(device_id) << 32,
                u64::from(event_bits - 1),
                VALID | itt.as_u64(),
                0,
            ]);
            0
        }
    };
    let count = u32::try_from(cpus.len()).map_err(|_| "too many MSIs")?;
    if first_event + count > EVENTS_PER_DEVICE {
        return Err("too many MSIs for one device");
    }
    let first_lpi = NEXT_LPI
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(count)
                .filter(|&end| (end - FIRST_LPI) as usize <= MESSAGES)
        })
        .map_err(|_| "out of LPIs")?;
    let properties = PhysAddr::new(PROPERTIES.load(Ordering::Relaxed)).to_virt();
    let mut vectors = Vec::new();
    for (index, &cpu) in cpus.iter().enumerate() {
        let target = its.target(cpu).ok_or("an MSI targets a CPU without LPIs")?;
        if state.collections & (1 << cpu) == 0 {
            its.command([0x09, 0, VALID | target << 16 | cpu as u64, 0]);
            state.collections |= 1 << cpu;
        }
        let lpi = first_lpi + index as u32;
        let event = first_event + index as u32;
        // SAFETY: the configuration table holds a byte for every LPI below
        // `1 << MIN_ID_BITS`, which `MESSAGES` keeps `lpi` under.
        unsafe {
            properties
                .as_ptr::<u8>()
                .add((lpi - FIRST_LPI) as usize)
                .write_volatile(LPI_PRIORITY | LPI_RES1 | LPI_ENABLE)
        };
        its.command([
            0x0a | u64::from(device_id) << 32,
            u64::from(event) | u64::from(lpi) << 32,
            cpu as u64,
            0,
        ]);
        its.command([0x0c | u64::from(device_id) << 32, u64::from(event), 0, 0]);
        its.command([0x05, 0, target << 16, 0]);
        let message = Msi {
            address: its.phys + GITS_TRANSLATER,
            data: event,
        };
        vectors.push((message, (lpi - FIRST_LPI) as usize));
    }
    state.devices.insert(device_id, first_event + count);
    Ok(vectors)
}

impl Its {
    /// How a command names the redistributor of `cpu`, in the field that
    /// starts at bit 16.
    fn target(&self, cpu: usize) -> Option<u64> {
        let phys = REDISTRIBUTORS.get(cpu)?.load(Ordering::Acquire);
        if phys == u64::MAX {
            return None;
        }
        Some(match self.physical_targets {
            true => phys >> 16,
            false => PROCESSORS[cpu].load(Ordering::Acquire),
        })
    }

    /// Queues one command and waits until the ITS has read it.
    fn command(&self, words: [u64; 4]) {
        let queue = self.queue.lock();
        let offset = read64(self.mmio + GITS_CWRITER) as usize % QUEUE_SIZE;
        let slot = *queue + offset;
        for (index, word) in words.into_iter().enumerate() {
            // SAFETY: the slot is one 32-byte command inside the queue.
            unsafe { ((slot + index * 8) as *mut u64).write_volatile(word) };
        }
        let next = (offset + 32) % QUEUE_SIZE;
        write64(self.mmio + GITS_CWRITER, next as u64);
        while read64(self.mmio + GITS_CREADR) as usize % QUEUE_SIZE != next {
            core::hint::spin_loop();
        }
    }
}

fn read32(address: usize) -> u32 {
    unsafe { mmio::read::<u32>(address) }
}

/// Writes a register. The GIC sees what was written to its tables and to the
/// command queue before.
fn write32(address: usize, value: u32) {
    CurrentArch::io_barrier();
    unsafe { mmio::write::<u32>(address, value) };
}

fn read64(address: usize) -> u64 {
    unsafe { mmio::read::<u64>(address) }
}

/// The same for one of 64 bits.
fn write64(address: usize, value: u64) {
    CurrentArch::io_barrier();
    unsafe { mmio::write::<u64>(address, value) };
}
