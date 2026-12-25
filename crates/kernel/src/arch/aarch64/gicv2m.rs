//! A GICv2m frame, which turns a PCI device's MSI-X writes into SPIs where
//! the interrupt controller has no translation service, as in a virtual
//! machine on macOS.
//!
//! A device writes the number of an SPI to the frame's `MSI_SETSPI_NS`, and
//! the distributor raises it on the CPU that the SPI is routed to. The frame
//! owns a range of SPIs, which the kernel hands out in order, and names each
//! by its distance from the first as its `irq` slot.

use alloc::vec::Vec;
use core::{
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};

use spin::Once;

use super::gic::{self, Trigger, MESSAGES};
use crate::{
    acpi::MsiFrame,
    irq::Msi,
    mm::{paging::map_mmio, PhysAddr},
    mmio, percpu,
};

const SIZE: usize = 0x1000;
/// The first SPI in bits 16 to 25, and how many there are in bits 0 to 9.
const MSI_TYPER: usize = 0x008;
const MSI_SETSPI_NS: u64 = 0x040;
/// SPIs have the numbers from 32 up to the special ones.
const SPIS: Range<u32> = 32..1020;

static FRAME: Once<Frame> = Once::new();

struct Frame {
    phys: u64,
    spis: Range<u32>,
    next: AtomicU32,
}

/// Takes the first of `frames` that has SPIs.
pub(super) fn init(frames: &[MsiFrame]) {
    let spis_of = |frame: &MsiFrame| {
        let (first, count) = match frame.spis {
            Some((first, count)) => (first.into(), count.into()),
            None => {
                let mmio = map_mmio(PhysAddr::new(frame.base), SIZE).ok()?;
                // SAFETY: the frame's registers, as the firmware lists them.
                let typer = unsafe { mmio::read::<u32>(mmio.as_u64() as usize + MSI_TYPER) };
                (typer >> 16 & 0x3ff, typer & 0x3ff)
            }
        };
        let spis = first..first + count;
        let fits = SPIS.start <= spis.start && spis.end <= SPIS.end;
        (fits && !spis.is_empty()).then_some((frame.base, spis))
    };
    if let Some((phys, spis)) = frames.iter().find_map(spis_of) {
        FRAME.call_once(|| Frame {
            phys,
            next: AtomicU32::new(spis.start),
            spis,
        });
    }
}

/// SPIs, one per entry of `cpus` and routed to that CPU: the messages that
/// raise them and their slots.
pub(super) fn allocate_msi(cpus: &[usize]) -> Result<Vec<(Msi, usize)>, &'static str> {
    let frame = FRAME.get().ok_or("neither a GIC ITS nor a GICv2m frame")?;
    let count = u32::try_from(cpus.len()).map_err(|_| "too many MSIs")?;
    let end = frame.spis.end.min(frame.spis.start + MESSAGES as u32);
    let first = frame
        .next
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(count).filter(|&after| after <= end)
        })
        .map_err(|_| "out of SPIs for MSIs")?;
    let route = |(spi, &cpu): (u32, &usize)| {
        let cpu = percpu::get(cpu).ok_or("an MSI targets a CPU that is not up")?;
        gic::enable_spi(spi, cpu.hardware_id, Trigger::Edge);
        let message = Msi {
            address: frame.phys + MSI_SETSPI_NS,
            data: spi,
        };
        Ok((message, (spi - frame.spis.start) as usize))
    };
    (first..).zip(cpus).map(route).collect()
}

/// The slot of the interrupt `intid`, if it is one of the frame's.
pub(super) fn slot(intid: u32) -> Option<usize> {
    let spis = &FRAME.get()?.spis;
    spis.contains(&intid).then(|| (intid - spis.start) as usize)
}
