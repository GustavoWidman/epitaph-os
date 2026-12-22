//! QEMU's `vmgenid` device: the ID of this copy of the virtual machine, in a
//! page of memory, and a general-purpose event that tells of another one.
//! See [`random::vmgenid`].

use alloc::boxed::Box;

use ::random::vmgenid::{self, SIZE};
use spin::Once;

use super::{
    apic,
    cpu::{inb, outb, outw},
};
use crate::{acpi, log, mm::PhysAddr, power, random, sync::IrqSpinLock};

struct Device {
    /// Where the hypervisor writes the ID while the machine stands still.
    place: *const [u8; SIZE],
    /// The one that the generators have.
    known: IrqSpinLock<[u8; SIZE]>,
    /// The register that says whether the event came, and its bit there.
    status: u16,
    bit: u8,
}

// SAFETY: the place is memory of the firmware's, which goes nowhere and only
// the hypervisor writes to.
unsafe impl Send for Device {}
// SAFETY: as above.
unsafe impl Sync for Device {}

static DEVICE: Once<Device> = Once::new();

/// Tells the generators the ID and has them hear of every other one, if the
/// machine has the device.
pub(crate) fn start() {
    let Some(found) = acpi::generation_id(power::rsdp()) else {
        return;
    };
    if let Err(why) = serve(found) {
        log!(Warning, "Epitaph vmgenid: {why}");
    }
}

fn serve(found: vmgenid::Device) -> Result<(), &'static str> {
    let events = acpi::general_events(power::rsdp()).ok_or("no events to tell of a new ID")?;
    let register = u16::from(found.event / 8);
    if register >= events.registers {
        return Err("its event is none of the machine's");
    }
    let place = PhysAddr::new(found.address).to_virt().as_u64() as *const [u8; SIZE];
    let device = DEVICE.call_once(|| Device {
        place,
        known: IrqSpinLock::new(read(place)),
        status: events.port + register,
        bit: 1 << (found.event % 8),
    });
    random::mix(&*device.known.lock());
    // Nobody serves the other events of the line, whose interrupts would
    // never end.
    let enable = events.port + events.registers;
    for register in 0..events.registers {
        outb(enable + register, 0);
    }
    for port in events.fixed.into_iter().flatten() {
        outw(port, 0);
    }
    apic::serve_line(events.line, "acpi", Box::new(|| on_event(device)))?;
    outb(enable + register, device.bit);
    // One that came before the line was served is not lost.
    check(device);
    Ok(())
}

fn on_event(device: &Device) {
    if inb(device.status) & device.bit != 0 {
        // Before the ID is read, so that another one raises it again.
        outb(device.status, device.bit);
        check(device);
    }
}

/// Reseeds the generators if the ID is another than they have.
fn check(device: &Device) {
    let id = read(device.place);
    let mut known = device.known.lock();
    if *known != id {
        *known = id;
        drop(known);
        random::on_copy(&id);
    }
}

fn read(place: *const [u8; SIZE]) -> [u8; SIZE] {
    // SAFETY: the firmware keeps the ID there, in memory that the kernel
    // leaves alone.
    unsafe { place.read_volatile() }
}

/// Has the machine become a copy, but for the interrupt. `false` if it has
/// no device.
#[cfg(feature = "ktest")]
pub(crate) fn become_copy(id: [u8; SIZE]) -> bool {
    let Some(device) = DEVICE.get() else {
        return false;
    };
    // SAFETY: the page is the device's alone, and the hypervisor writes to
    // it only when it makes a copy.
    unsafe { device.place.cast_mut().write_volatile(id) };
    check(device);
    true
}
