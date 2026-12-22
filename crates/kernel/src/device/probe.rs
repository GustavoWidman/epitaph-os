//! Finds the devices on the PCI buses and gives each to its driver.

use alloc::{collections::BTreeMap, format, string::ToString, sync::Arc, vec::Vec};

use super::{add, Device, What};
use crate::{
    block::{self, ahci, nvme, virtio_blk, virtio_scsi, Shutdown},
    log,
    netdev::{intel, virtio_net},
    pci::{self, Function},
    random::virtio_rng,
    terminal::hvc,
    virtio_pci,
};

struct Driver {
    name: &'static str,
    takes: Takes,
    /// Brings up the function, which is what the device is or is on.
    probe: fn(&Arc<Device>, Function) -> Result<(), &'static str>,
    /// Brings the function to rest: it finishes what it does, and reaches no
    /// memory if another kernel is about to start. It is called whatever
    /// became of the probe.
    stop: fn(&Function, Shutdown) -> Result<(), &'static str>,
}

/// The devices that a driver is for.
enum Takes {
    /// Virtio devices of a type.
    Virtio(u32),
    /// PCI functions of a class.
    Class(u32),
    /// Copper Ethernet functions in one Intel driver family.
    Intel(intel_net::Family),
}

impl Takes {
    fn has(&self, device: &Device) -> bool {
        match (self, &device.what) {
            (Takes::Virtio(wanted), What::Virtio(id)) => id == wanted,
            (Takes::Class(wanted), What::Pci(function)) => function.class == *wanted,
            (Takes::Intel(family), What::Pci(f)) => {
                intel_net::model(f.vendor, f.device).is_some_and(|m| m.family == *family)
            }
            _ => false,
        }
    }
}

/// Each with the devices it takes, in the order the drivers start: the one
/// that brings random numbers is first, then the console, and the disks come
/// before the cards.
const DRIVERS: [Driver; 11] = [
    Driver {
        name: "virtio_rng",
        takes: Takes::Virtio(virtio_pci::ENTROPY),
        probe: virtio_rng::probe,
        stop: virtio_pci::stop,
    },
    Driver {
        name: "virtio_console",
        takes: Takes::Virtio(virtio_pci::CONSOLE),
        probe: hvc::probe,
        stop: hvc::stop,
    },
    Driver {
        name: "virtio_blk",
        takes: Takes::Virtio(virtio_pci::BLOCK),
        probe: virtio_blk::probe,
        stop: virtio_pci::stop,
    },
    Driver {
        name: "virtio_scsi",
        takes: Takes::Virtio(virtio_pci::SCSI),
        probe: virtio_scsi::probe,
        stop: virtio_pci::stop,
    },
    Driver {
        name: "ahci",
        takes: Takes::Class(ahci::CLASS),
        probe: ahci::probe,
        stop: ahci::stop,
    },
    Driver {
        name: "nvme",
        takes: Takes::Class(nvme::CLASS),
        probe: nvme::probe,
        stop: nvme::stop,
    },
    Driver {
        name: "xhci_hcd",
        takes: Takes::Class(0x0c0330),
        probe: crate::usb::probe,
        stop: crate::usb::stop,
    },
    Driver {
        name: "virtio_net",
        takes: Takes::Virtio(virtio_pci::NETWORK),
        probe: virtio_net::probe,
        stop: virtio_pci::stop,
    },
    Driver {
        name: "e1000e",
        takes: Takes::Intel(intel_net::Family::E1000e),
        probe: intel::probe,
        stop: intel::stop,
    },
    Driver {
        name: "igb",
        takes: Takes::Intel(intel_net::Family::Igb),
        probe: intel::probe,
        stop: intel::stop,
    },
    Driver {
        name: "igc",
        takes: Takes::Intel(intel_net::Family::Igc),
        probe: intel::probe,
        stop: intel::stop,
    },
];

/// Finds every device and brings up those the kernel has drivers for. A
/// driver may sleep while it reads a disk. One that cannot use its device
/// leaves it without a driver.
pub fn probe() {
    // Sizing PCI BARs briefly disables memory decoding, including writes
    // to the firmware framebuffer. Finish before starting the display worker.
    let functions = pci::functions();
    super::add_fixed();
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::i8042::start();
        crate::arch::x86_64::vmgenid::start();
    }
    crate::block::loop_device::init();
    let mut found: Vec<(Arc<Device>, Function)> = Vec::new();
    let mut roots = BTreeMap::new();
    let mut bridges = BTreeMap::new();
    let mut virtio = 0..;
    for function in functions {
        let address = function.address;
        let bridge = function.bridge.and_then(|bridge| bridges.get(&bridge));
        let root = roots.entry(address.segment).or_insert_with(|| {
            let name = format!("pci{:04x}:{:02x}", address.segment, address.bus);
            add(None, name, What::PciRoot)
        });
        let on = bridge.unwrap_or(root).clone();
        let device = add(Some(&on), address.to_string(), What::Pci(function.clone()));
        bridges.insert(address, device.clone());
        let device = match virtio_pci::type_of(&function) {
            Some(id) => {
                device.bind("virtio-pci");
                let number = virtio.next().unwrap_or(u32::MAX);
                add(Some(&device), format!("virtio{number}"), What::Virtio(id))
            }
            None => device,
        };
        found.push((device, function));
    }
    for driver in &DRIVERS {
        for (device, function) in &found {
            if !driver.takes.has(device) {
                continue;
            }
            match (driver.probe)(device, function.clone()) {
                Ok(()) => device.bind(driver.name),
                Err(why) => {
                    log!(Error, "Epitaph {} {}: {why}", driver.name, function.address);
                }
            }
        }
    }
    crate::usb::start();
}

/// Empties the disks' caches and brings every device to rest for good, the
/// last one found first. Fails if one may still reach memory.
///
/// Whatever has no driver, or was left on by the firmware, is kept from memory
/// before another kernel starts. A bridge only passes on what others send, and
/// the next kernel counts on the firmware's having set it up.
pub fn shut_down(how: Shutdown) -> Result<(), &'static str> {
    block::shut_down(how);
    let devices = super::all();
    let mut result = Ok(());
    for driver in DRIVERS.iter().rev() {
        for device in devices.iter().rev().filter(|it| driver.takes.has(it)) {
            let Some(function) = function_of(device).filter(|it| it.is_enabled()) else {
                continue;
            };
            if let Err(why) = (driver.stop)(function, how) {
                log!(Error, "Epitaph {} {}: {why}", driver.name, function.address);
                result = Err("a device does not stop");
            }
            if how == Shutdown::NextKernel {
                // A thread of the driver's may start the device again while
                // others stop.
                function.disable_bus_master();
            }
        }
    }
    if how == Shutdown::NextKernel {
        for function in devices.iter().filter_map(|it| its_own(it)) {
            function.disable_bus_master();
            if function.is_bus_master() {
                log!(Error, "Epitaph {}: it stays bus master", function.address);
                result = Err("a device does not stop");
            }
        }
    }
    result
}

/// The function that a device is or is on.
fn function_of(device: &Device) -> Option<&Function> {
    match (&device.what, &device.parent) {
        (What::Pci(function), _) => Some(function),
        (What::Virtio(_), Some(parent)) => function_of(parent),
        _ => None,
    }
}

/// The function that a device is, if that is no bridge.
fn its_own(device: &Device) -> Option<&Function> {
    match &device.what {
        What::Pci(function) if !function.is_passing_on() => Some(function),
        _ => None,
    }
}

/// The functions that may reach memory by themselves and have no driver that
/// could stop them. The screen is none: the firmware leaves its device on, and
/// the kernel only draws.
#[cfg(feature = "ktest")]
pub fn unstopped() -> Vec<pci::Address> {
    const DISPLAY: u32 = 0x03;
    let devices = super::all();
    let is_screen = |function: &Function| function.class >> 16 == DISPLAY;
    let has_driver = |function: &Function| {
        devices.iter().any(|device| {
            function_of(device).is_some_and(|it| it.address == function.address)
                && DRIVERS.iter().any(|driver| driver.takes.has(device))
        })
    };
    devices
        .iter()
        .filter_map(|it| its_own(it))
        .filter(|function| function.is_bus_master() && !is_screen(function))
        .filter(|function| !has_driver(function))
        .map(|function| function.address)
        .collect()
}
