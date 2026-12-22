//! Finds the devices on the PCI buses and gives each to its driver.

use alloc::{collections::BTreeMap, format, string::ToString, sync::Arc, vec::Vec};

use super::{add, Device, What};
use crate::{
    block::{ahci, nvme, virtio_blk, virtio_scsi},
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
            (Takes::Class(wanted), What::Pci(function)) => function.class() == *wanted,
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
    },
    Driver {
        name: "virtio_console",
        takes: Takes::Virtio(virtio_pci::CONSOLE),
        probe: hvc::probe,
    },
    Driver {
        name: "virtio_blk",
        takes: Takes::Virtio(virtio_pci::BLOCK),
        probe: virtio_blk::probe,
    },
    Driver {
        name: "virtio_scsi",
        takes: Takes::Virtio(virtio_pci::SCSI),
        probe: virtio_scsi::probe,
    },
    Driver {
        name: "ahci",
        takes: Takes::Class(ahci::CLASS),
        probe: ahci::probe,
    },
    Driver {
        name: "nvme",
        takes: Takes::Class(nvme::CLASS),
        probe: nvme::probe,
    },
    Driver {
        name: "xhci_hcd",
        takes: Takes::Class(0x0c0330),
        probe: crate::usb::probe,
    },
    Driver {
        name: "virtio_net",
        takes: Takes::Virtio(virtio_pci::NETWORK),
        probe: virtio_net::probe,
    },
    Driver {
        name: "e1000e",
        takes: Takes::Intel(intel_net::Family::E1000e),
        probe: intel::probe,
    },
    Driver {
        name: "igb",
        takes: Takes::Intel(intel_net::Family::Igb),
        probe: intel::probe,
    },
    Driver {
        name: "igc",
        takes: Takes::Intel(intel_net::Family::Igc),
        probe: intel::probe,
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
