//! A USB device's immutable descriptor snapshot lives as long as an open
//! descriptor file. No usbfs request can submit a transfer or claim a pipe.
use super::{Device, Host, Identity, Interface, Location, Peripheral};
use crate::device::{self, What};
use ::usb::{class, descriptor::kind, endpoint, speed, xhci::Capability};
use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use vfs::{Dev, Errno, FileOps, OpenFile};

pub struct Node {
    pub bus: u32,
    pub number: u8,
    pub route: String,
    pub path: String,
    pub dev: Dev,
    pub descriptors: Vec<u8>,
    pub id: Identity,
    pub rate: u32,
    pub ports: u8,
    pub manufacturer: String,
    pub product: String,
    pub serial: String,
}
impl Node {
    fn publish(self, parent: &Arc<Device>) -> Arc<Device> {
        let name = if self.number == 1 {
            format!("usb{}", self.bus)
        } else {
            format!("{}-{}", self.bus, self.route)
        };
        let entry = device::add(Some(parent), name, What::Usb(Arc::new(self)));
        entry.bind("usb");
        entry
    }
    pub fn interface(&self, on: &Arc<Device>, interface: Interface) -> Arc<Device> {
        let name = format!(
            "{}-{}:{}.{}",
            self.bus, self.route, self.descriptors[23], interface.number
        );
        device::add(Some(on), name, What::UsbInterface(interface))
    }
    pub fn open(self: &Arc<Self>) -> Arc<dyn FileOps> {
        Arc::new(Descriptors(self.clone()))
    }
}
struct Descriptors(Arc<Node>);
impl FileOps for Descriptors {
    fn poll(&self, _: &OpenFile) -> vfs::PollEvents {
        vfs::PollEvents::IN
    }
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::ESPIPE)
    }
    fn write(&self, _: &OpenFile, _: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EPERM)
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.descriptors.len() as u64)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
        let bytes = self
            .0
            .descriptors
            .get(offset as usize..)
            .unwrap_or_default();
        let number = buf.len().min(bytes.len());
        buf[..number].copy_from_slice(&bytes[..number]);
        Ok(number)
    }
}

pub(super) struct Root {
    bus: u32,
    first: u8,
    count: u8,
    entry: Arc<Device>,
}
impl Root {
    pub(super) fn remove(&self) {
        for device in device::all().iter() {
            if device
                .parent
                .as_ref()
                .is_some_and(|parent| Arc::ptr_eq(parent, &self.entry))
            {
                device::remove(device);
            }
        }
        device::remove(&self.entry);
    }
}
fn device_number(bus: u32, number: u8) -> (Dev, String) {
    (
        Dev::new(
            crate::dev::USB_MAJOR,
            (bus - 1) * 128 + u32::from(number) - 1,
        ),
        format!("bus/usb/{bus:03}/{number:03}"),
    )
}

fn root_descriptors(super_speed: bool) -> Vec<u8> {
    let (version, protocol, packet) = if super_speed { (3, 3, 9) } else { (2, 1, 64) };
    // The device descriptor uses the Linux Foundation root hub IDs.
    let mut bytes = vec![
        18,
        kind::DEVICE,
        0,
        version,
        class::HUB,
        0,
        protocol,
        packet,
        0x6b,
        0x1d,
        version,
        0,
        0,
        1,
        3,
        2,
        1,
        1,
    ];
    // A self-powered configuration has one hub interface and one
    // interrupt IN endpoint carrying the port change bitmap.
    bytes.extend_from_slice(&[9, kind::CONFIGURATION, 25, 0, 1, 1, 0, 0xe0, 0]);
    bytes.extend_from_slice(&[9, kind::INTERFACE, 0, 0, 1, class::HUB, 0, 0, 0]);
    bytes.extend_from_slice(&[
        7,
        kind::ENDPOINT,
        endpoint::IN | 1,
        endpoint::INTERRUPT,
        2,
        0,
        12,
    ]);
    bytes
}

pub(super) fn roots(host: &Host, on: &Arc<Device>) -> Vec<Root> {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let mut roots = Vec::new();
    for major in [2, 3] {
        for cap in &host.protocols {
            if let &Capability::Protocol {
                major: version,
                first,
                count,
                ..
            } = cap
            {
                if version == major && first != 0 && count != 0 {
                    roots.push((first, count, major == 3));
                }
            }
        }
    }
    if roots.is_empty() {
        roots.push((1, host.ports, false));
    }
    roots
        .into_iter()
        .map(|(first, count, ss)| {
            let bus = NEXT.fetch_add(1, Ordering::Relaxed);
            let (dev, path) = device_number(bus, 1);
            let descriptors = root_descriptors(ss);
            let node = Node {
                bus,
                number: 1,
                route: "0".into(),
                path,
                dev,
                id: Identity::parse(&descriptors).unwrap(),
                descriptors,
                rate: if ss {
                    speed::SUPER_KBPS
                } else {
                    speed::HIGH_KBPS
                },
                ports: count,
                manufacturer: "Epitaph".into(),
                product: "xHCI Host Controller".into(),
                serial: on.name.clone(),
            };
            let entry = node.publish(on);
            if let What::Usb(root) = &entry.what {
                root.interface(
                    &entry,
                    Interface {
                        number: 0,
                        alternate: 0,
                        endpoints: 1,
                        class: class::HUB,
                        subclass: 0,
                        protocol: 0,
                        name: 0,
                    },
                )
                .bind("hub");
            }
            Root {
                bus,
                first,
                count,
                entry,
            }
        })
        .collect()
}
pub(super) fn publish(
    bus: &super::Bus,
    device: &Peripheral,
    loc: Location,
    id: Identity,
    mut raw: Vec<u8>,
    bytes: &[u8],
) -> super::Result<Arc<Device>> {
    let root = bus
        .roots
        .iter()
        .find(|root| loc.slot.root >= root.first && loc.slot.root - root.first < root.count)
        .ok_or("unknown root hub")?;
    let parent = bus
        .devices
        .iter()
        .find(|device| device.dev.slot == loc.parent)
        .map(|device| &device.entry);
    let route = if let Some(parent) = parent {
        format!(
            "{}.{}",
            parent.name.split_once('-').ok_or("bad USB path")?.1,
            loc.port
        )
    } else {
        format!("{}", loc.port - root.first + 1)
    };
    let number = (2..=127)
        .find(|number| {
            !bus.devices.iter().any(|attached| {
                matches!(&attached.entry.what, What::Usb(node)
                if node.bus == root.bus && node.number == *number)
            })
        })
        .ok_or("USB bus full")?;
    let (dev, path) = device_number(root.bus, number);
    raw.truncate(18);
    raw.extend_from_slice(bytes);
    let node = Node {
        bus: root.bus,
        number,
        route,
        path,
        dev,
        descriptors: raw,
        id,
        rate: loc.rate,
        ports: loc.slot.ports,
        manufacturer: device.string(id.manufacturer).unwrap_or_default(),
        product: device.string(id.name).unwrap_or_default(),
        serial: device.string(id.serial).unwrap_or_default(),
    };
    Ok(node.publish(parent.unwrap_or(&root.entry)))
}
