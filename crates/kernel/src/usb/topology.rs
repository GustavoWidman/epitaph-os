//! A bus owns its devices in parent-first order. Unplug removes a
//! subtree in reverse order without recursion.
use super::{delay, input, storage, tree, Device, Error, Host, Peripheral, Report, Result, Setup};
use crate::{device::poll, log, time};
use ::usb::{
    descriptor::Hub,
    port, speed,
    xhci::{Capability, Slot},
};
use alloc::{sync::Arc, vec, vec::Vec};
use core::{sync::atomic::Ordering, time::Duration};

pub(super) const PORT_POWER: u32 = 1 << 9;
const PORT_CHANGES: u32 = 0xfe0000;
const CONNECT_CHANGE: u32 = 1 << 17;
const WARM_RESET: u32 = 1 << 31;
const ATTEMPTS: usize = 4;
/// The contacts of a plug bounce for up to this long.
const DEBOUNCE_MS: u64 = 100;

#[derive(Clone, Copy)]
pub(super) struct Location {
    pub(super) slot: Slot,
    pub(super) parent: u8,
    pub(super) port: u8,
    pub(super) depth: u8,
    pub(super) rate: u32,
    pub(super) slot_type: u8,
}
pub(super) struct Attached {
    pub(super) entry: Arc<Device>,
    pub(super) interfaces: Vec<Arc<Device>>,
    pub(super) dev: Arc<Peripheral>,
    pub(super) location: Location,
    pub(super) hub: Option<Hub>,
    pub(super) report: Option<Report>,
    pub(super) first_scan: bool,
    pub(super) storage: Vec<Arc<storage::Queue>>,
    pub(super) hid: Vec<input::Hid>,
    pub(super) network: Option<Arc<super::network::Card>>,
}
pub(super) struct Bus {
    pub(super) roots: Vec<tree::Root>,
    pub(super) host: Arc<Host>,
    pub(super) on: Arc<Device>,
    pub(super) devices: Vec<Attached>,
    pub(super) failed: Vec<(u8, u8)>,
    /// Whether what was there at the start has been found.
    pub(super) started: bool,
}
impl Bus {
    pub(super) fn service(&mut self) -> time::Instant {
        if self.host.changed.swap(false, Ordering::AcqRel) {
            for port in 1..=self.host.ports {
                self.root(port);
            }
        }
        self.started = true;
        let mut index = 0;
        let mut deadline = time::Instant::NEVER;
        while index < self.devices.len() {
            if self.devices[index].hub.is_some() {
                self.hub(index);
                if self.devices[index].report.is_none() {
                    deadline = deadline.min(time::now() + Duration::from_secs(1));
                }
            }
            let device = &mut self.devices[index];
            for queue in &device.storage {
                queue.publish();
            }
            for hid in &mut device.hid {
                deadline = deadline.min(hid.service(&device.dev));
            }
            index += 1;
        }
        deadline
    }

    pub(super) fn remove(device: Attached) {
        device.dev.disconnect();
        if let Some(card) = device.network {
            card.remove();
        }
        for hid in device.hid {
            hid.remove();
        }
        for queue in device.storage {
            queue.remove();
        }
        for entry in device.interfaces {
            crate::device::remove(&entry);
        }
        crate::device::remove(&device.entry);
    }
    fn present(&mut self, parent: u8, port: u8, connected: bool, changed: bool) -> bool {
        if let Some(index) = self
            .devices
            .iter()
            .position(|device| device.location.parent == parent && device.location.port == port)
        {
            if connected && !changed {
                return true;
            }
            let mut gone = vec![self.devices[index].dev.slot];
            for device in &self.devices[index + 1..] {
                if gone.contains(&device.location.parent) {
                    gone.push(device.dev.slot);
                }
            }
            self.failed.retain(|(parent, _)| !gone.contains(parent));
            for child in (index..self.devices.len()).rev() {
                if gone.contains(&self.devices[child].dev.slot) {
                    Self::remove(self.devices.remove(child));
                }
            }
        }
        !connected
    }

    fn root(&mut self, number: u8) {
        let mut status = self.host.port(number);
        let plugged = CONNECT_CHANGE | port::CONNECTED;
        if self.started && status & plugged == plugged {
            delay(DEBOUNCE_MS);
            status = self.host.port(number);
        }
        if status & PORT_CHANGES != 0 {
            self.host.update(number, status & PORT_CHANGES);
        }
        let protocol = self.host.protocols.iter().find(|cap| {
            matches!(cap, Capability::Protocol {first,count,..} if number >= *first && number - first < *count)
        });
        let mut root = RootPort::default();
        if let Some(Capability::Protocol {
            major,
            slot_type,
            rates,
            ..
        }) = protocol
        {
            root.super_speed = *major >= 3;
            root.slot_type = *slot_type;
            root.rates = *rates;
        }
        self.scan(Port::Root(root), number, status);
    }

    fn hub(&mut self, index: usize) {
        let device = &mut self.devices[index];
        let hub = device.hub.unwrap();
        if let Some(report) = &device.report {
            if let Some(changes) = report.read(&device.dev) {
                if changes.first().is_some_and(|bits| bits & 1 != 0) {
                    // The hub itself, which reports until this is cleared.
                    for feature in [port::C_HUB_LOCAL_POWER, port::C_HUB_OVER_CURRENT] {
                        let _ = device
                            .dev
                            .control(Setup::clear_hub_feature(feature), &mut []);
                    }
                }
                device.report = device.dev.interrupt(report.ep).ok();
            } else if !device.first_scan {
                return;
            }
        }
        device.first_scan = false;
        let dev = device.dev.clone();
        let location = device.location;
        for number in 1..=hub.ports {
            let Ok(status) = dev.port_status(number) else {
                continue;
            };
            for bit in 0..8 {
                if status & (1 << (16 + bit)) != 0 {
                    let feature = port::change(bit, hub.super_speed);
                    let _ = dev.control(Setup::clear_port_feature(number, feature), &mut []);
                }
            }
            self.scan(Port::Hub(&dev, location, hub.super_speed), number, status);
        }
    }

    fn scan(&mut self, port: Port<'_>, number: u8, mut status: u32) {
        let (parent, super_speed, change) = match &port {
            Port::Root(root) => (0, root.super_speed, CONNECT_CHANGE),
            Port::Hub(dev, _, ss) => (dev.slot, *ss, port::CONNECTION_CHANGE),
        };
        let connected = status & port::CONNECTED != 0;
        let warm = super_speed && port::needs_warm_reset(status);
        let changed = status & change != 0;
        if changed || !connected && !warm {
            self.failed.retain(|entry| *entry != (parent, number));
        }
        if self.present(parent, number, connected || warm, changed || warm)
            || self.failed.contains(&(parent, number))
        {
            return;
        }
        let mut error = Error::Invalid("port reset failed");
        for attempt in 0..ATTEMPTS {
            if self.host.dead() {
                return;
            }
            let warm =
                super_speed && (port::needs_warm_reset(status) || status & port::CONNECTED == 0);
            // A SuperSpeed root port trains automatically on first contact.
            if attempt != 0 || warm || !super_speed || !port::ready(status) || parent != 0 {
                status = match port.reset(&self.host, number, warm) {
                    Ok(value) => value,
                    Err(why) => {
                        error = why;
                        continue;
                    }
                };
                if !port::ready(status) || super_speed && port::needs_warm_reset(status) {
                    if !super_speed && status & port::CONNECTED == 0 {
                        return;
                    }
                    continue;
                }
            }
            // A device can enable its pull-up before its control pipe works.
            delay(20);
            match self.enumerate(port.location(number, status)) {
                Ok(()) => return,
                Err(why) => error = why,
            }
        }
        // Our own resets also generate port events. Wait for a fresh
        // connection before spending another four attempts on this port.
        self.failed.push((parent, number));
        log!(Warning, "Epitaph USB slot {parent} port {number}: {error}");
    }
}

#[derive(Default)]
struct RootPort {
    super_speed: bool,
    slot_type: u8,
    rates: [u32; 16],
}

enum Port<'a> {
    Root(RootPort),
    Hub(&'a Peripheral, Location, bool),
}

impl Peripheral {
    fn port_status(&self, number: u8) -> Result<u32> {
        let mut bytes = [0; 4];
        if self.control(Setup::port_status(number), &mut bytes)? != bytes.len() {
            return Err(Error::Invalid("short hub status"));
        }
        Ok(u32::from_le_bytes(bytes))
    }
}

impl Port<'_> {
    fn reset(&self, host: &Host, number: u8, warm: bool) -> Result<u32> {
        match self {
            Self::Root(_) => {
                host.update(number, if warm { WARM_RESET } else { port::RESETTING });
                poll(Duration::from_millis(250), || {
                    port::ready(host.port(number))
                });
                Ok(host.port(number))
            }
            Self::Hub(dev, ..) => {
                delay(DEBOUNCE_MS);
                let feature = if warm { port::BH_RESET } else { port::RESET };
                dev.control(Setup::set_port_feature(number, feature), &mut [])?;
                let mut status = 0;
                for _ in 0..25 {
                    delay(10);
                    status = dev.port_status(number)?;
                    if port::ready(status) {
                        break;
                    }
                }
                let change = if warm {
                    port::C_BH_RESET
                } else {
                    port::C_RESET
                };
                let _ = dev.control(Setup::clear_port_feature(number, change), &mut []);
                Ok(status)
            }
        }
    }

    fn location(&self, number: u8, status: u32) -> Location {
        let (dev, parent, super_speed) = match self {
            Self::Hub(dev, parent, super_speed) => (dev, parent, super_speed),
            Self::Root(root) => {
                let speed = (status >> 10 & 15) as u8;
                return Location {
                    slot: Slot {
                        root: number,
                        speed,
                        ..Slot::default()
                    },
                    port: number,
                    parent: 0,
                    depth: 0,
                    slot_type: root.slot_type,
                    rate: match root.rates[speed as usize] {
                        0 => speed::rate(speed),
                        rate => rate,
                    },
                };
            }
        };
        let speed = if *super_speed {
            speed::SUPER
        } else if status & port::LOW_SPEED != 0 {
            speed::LOW
        } else if status & port::HIGH_SPEED != 0 {
            speed::HIGH
        } else {
            speed::FULL
        };
        let mut slot = Slot {
            root: parent.slot.root,
            route: parent.slot.route | u32::from(number.min(15)) << (parent.depth * 4),
            speed,
            ..Slot::default()
        };
        if matches!(speed, speed::LOW | speed::FULL) {
            slot.multi_tt = parent.slot.multi_tt;
            if parent.slot.speed == speed::HIGH {
                slot.tt = dev.slot;
                slot.tt_port = number;
            } else {
                slot.tt = parent.slot.tt;
                slot.tt_port = parent.slot.tt_port;
            }
        }
        Location {
            slot,
            parent: dev.slot,
            port: number,
            depth: parent.depth + 1,
            rate: speed::rate(speed),
            slot_type: parent.slot_type,
        }
    }
}
