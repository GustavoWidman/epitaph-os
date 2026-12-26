//! A bus owns its devices in parent-first order. Unplug removes a
//! subtree in reverse order without recursion.
use super::{
    arrival::{Arrival, Outcome, Site, DEBOUNCE_MS},
    delay, input, storage, tree, Device, Error, Host, Peripheral, Report, Result, Setup,
};
use crate::{
    device::{poll, What},
    log, time,
};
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
/// How long to wait before another try to start a thread.
const RETRY: Duration = Duration::from_secs(1);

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
    pub(super) roots: Vec<Arc<tree::Root>>,
    pub(super) host: Arc<Host>,
    pub(super) on: Arc<Device>,
    pub(super) devices: Vec<Attached>,
    /// The devices that are being set up, one at most for a port.
    pub(super) arrivals: Vec<Arrival>,
    pub(super) failed: Vec<(u8, u8)>,
    /// Whether what was there at the start has been found.
    started: bool,
    /// A device waits until another one is set up, which may have the last
    /// slot of the controller.
    is_short_of_slots: bool,
    /// There was no memory for the thread of a device.
    is_short_of_memory: bool,
    /// When to try again to start that.
    retry: Option<time::Instant>,
}
impl Bus {
    pub(super) fn new(host: Arc<Host>, on: Arc<Device>, started: bool) -> Self {
        Self {
            roots: tree::roots(&host, &on),
            host,
            on,
            devices: Vec::new(),
            arrivals: Vec::new(),
            failed: Vec::new(),
            started,
            is_short_of_slots: false,
            is_short_of_memory: false,
            retry: None,
        }
    }

    pub(super) fn service(&mut self) -> time::Instant {
        self.take_outcomes();
        if self.retry.is_some_and(|at| time::now() >= at) {
            self.look_again();
        }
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
            for hid in &mut device.hid {
                deadline = deadline.min(hid.service(&device.dev));
            }
            index += 1;
        }
        deadline.min(self.retry.unwrap_or(time::Instant::NEVER))
    }

    /// Takes the devices that are set up, and has the ports looked at whose
    /// events had to wait for that.
    fn take_outcomes(&mut self) {
        let mut has_missed = false;
        let (devices, failed) = (&mut self.devices, &mut self.failed);
        let short_of_slots = &mut self.is_short_of_slots;
        self.arrivals.retain_mut(|arrival| {
            let Some(outcome) = arrival.outcome() else {
                if !arrival.has_port() && !arrival.is_over() {
                    has_missed |= core::mem::take(&mut arrival.has_missed);
                }
                return true;
            };
            match outcome {
                Outcome::Ready(device) if arrival.is_over() => Self::remove(*device),
                Outcome::Ready(device) => devices.push(*device),
                Outcome::Failed => failed.push(arrival.place),
                Outcome::Gone => {}
            }
            has_missed |= arrival.has_missed | core::mem::take(short_of_slots);
            false
        });
        if has_missed {
            self.look_again();
        }
    }

    /// Whether no device is being set up, and no port has to be looked at.
    #[cfg(feature = "ktest")]
    pub(super) fn is_at_rest(&self) -> bool {
        self.arrivals.is_empty()
            && self.retry.is_none()
            && !self.host.changed.load(Ordering::Acquire)
    }

    /// Has every port looked at.
    fn look_again(&mut self) {
        self.retry = None;
        self.host.changed.store(true, Ordering::Release);
        for device in &mut self.devices {
            device.first_scan = true;
        }
    }

    /// Ends every setup, as the controller is gone. Returns whether they
    /// have ended.
    pub(super) fn end_arrivals(&mut self) -> bool {
        for arrival in &mut self.arrivals {
            arrival.end();
        }
        self.take_outcomes();
        self.arrivals.is_empty()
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
            for arrival in &mut self.arrivals {
                if gone.contains(&arrival.place.0) {
                    arrival.end();
                }
            }
            for child in (index..self.devices.len()).rev() {
                if gone.contains(&self.devices[child].dev.slot) {
                    Self::remove(self.devices.remove(child));
                }
            }
        }
        !connected
    }

    /// Whether the setup of a device resets the port, or waits for it to rest.
    /// It looks at the port itself then, and what happens there has to wait.
    fn is_taken(&mut self, place: (u8, u8)) -> bool {
        let arrival = self
            .arrivals
            .iter_mut()
            .find(|arrival| arrival.place == place);
        arrival.is_some_and(|arrival| {
            arrival.has_missed |= arrival.has_port();
            arrival.has_port()
        })
    }

    fn root(&mut self, number: u8) {
        if self.is_taken((0, number)) {
            return;
        }
        let status = self.host.port(number);
        // A reset that began since then shows in the status.
        if self.is_taken((0, number)) {
            return;
        }
        let plugged = CONNECT_CHANGE | port::CONNECTED;
        let is_bouncing = self.started && status & plugged == plugged;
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
        let port = Port::Root(root);
        // The one to be set up after another that went away finds out from the
        // port that its plug may bounce.
        let is_next = self.arrivals.iter().any(|one| one.place == (0, number));
        let kept = if is_next { CONNECT_CHANGE } else { 0 };
        port.clear_changes(&self.host, number, status & !kept);
        self.scan(port, number, status, is_bouncing);
    }

    fn hub(&mut self, index: usize) {
        let device = &mut self.devices[index];
        let hub = device.hub.unwrap();
        if let Some(report) = &mut device.report {
            if let Some(changes) = report.read() {
                if changes.first().is_some_and(|bits| bits & 1 != 0) {
                    // The hub itself, which reports until this is cleared.
                    for feature in [port::C_HUB_LOCAL_POWER, port::C_HUB_OVER_CURRENT] {
                        let _ = device
                            .dev
                            .control(Setup::clear_hub_feature(feature), &mut []);
                    }
                }
                if report.ask_again().is_err() {
                    device.report = None;
                }
            } else if !device.first_scan {
                return;
            }
        }
        device.first_scan = false;
        let dev = device.dev.clone();
        let location = device.location;
        for number in 1..=hub.ports {
            if self.is_taken((dev.slot, number)) {
                continue;
            }
            let Ok(status) = dev.port_status(number) else {
                continue;
            };
            if self.is_taken((dev.slot, number)) {
                continue;
            }
            let port = Port::Hub(dev.clone(), location, hub.super_speed);
            port.clear_changes(&self.host, number, status);
            self.scan(port, number, status, false);
        }
    }

    fn scan(&mut self, port: Port, number: u8, status: u32, is_bouncing: bool) {
        let place = (port.slot(), number);
        let change = match &port {
            Port::Root(_) => CONNECT_CHANGE,
            Port::Hub(..) => port::CONNECTION_CHANGE,
        };
        let connected = status & port::CONNECTED != 0;
        let warm = port.is_super_speed() && port::needs_warm_reset(status);
        let changed = status & change != 0;
        if changed || !connected && !warm {
            self.failed.retain(|entry| *entry != place);
        }
        if let Some(arrival) = self
            .arrivals
            .iter_mut()
            .find(|arrival| arrival.place == place)
        {
            if changed || !connected && !warm {
                arrival.end();
            }
            return;
        }
        if self.present(place.0, number, connected || warm, changed || warm)
            || self.failed.contains(&place)
        {
            return;
        }
        // Without other setups the controller says itself that it is full.
        if !self.arrivals.is_empty()
            && self.devices.len() + self.arrivals.len() >= self.host.slots.into()
        {
            self.is_short_of_slots = true;
            return;
        }
        match self.site(port, number, status) {
            Ok(site) => match Arrival::start(site, is_bouncing) {
                Some(arrival) => {
                    self.arrivals.push(arrival);
                    self.is_short_of_memory = false;
                }
                None => {
                    self.retry = Some(time::now() + RETRY);
                    if !core::mem::replace(&mut self.is_short_of_memory, true) {
                        log!(Warning, "Epitaph USB: no memory to set up a device");
                    }
                }
            },
            Err(why) => {
                self.failed.push(place);
                let (slot, number) = place;
                log!(Warning, "Epitaph USB slot {slot} port {number}: {why}");
            }
        }
    }

    /// The port with what the setup of its device needs.
    fn site(&self, port: Port, number: u8, status: u32) -> Result<Site> {
        let slot = port.slot();
        let root_port = match &port {
            Port::Root(_) => number,
            Port::Hub(_, hub, _) => hub.slot.root,
        };
        let root = self.roots.iter().find(|root| root.has(root_port));
        let root = root.ok_or("unknown root hub")?.clone();
        let of_devices = self
            .devices
            .iter()
            .filter_map(|device| match &device.entry.what {
                What::Usb(node) if node.bus == root.bus => Some(node.number),
                _ => None,
            });
        let of_arrivals = self
            .arrivals
            .iter()
            .filter(|arrival| arrival.bus == root.bus)
            .map(|arrival| arrival.number);
        let taken: Vec<u8> = of_devices.chain(of_arrivals).collect();
        let address = (2..=127).find(|address| !taken.contains(address));
        let hub = self.devices.iter().find(|device| device.dev.slot == slot);
        Ok(Site::new(
            &self.host,
            &self.on,
            root,
            hub.map(|hub| hub.entry.clone()),
            address.ok_or("USB bus full")?,
            (port, number, status),
        ))
    }
}

#[derive(Default)]
pub(super) struct RootPort {
    super_speed: bool,
    slot_type: u8,
    rates: [u32; 16],
}

pub(super) enum Port {
    Root(RootPort),
    /// The hub, where that is, and whether it is a SuperSpeed one.
    Hub(Arc<Peripheral>, Location, bool),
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

impl Port {
    /// The slot of its hub, or 0 for the root's.
    pub(super) fn slot(&self) -> u8 {
        match self {
            Self::Root(_) => 0,
            Self::Hub(dev, ..) => dev.slot,
        }
    }

    pub(super) fn is_super_speed(&self) -> bool {
        match self {
            Self::Root(root) => root.super_speed,
            Self::Hub(.., super_speed) => *super_speed,
        }
    }

    /// Has the port tell of the next changes, once those in `status` are seen.
    pub(super) fn clear_changes(&self, host: &Host, number: u8, status: u32) {
        match self {
            Self::Root(_) if status & PORT_CHANGES != 0 => {
                host.update(number, status & PORT_CHANGES);
            }
            Self::Root(_) => {}
            Self::Hub(dev, _, super_speed) => {
                for bit in (0..8).filter(|bit| status & 1 << (16 + bit) != 0) {
                    let feature = port::change(bit, *super_speed);
                    let _ = dev.control(Setup::clear_port_feature(number, feature), &mut []);
                }
            }
        }
    }

    /// Resets the port and gives its status. What it says of a change is
    /// cleared, as the reset itself can have made it. Whichever device is
    /// there is the one to set up.
    pub(super) fn reset(&self, host: &Host, number: u8, warm: bool) -> Result<u32> {
        match self {
            Self::Root(_) => {
                host.update(number, if warm { WARM_RESET } else { port::RESETTING });
                poll(Duration::from_millis(250), || {
                    port::ready(host.port(number))
                });
                let status = host.port(number);
                self.clear_changes(host, number, status);
                Ok(status)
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
                self.clear_changes(host, number, status);
                Ok(status)
            }
        }
    }

    pub(super) fn location(&self, number: u8, status: u32) -> Location {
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
