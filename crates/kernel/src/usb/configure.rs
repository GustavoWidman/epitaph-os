//! Enumeration owns the slot until its configuration is set. Only
//! failures before that point may restart the port reset sequence.
use super::arrival::{Outcome, Site};
use super::topology::Attached;
use super::{
    delay, input, storage, Endpoint, Error, Identity, Interface, Location, Mutex, Peripheral, Pipe,
    Result, Ring, Setup, Shared,
};
use crate::{log, sync::MutexGuard};
use ::usb::{
    cdc, class,
    descriptor::{kind, Configuration, Descriptor, Hub},
    endpoint, port, request, rtl, speed,
    xhci::{self, trb, Trb},
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::sync::atomic::AtomicBool;
use spin::Once;

pub(super) struct FunctionDriver {
    pub(super) interface: Interface,
    pub(super) endpoints: Vec<Endpoint>,
    pub(super) report_len: Option<u16>,
}
fn interfaces(config: Configuration<'_>, network: Option<cdc::Function>) -> Vec<FunctionDriver> {
    let mut list = Vec::new();
    let mut current = None;
    let mut taken = 0u32;
    for item in config.items {
        match item {
            Descriptor::Interface(interface) => {
                current = None;
                let alternate = network
                    .filter(|f| f.data.number == interface.number)
                    .map_or(0, |f| f.data.alternate);
                if interface.alternate == alternate {
                    list.push(FunctionDriver {
                        interface,
                        endpoints: Vec::new(),
                        report_len: None,
                    });
                    current = list.last_mut();
                }
            }
            Descriptor::Other(data) if data[1] == kind::HID && data.len() >= 9 => {
                if let Some(function) = &mut current {
                    function.report_len = data[6..]
                        .as_chunks::<3>()
                        .0
                        .iter()
                        .find(|descriptor| descriptor[0] == kind::REPORT)
                        .map(|descriptor| u16::from_le_bytes([descriptor[1], descriptor[2]]))
                        .filter(|number| *number <= 4096);
                }
            }
            // Some devices list an endpoint twice. The first one has it.
            Descriptor::Endpoint(ep) if taken & 1 << ep.dci() == 0 => {
                if let Some(function) = &mut current {
                    taken |= 1 << ep.dci();
                    function.endpoints.push(ep)
                }
            }
            _ => {}
        }
    }
    list
}

struct Descriptors {
    id: Identity,
    raw: Vec<u8>,
    bytes: Vec<u8>,
    functions: Vec<FunctionDriver>,
    network: Option<cdc::Function>,
}

impl Site {
    /// Sets up the device after its reset. Until it has an address of its own,
    /// nobody else may use the one that all have then.
    pub(super) fn enumerate(
        &self,
        loc: Location,
        default_address: MutexGuard<'_, ()>,
    ) -> Result<Outcome> {
        let dev = self.allocate(loc)?;
        self.watch(&dev);
        let descriptors = match self
            .address(&dev, loc, default_address)
            .and_then(|()| read_and_select_configuration(&dev))
        {
            Ok(descriptors) => descriptors,
            Err(error) => {
                self.drop_device(&dev);
                return Err(error);
            }
        };
        match self.configure(&dev, loc, descriptors) {
            Ok(device) => Ok(Outcome::Ready(Box::new(device))),
            Err(error) => {
                self.drop_device(&dev);
                if !self.is_over() {
                    log!(
                        Warning,
                        "Epitaph USB port {} configuration: {error}",
                        loc.port
                    );
                }
                Ok(Outcome::Failed)
            }
        }
    }

    fn allocate(&self, loc: Location) -> Result<Arc<Peripheral>> {
        let host = &self.host;
        let output = Shared::new(host.layout.offset(xhci::CONTEXTS))?;
        let pipe = Pipe {
            ring: Ring::new(false)?,
            packet: match loc.rate {
                speed::LOW_KBPS | speed::FULL_KBPS => 8,
                speed::HIGH_KBPS => 64,
                _ => 512,
            },
        };
        let slot = host.command(Trb::new(
            trb::ENABLE_SLOT,
            0,
            0,
            u32::from(loc.slot_type) << 16,
        ))?;
        if slot == 0 || slot > host.slots || host.contexts.load::<u64>(slot as usize * 8) != 0 {
            return Err(Error::Invalid("bad xHCI slot"));
        }
        host.contexts.store(slot as usize * 8, output.address(0));
        let dev = Arc::new(Peripheral {
            host: host.clone(),
            slot,
            output,
            pipes: [const { Once::new() }; xhci::CONTEXTS],
            gone: AtomicBool::new(false),
            is_given_up: AtomicBool::new(false),
            lifecycle: Mutex::new(()),
        });
        dev.add_pipe(xhci::EP0, pipe);
        Ok(dev)
    }

    fn address(
        &self,
        dev: &Peripheral,
        loc: Location,
        default_address: MutexGuard<'_, ()>,
    ) -> Result<()> {
        let host = &self.host;
        let input = Shared::new(host.layout.offset(xhci::CONTEXTS + 1))?;
        let write = |index, words: &[u32]| host.layout.write(&input, index, words);
        let command = |kind| host.command(Trb::command(kind, dev.slot, 0, input.address(0)));
        write(0, &[0, xhci::SLOT_FLAG | xhci::EP0_FLAG]);
        write(1, &loc.slot.words(xhci::EP0));
        {
            let pipe = dev.pipe(xhci::EP0)?.lock();
            write(
                2,
                &xhci::endpoint(
                    xhci::CONTROL_ENDPOINT,
                    pipe.packet,
                    0,
                    0,
                    0,
                    pipe.ring.dequeue(),
                ),
            );
        }
        command(trb::ADDRESS_DEVICE)?;
        // Slow address decoders still listen on address zero for a few ms.
        delay(10);
        drop(default_address);
        if loc.rate == speed::FULL_KBPS {
            // Full-speed EP0 can be 8, 16, 32 or 64 bytes. Asking for all
            // 18 bytes first upsets devices with a larger packet size.
            let packet = dev.descriptor(request::DEVICE, kind::DEVICE, 0, 8)?[7];
            if !matches!(packet, 8 | 16 | 32 | 64) {
                return Err(Error::Invalid("invalid control packet size"));
            }
            if packet != 8 {
                input.clear(0..input.len());
                write(0, &[0, xhci::EP0_FLAG]);
                write(2, &[0, u32::from(packet) << 16]);
                command(trb::EVALUATE_CONTEXT)?;
                dev.pipe(xhci::EP0)?.lock().packet = packet.into();
            }
        }
        Ok(())
    }

    fn configure(
        &self,
        dev: &Arc<Peripheral>,
        mut loc: Location,
        descriptors: Descriptors,
    ) -> Result<Attached> {
        let Descriptors {
            id,
            raw,
            bytes,
            functions,
            network,
        } = descriptors;
        let (hub, status) = configure_hub(dev, &mut loc, &functions, id)?;
        self.endpoints(dev, loc, &functions)?;
        log!(
            Info,
            "Epitaph USB {} port {}: {:04x}:{:04x} {} kbit/s",
            self.on.name,
            loc.port,
            id.vendor,
            id.product,
            loc.rate
        );
        if let Some(info) = hub {
            for number in 1..=info.ports {
                dev.control(Setup::set_port_feature(number, port::POWER), &mut [])?;
            }
            delay(u64::from(info.power_ms).max(100));
        }
        let entry = self.publish(dev, loc, id, raw, &bytes)?;
        let report = status.and_then(|ep| dev.interrupt(ep).ok());
        let mut attached = Attached {
            entry,
            interfaces: Vec::new(),
            dev: dev.clone(),
            location: loc,
            hub,
            report,
            first_scan: true,
            storage: Vec::new(),
            hid: Vec::new(),
            network: None,
        };
        let is_input = |function: &FunctionDriver| function.interface.class == class::HID;
        if network.is_some() || functions.iter().any(is_input) {
            self.wait_in_order();
        }
        attached.bind_drivers(&functions);
        if let Some(f) = network {
            let interface = |number| {
                attached.interfaces.iter().find(|entry| {
                    matches!(&entry.what, crate::device::What::UsbInterface(i) if i.number == number)
                })
            };
            if let (Some(control), Some(data)) = (interface(f.control), interface(f.data.number)) {
                match super::network::attach(dev, control, f, loc.rate) {
                    Ok(card) => {
                        control.bind(f.protocol.driver());
                        if f.data.number != f.control {
                            data.bind(f.protocol.driver());
                        }
                        attached.network = Some(card);
                    }
                    Err(why) => log!(Warning, "Epitaph USB network: {why}"),
                }
            }
        }
        Ok(attached)
    }

    fn endpoints(
        &self,
        dev: &Peripheral,
        loc: Location,
        functions: &[FunctionDriver],
    ) -> Result<()> {
        let host = &self.host;
        let input = Shared::new(host.layout.offset(xhci::CONTEXTS + 1))?;
        let write = |index, words: &[u32]| host.layout.write(&input, index, words);
        let mut flags = xhci::SLOT_FLAG;
        let mut entries = xhci::EP0;
        for &ep in functions.iter().flat_map(|function| &function.endpoints) {
            if !matches!(ep.kind, endpoint::BULK | endpoint::INTERRUPT) {
                continue;
            }
            let dci = ep.dci();
            if flags & (1 << dci) != 0 {
                return Err(Error::Invalid("duplicate USB endpoint"));
            }
            flags |= 1 << dci;
            entries = entries.max(dci);
            let kind = ep.kind + if ep.input() { xhci::IN_ENDPOINT } else { 0 };
            let interval = if ep.kind == endpoint::BULK {
                0
            } else if loc.rate <= speed::FULL_KBPS {
                3 + ep.interval.max(1).ilog2() as u8
            } else {
                ep.interval.clamp(1, 16) - 1
            };
            let burst = ep
                .companion
                .map_or(ep.transactions, |companion| companion.burst);
            let payload = if ep.kind == endpoint::BULK {
                0
            } else {
                ep.companion
                    .map_or(ep.packet * (1 + u16::from(burst)), |companion| {
                        companion.bytes
                    })
            };
            let ring = Ring::new(ep.kind == endpoint::BULK)?;
            write(
                usize::from(dci) + 1,
                &xhci::endpoint(kind, ep.packet, interval, burst, payload, ring.dequeue()),
            );
            let packet = ep.packet;
            dev.add_pipe(dci, Pipe { ring, packet });
        }
        write(0, &[0, flags]);
        write(1, &loc.slot.words(entries));
        if flags != xhci::SLOT_FLAG {
            host.command(Trb::command(
                trb::CONFIGURE_ENDPOINT,
                dev.slot,
                0,
                input.address(0),
            ))?;
        }
        Ok(())
    }
}

fn read_and_select_configuration(dev: &Peripheral) -> Result<Descriptors> {
    let raw = dev.descriptor(request::DEVICE, kind::DEVICE, 0, 18)?;
    let id = Identity::parse(&raw).ok_or("bad USB device descriptor")?;
    let mut best = None;
    // Bound probing even when a broken device reports 255 configurations.
    for number in 0..id.configurations.clamp(1, 8) {
        let read =
            |len| dev.numbered_descriptor(request::DEVICE, kind::CONFIGURATION, number, 0, len);
        let Ok(head) = read(9) else { continue };
        let len = u16::from_le_bytes([head[2], head[3]]);
        if len < 9 {
            continue;
        }
        let Ok(bytes) = read(len) else { continue };
        let Some(config) = Configuration::parse(&bytes) else {
            continue;
        };
        let network = cdc::find(config)
            .into_iter()
            .chain(rtl::find(config, id.vendor, id.product))
            .max_by_key(|f| f.protocol);
        let functions = interfaces(config, network);
        let mut seen = [false; 256];
        if functions
            .iter()
            .any(|f| core::mem::replace(&mut seen[usize::from(f.interface.number)], true))
        {
            continue;
        }
        // A duplicate endpoint must never be claimed by two drivers.
        if let Some(f) = network {
            let owns = |number, ep: Endpoint| {
                functions.iter().any(|i| {
                    i.interface.number == number
                        && i.endpoints.iter().any(|e| e.address == ep.address)
                })
            };
            if !owns(f.data.number, f.input)
                || !owns(f.data.number, f.output)
                || f.status.is_some_and(|ep| !owns(f.control, ep))
            {
                continue;
            }
        }
        let supported = functions.iter().any(|f| {
            matches!(
                (
                    f.interface.class,
                    f.interface.subclass,
                    f.interface.protocol
                ),
                (class::HID | class::HUB, _, _) | (class::STORAGE, class::SCSI, class::BULK_ONLY)
            )
        });
        let rank = (network.map(|f| f.protocol), supported);
        if best.as_ref().is_none_or(|(prev, _, _)| rank > *prev) {
            best = Some((
                rank,
                config.value,
                Descriptors {
                    id,
                    raw: raw.clone(),
                    bytes,
                    functions,
                    network,
                },
            ));
        }
        if rank.0 == Some(cdc::Protocol::Ncm) {
            break;
        }
    }
    let (_, value, descriptors) = best.ok_or("bad USB configuration")?;
    dev.control(Setup::set_configuration(value), &mut [])?;
    Ok(descriptors)
}

fn configure_hub(
    dev: &Peripheral,
    loc: &mut Location,
    functions: &[FunctionDriver],
    id: Identity,
) -> Result<(Option<Hub>, Option<Endpoint>)> {
    let mut hub = None;
    let mut status = None;
    if let Some(function) = functions
        .iter()
        .find(|function| function.interface.class == class::HUB)
    {
        if loc.depth >= 5 {
            return Err(Error::Invalid("USB hub depth exceeded"));
        }
        let ss = loc.rate >= speed::SUPER_KBPS;
        let data = dev.descriptor(
            request::CLASS,
            if ss { kind::SS_HUB } else { kind::HUB },
            0,
            if ss { 12 } else { 71 },
        )?;
        let info = Hub::parse(&data).ok_or("bad USB hub descriptor")?;
        loc.slot.ports = info.ports;
        if loc.rate == speed::HIGH_KBPS {
            loc.slot.think = info.think;
            if id.protocol == class::MULTI_TT
                && dev
                    .control(Setup::set_interface(function.interface.number, 1), &mut [])
                    .is_ok()
            {
                loc.slot.multi_tt = true;
            }
        }
        if ss {
            dev.control(Setup::set_hub_depth(loc.depth), &mut [])?;
        }
        hub = Some(info);
        status = function
            .endpoints
            .iter()
            .find(|ep| ep.kind == endpoint::INTERRUPT && ep.input())
            .copied();
    }
    Ok((hub, status))
}

impl Attached {
    fn bind_drivers(&mut self, functions: &[FunctionDriver]) {
        let entry = &self.entry;
        let dev = &self.dev;
        let crate::device::What::Usb(node) = &entry.what else {
            unreachable!()
        };
        let id = node.id;
        for function in functions {
            let on = node.interface(entry, function.interface);
            let interface = function.interface;
            match (interface.class, interface.subclass, interface.protocol) {
                (class::HUB, _, _) if self.hub.is_some() => on.bind("hub"),
                (class::HID, _, _) => {
                    let name = if node.product.is_empty() {
                        alloc::format!("USB {:04x}:{:04x}", id.vendor, id.product)
                    } else if node.manufacturer.is_empty() {
                        node.product.clone()
                    } else {
                        alloc::format!("{} {}", node.manufacturer, node.product)
                    };
                    if let Some(input) =
                        input::Hid::attach(dev, &on, function, id, name, node.serial.clone())
                    {
                        self.hid.push(input);
                        on.bind("usbhid");
                    }
                }
                (class::STORAGE, class::SCSI, class::BULK_ONLY) => {
                    match storage::attach(dev, &on, function, self.location.rate) {
                        Ok(queue) => {
                            self.storage.push(queue);
                            on.bind("usb-storage");
                        }
                        Err(why) => log!(Warning, "Epitaph USB storage: {why}"),
                    }
                }
                _ => {}
            }
            self.interfaces.push(on);
        }
    }
}
