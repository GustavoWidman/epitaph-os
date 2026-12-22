//! One HID report pipe per interface. Only this driver knows about report IDs.
use super::{Device, FunctionDriver, Identity, Peripheral, Report, Setup};
use crate::{
    input::{Capabilities, Identity as InputId, Registration},
    time::Instant,
};
use ::usb::{class, descriptor::kind, endpoint, hid::Layout, request};
use alloc::{format, string::String, sync::Arc};

const HID_INTERFACE: u8 = request::CLASS | request::INTERFACE;
const BOOT_PROTOCOL: u16 = 0;
const OUTPUT_REPORT: u16 = 2 << 8;

/// A HID interface and its outstanding interrupt transfer.
pub(super) struct Hid {
    input: Registration,
    report: Option<Report>,
    layout: Layout,
    interface: u8,
    leds: u8,
}
impl Hid {
    /// Select the report format and register its input capabilities.
    pub(super) fn attach(
        dev: &Arc<Peripheral>,
        on: &Arc<Device>,
        function: &FunctionDriver,
        id: Identity,
        name: String,
        serial: String,
    ) -> Option<Self> {
        let interface = function.interface;
        let index = u16::from(interface.number);
        let endpoint = function.endpoints.iter().find(|endpoint| {
            endpoint.kind == endpoint::INTERRUPT && endpoint.address & endpoint::IN != 0
        })?;
        let layout = if interface.subclass == class::HID_BOOT
            && interface.protocol == class::HID_KEYBOARD
            && dev
                .control(
                    Setup::new(
                        HID_INTERFACE,
                        request::SET_PROTOCOL,
                        BOOT_PROTOCOL,
                        index,
                        0,
                    ),
                    &mut [],
                )
                .is_ok()
        {
            Layout::boot_keyboard()
        } else {
            let data = dev
                .descriptor(
                    request::INTERFACE,
                    kind::REPORT,
                    index,
                    function.report_len?,
                )
                .ok()?;
            Layout::parse(&data)?
        };
        let _ = dev.control(
            Setup::new(HID_INTERFACE, request::SET_IDLE, 0, index, 0),
            &mut [],
        );
        let mut capabilities = Capabilities::default();
        layout.capabilities(|kind, code| capabilities.enable(kind, code));
        capabilities.ranges.extend(layout.absolute_ranges());
        let identity = InputId {
            name,
            phys: format!("usb-{}-{}/input{}", on.name, dev.slot, interface.number),
            serial,
            id: [3, id.vendor, id.product, id.revision],
        };
        let input = capabilities.register(Some(on), identity, super::changed)?;
        // Last, as the device writes to its memory from here on.
        let Ok(report) = dev.interrupt(*endpoint) else {
            input.unregister();
            return None;
        };
        Some(Self {
            input,
            report: Some(report),
            layout,
            interface: interface.number,
            leds: 0,
        })
    }
    /// Consume a report, update the lamps and return the next repeat deadline.
    pub(super) fn service(&mut self, dev: &Peripheral) -> Instant {
        if let Some(report) = &mut self.report {
            if let Some(bytes) = report.read(dev) {
                if let Some(sample) = self.layout.decode(&bytes) {
                    self.input.sample(sample.id, sample.keys, sample.axes);
                }
                if report.ask_again(dev).is_err() {
                    self.report = None;
                }
            }
        }
        let (deadline, leds, _) = self.input.service();
        if leds != self.leds {
            if let Some((id, mut bytes)) = self.layout.leds(leds) {
                let _ = dev.control(
                    Setup::new(
                        HID_INTERFACE,
                        request::SET_REPORT,
                        OUTPUT_REPORT | u16::from(id),
                        self.interface.into(),
                        bytes.len() as u16,
                    ),
                    &mut bytes,
                );
            }
            self.leds = leds;
        }
        deadline
    }
    /// Withdraw the input node on disconnect.
    pub(super) fn remove(self) {
        self.input.unregister();
    }
}
