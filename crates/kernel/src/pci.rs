//! PCI: configuration space through the ACPI MCFG windows, bus
//! enumeration, memory BARs as the firmware assigned them, capabilities and
//! MSI-X.
//!
//! The firmware has already assigned every BAR, so the kernel only reads
//! them. Each bus's configuration space is mapped, 1 MiB at a time, the
//! first time it is scanned.

use alloc::{collections::BTreeMap, vec::Vec};

use spin::Once;

use crate::{
    acpi::{self, EcamWindow},
    irq::Msi,
    log,
    mm::{paging::map_mmio, PhysAddr},
    mmio,
    sync::IrqSpinLock,
};

const VENDOR_NONE: u16 = 0xffff;
const COMMAND: u16 = 0x04;
const STATUS: u16 = 0x06;
const CLASS: u16 = 0x08;
const HEADER_TYPE: u16 = 0x0e;
const BAR0: u16 = 0x10;
/// The BARs of a function, and of one that is a bridge.
const BARS: usize = 6;
const BARS_OF_BRIDGE: usize = 2;
const SECONDARY_BUS: u16 = 0x19;
const CAPABILITIES: u16 = 0x34;
const SUBSYSTEM: u16 = 0x2c;
const INTERRUPT_LINE: u16 = 0x3c;
const COMMAND_IO: u16 = 1 << 0;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const STATUS_CAPABILITIES: u16 = 1 << 4;
const HEADER_MULTIFUNCTION: u8 = 0x80;
const HEADER_BRIDGE: u8 = 0x01;

pub const CAP_VENDOR: u8 = 0x09;
const CAP_EXPRESS: u8 = 0x10;
pub const CAP_MSIX: u8 = 0x11;
/// The bytes of configuration space a function has, and one of PCI Express.
const CONFIG_SMALL: usize = 256;
const CONFIG_LARGE: usize = 4096;
/// The entries of the MSI-X table but one, in its control register.
const MSIX_SIZE: u16 = 0x7ff;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_ENTRY: usize = 16;
const MSIX_VECTOR_MASKED: u32 = 1;

static WINDOWS: Once<Vec<EcamWindow>> = Once::new();
/// The mapping of each bus's configuration space, by segment and bus.
static BUSES: IrqSpinLock<BTreeMap<(u16, u8), usize>> = IrqSpinLock::new(BTreeMap::new());

/// Reads the configuration windows out of the MCFG.
pub fn init(rsdp: u64) {
    let windows = match acpi::ecam_windows(rsdp) {
        Ok(windows) => windows,
        Err(err) => {
            log!(
                Warning,
                "Epitaph has no PCI: cannot read the ACPI MCFG: {err:?}"
            );
            Vec::new()
        }
    };
    WINDOWS.call_once(|| windows);
}

/// Where a function sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl core::fmt::Display for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{}",
            self.segment, self.bus, self.device, self.function
        )
    }
}

/// The addresses one BAR of a function answers at, or none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub len: u64,
    /// The low bits of the register, which say what kind of addresses.
    pub kind: u32,
}

/// One PCI function and its configuration space.
#[derive(Clone)]
pub struct Function {
    pub address: Address,
    pub vendor: u16,
    pub device: u16,
    /// The function that bridges to its bus, unless that is a root's.
    pub bridge: Option<Address>,
    pub regions: [Region; BARS],
    config: usize,
}

impl Function {
    /// The ID the function's DMA and MSI writes carry: bus, device and
    /// function.
    pub fn requester_id(&self) -> u32 {
        let a = self.address;
        u32::from(a.bus) << 8 | u32::from(a.device) << 3 | u32::from(a.function)
    }

    pub fn read8(&self, offset: u16) -> u8 {
        // SAFETY: `config` maps the function's 4 KiB of configuration
        // space, and every offset the kernel passes is below 4096.
        unsafe { mmio::read::<u8>(self.config + usize::from(offset & 0xfff)) }
    }

    pub fn read16(&self, offset: u16) -> u16 {
        unsafe { mmio::read::<u16>(self.config + usize::from(offset & 0xffe)) }
    }

    pub fn read32(&self, offset: u16) -> u32 {
        unsafe { mmio::read::<u32>(self.config + usize::from(offset & 0xffc)) }
    }

    pub fn write16(&self, offset: u16, value: u16) {
        unsafe { mmio::write::<u16>(self.config + usize::from(offset & 0xffe), value) }
    }

    fn write32(&self, offset: u16, value: u32) {
        unsafe { mmio::write::<u32>(self.config + usize::from(offset & 0xffc), value) }
    }

    /// Turns on memory decoding and bus mastering, so the device answers
    /// at its BARs and may reach memory, with legacy interrupts off.
    pub fn enable(&self) {
        let command = self.read16(COMMAND);
        self.write16(
            COMMAND,
            command | COMMAND_MEMORY | COMMAND_BUS_MASTER | COMMAND_INTX_DISABLE,
        );
    }

    pub fn is_enabled(&self) -> bool {
        self.read16(COMMAND) & COMMAND_MEMORY != 0
    }

    /// Keeps the device from reaching memory.
    pub fn disable_bus_master(&self) {
        self.write16(COMMAND, self.read16(COMMAND) & !COMMAND_BUS_MASTER);
    }

    /// The class, subclass and programming interface, from the high byte
    /// down.
    pub fn class(&self) -> u32 {
        self.read32(CLASS) >> 8
    }

    pub fn revision(&self) -> u8 {
        self.read8(CLASS)
    }

    /// The line of its legacy interrupt, as the firmware set it.
    pub fn interrupt_line(&self) -> u8 {
        self.read8(INTERRUPT_LINE)
    }

    /// The vendor and device number of the card the function is on.
    pub fn subsystem(&self) -> (u16, u16) {
        match self.is_bridge() {
            true => (0, 0),
            false => (self.read16(SUBSYSTEM), self.read16(SUBSYSTEM + 2)),
        }
    }

    fn is_bridge(&self) -> bool {
        self.read8(HEADER_TYPE) & !HEADER_MULTIFUNCTION == HEADER_BRIDGE
    }

    /// The bytes of its configuration space.
    pub fn config_len(&self) -> usize {
        let express = |&(id, _): &(u8, u16)| id == CAP_EXPRESS;
        match self.capabilities().iter().any(express) {
            true => CONFIG_LARGE,
            false => CONFIG_SMALL,
        }
    }

    /// Finds out where its BARs are and how much each covers, which takes it
    /// off its addresses for the moment: no driver may have it yet.
    fn find_regions(&mut self) {
        let count = match self.read8(HEADER_TYPE) & !HEADER_MULTIFUNCTION {
            0 => BARS,
            HEADER_BRIDGE => BARS_OF_BRIDGE,
            _ => return,
        };
        let command = self.read16(COMMAND);
        self.write16(COMMAND, command & !(COMMAND_IO | COMMAND_MEMORY));
        // What is in a register, and which of its bits can be set.
        let ask = |index: usize| {
            let register = BAR0 + index as u16 * 4;
            let value = self.read32(register);
            self.write32(register, u32::MAX);
            let settable = self.read32(register);
            self.write32(register, value);
            (u64::from(value), u64::from(settable))
        };
        let mut regions = [Region::default(); BARS];
        let mut index = 0;
        while index < count {
            let (mut value, mut settable) = ask(index);
            let at = index;
            index += 1;
            let is_io = value & 1 != 0;
            let fixed = if is_io { 0b11 } else { 0b1111 };
            if !is_io && (value >> 1) & 0b11 == 0b10 && index < count {
                let (high, settable_high) = ask(index);
                value |= high << 32;
                settable |= settable_high << 32;
                index += 1;
            }
            let bits = settable & !fixed;
            // The lowest bit that can be set is the length.
            let len = bits & bits.wrapping_neg();
            if len != 0 && value & !fixed != 0 {
                regions[at] = Region {
                    start: value & !fixed,
                    len,
                    kind: (value & fixed) as u32,
                };
            }
        }
        self.write16(COMMAND, command);
        self.regions = regions;
    }

    /// The entries of the MSI-X table; 0 without one.
    pub fn msix_entries(&self) -> usize {
        self.capabilities()
            .into_iter()
            .find(|&(id, _)| id == CAP_MSIX)
            .map_or(0, |(_, cap)| {
                usize::from(self.read16(cap + 2) & MSIX_SIZE) + 1
            })
    }

    /// The capabilities in the function's list: ID and offset. A list that
    /// loops is cut off.
    pub fn capabilities(&self) -> Vec<(u8, u16)> {
        let mut found = Vec::new();
        if self.read16(STATUS) & STATUS_CAPABILITIES == 0 {
            return found;
        }
        let mut offset = u16::from(self.read8(CAPABILITIES) & 0xfc);
        // Each capability takes at least four of the 192 bytes after the
        // header.
        while offset >= 0x40 && found.len() < 48 {
            found.push((self.read8(offset), offset));
            offset = u16::from(self.read8(offset + 1) & 0xfc);
        }
        found
    }

    /// The physical address of memory BAR `index`, joined with the next
    /// register for a 64-bit BAR; `None` for an I/O BAR or one the firmware
    /// left unassigned.
    pub fn bar(&self, index: u8) -> Option<u64> {
        if index > 5 {
            return None;
        }
        let register = BAR0 + u16::from(index) * 4;
        let low = self.read32(register);
        if low & 1 != 0 {
            return None;
        }
        let address = match (low >> 1) & 0b11 {
            0b10 if index < 5 => u64::from(low & !0xf) | u64::from(self.read32(register + 4)) << 32,
            0b00 => u64::from(low & !0xf),
            _ => return None,
        };
        (address != 0).then_some(address)
    }

    /// Maps `len` bytes at `offset` into memory BAR `index`.
    pub fn map_bar(&self, index: u8, offset: u64, len: usize) -> Result<usize, &'static str> {
        let base = self.bar(index).ok_or("an unassigned BAR")?;
        let start = base.checked_add(offset).ok_or("a BAR offset overflows")?;
        map_mmio(PhysAddr::new(start), len)
            .map(|virt| virt.as_u64() as usize)
            .map_err(|_| "cannot map a BAR")
    }

    /// Points the first `messages.len()` MSI-X table entries at `messages`,
    /// masks the rest, and turns MSI-X on.
    pub fn enable_msix(&self, messages: &[Msi]) -> Result<(), &'static str> {
        let (_, cap) = self
            .capabilities()
            .into_iter()
            .find(|&(id, _)| id == CAP_MSIX)
            .ok_or("no MSI-X capability")?;
        let control = self.read16(cap + 2);
        let entries = usize::from(control & MSIX_SIZE) + 1;
        if messages.len() > entries {
            return Err("more vectors than MSI-X table entries");
        }
        let table = self.read32(cap + 4);
        let mapped = self.map_bar(
            (table & 0b111) as u8,
            u64::from(table & !0b111),
            entries * MSIX_ENTRY,
        )?;
        self.write16(cap + 2, control | MSIX_ENABLE | MSIX_FUNCTION_MASK);
        for index in 0..entries {
            let entry = mapped + index * MSIX_ENTRY;
            let (words, control) = match messages.get(index) {
                Some(msi) => (
                    [msi.address as u32, (msi.address >> 32) as u32, msi.data],
                    0,
                ),
                None => ([0; 3], MSIX_VECTOR_MASKED),
            };
            // SAFETY: the entry lies in the mapped table.
            unsafe {
                for (word, value) in words.into_iter().enumerate() {
                    mmio::write::<u32>(entry + word * 4, value);
                }
                mmio::write::<u32>(entry + 12, control);
            }
        }
        self.write16(cap + 2, (control | MSIX_ENABLE) & !MSIX_FUNCTION_MASK);
        Ok(())
    }
}

/// Every function on every bus the MCFG covers, found by walking down from
/// each window's first bus through bridges: a bridge comes before those
/// behind it. Before any driver has one.
pub fn functions() -> Vec<Function> {
    let mut found = Vec::new();
    for window in WINDOWS.get().into_iter().flatten() {
        let mut buses = alloc::vec![(window.first_bus, None)];
        let mut seen = [false; 256];
        while let Some((bus, bridge)) = buses.pop() {
            if core::mem::replace(&mut seen[usize::from(bus)], true) {
                continue;
            }
            for device in 0..32 {
                for function in 0..8 {
                    let address = Address {
                        segment: window.segment,
                        bus,
                        device,
                        function,
                    };
                    let Some(mut found_function) = probe(window, address) else {
                        if function == 0 {
                            break;
                        }
                        continue;
                    };
                    found_function.bridge = bridge;
                    found_function.find_regions();
                    let header = found_function.read8(HEADER_TYPE);
                    if found_function.is_bridge() {
                        let secondary = found_function.read8(SECONDARY_BUS);
                        if (window.first_bus..=window.last_bus).contains(&secondary)
                            && secondary > bus
                        {
                            buses.push((secondary, Some(address)));
                        }
                    }
                    found.push(found_function);
                    if function == 0 && header & HEADER_MULTIFUNCTION == 0 {
                        break;
                    }
                }
            }
        }
    }
    found
}

fn probe(window: &EcamWindow, address: Address) -> Option<Function> {
    let bus_config = bus_config(window, address.bus)?;
    let config =
        bus_config + (usize::from(address.device) << 15) + (usize::from(address.function) << 12);
    let function = Function {
        address,
        vendor: 0,
        device: 0,
        bridge: None,
        regions: Default::default(),
        config,
    };
    let vendor = function.read16(0);
    if vendor == VENDOR_NONE {
        return None;
    }
    Some(Function {
        vendor,
        device: function.read16(2),
        ..function
    })
}

/// The mapping of `bus`'s configuration space.
fn bus_config(window: &EcamWindow, bus: u8) -> Option<usize> {
    if !(window.first_bus..=window.last_bus).contains(&bus) {
        return None;
    }
    let mut buses = BUSES.lock();
    if let Some(&mapped) = buses.get(&(window.segment, bus)) {
        return Some(mapped);
    }
    let phys = window.base + (u64::from(bus - window.first_bus) << 20);
    let mapped = map_mmio(PhysAddr::new(phys), 1 << 20).ok()?.as_u64() as usize;
    buses.insert((window.segment, bus), mapped);
    Some(mapped)
}
