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
    kprintln,
    mm::{paging::map_mmio, PhysAddr},
    sync::IrqSpinLock,
};

const VENDOR_NONE: u16 = 0xffff;
const COMMAND: u16 = 0x04;
const STATUS: u16 = 0x06;
const CLASS: u16 = 0x08;
const HEADER_TYPE: u16 = 0x0e;
const BAR0: u16 = 0x10;
const SECONDARY_BUS: u16 = 0x19;
const CAPABILITIES: u16 = 0x34;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const STATUS_CAPABILITIES: u16 = 1 << 4;
const HEADER_MULTIFUNCTION: u8 = 0x80;
const HEADER_BRIDGE: u8 = 0x01;

pub const CAP_MSIX: u8 = 0x11;
pub const CAP_VENDOR: u8 = 0x09;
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
            kprintln!("Epitaph has no PCI: cannot read the ACPI MCFG: {err:?}");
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

/// One PCI function and its configuration space.
pub struct Function {
    pub address: Address,
    pub vendor: u16,
    pub device: u16,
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
        unsafe { ((self.config + usize::from(offset & 0xfff)) as *const u8).read_volatile() }
    }

    pub fn read16(&self, offset: u16) -> u16 {
        unsafe { ((self.config + usize::from(offset & 0xffe)) as *const u16).read_volatile() }
    }

    pub fn read32(&self, offset: u16) -> u32 {
        unsafe { ((self.config + usize::from(offset & 0xffc)) as *const u32).read_volatile() }
    }

    pub fn write16(&self, offset: u16, value: u16) {
        unsafe { ((self.config + usize::from(offset & 0xffe)) as *mut u16).write_volatile(value) }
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

    /// Keeps the device from reaching memory.
    pub fn disable_bus_master(&self) {
        self.write16(COMMAND, self.read16(COMMAND) & !COMMAND_BUS_MASTER);
    }

    /// The class, subclass and programming interface, from the high byte
    /// down.
    pub fn class(&self) -> u32 {
        self.read32(CLASS) >> 8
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
                    ((entry + word * 4) as *mut u32).write_volatile(value);
                }
                ((entry + 12) as *mut u32).write_volatile(control);
            }
        }
        self.write16(cap + 2, (control | MSIX_ENABLE) & !MSIX_FUNCTION_MASK);
        Ok(())
    }
}

/// Every function on every bus the MCFG covers, found by walking down from
/// each window's first bus through bridges.
pub fn functions() -> Vec<Function> {
    let mut found = Vec::new();
    for window in WINDOWS.get().into_iter().flatten() {
        let mut buses = alloc::vec![window.first_bus];
        let mut seen = [false; 256];
        while let Some(bus) = buses.pop() {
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
                    let Some(found_function) = probe(window, address) else {
                        if function == 0 {
                            break;
                        }
                        continue;
                    };
                    let header = found_function.read8(HEADER_TYPE);
                    if header & 0x7f == HEADER_BRIDGE {
                        let secondary = found_function.read8(SECONDARY_BUS);
                        if (window.first_bus..=window.last_bus).contains(&secondary)
                            && secondary > bus
                        {
                            buses.push(secondary);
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
