//! PCI: configuration space through the ACPI MCFG windows, bus
//! enumeration, memory BARs as the firmware assigned them, capabilities and
//! interrupts, by message, MSI-X or else MSI, or by a pin.
//!
//! The firmware has already assigned every BAR, so the kernel only reads
//! them. Each bus's configuration space is mapped, 1 MiB at a time, the
//! first time it is scanned.

use alloc::{collections::BTreeMap, vec::Vec};

use abi::Errno;
use handover::{
    parts::{PciFunction, PciRegion},
    sort_by_key,
};
use spin::Once;

use crate::{
    acpi::{self, EcamWindow},
    arch::{CurrentArch, Platform},
    device::{self, What},
    irq::{self, Handler, LineHandler, Msi},
    kexec::memory::{list_of, push},
    log,
    mm::{paging::map_mmio, PhysAddr},
    mmio::{self, Registers},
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
const INTERRUPT_PIN: u16 = 0x3d;
const COMMAND_IO: u16 = 1 << 0;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const STATUS_CAPABILITIES: u16 = 1 << 4;
const HEADER_MULTIFUNCTION: u8 = 0x80;
const HEADER_BRIDGE: u8 = 0x01;

const CAP_MSI: u8 = 0x05;
pub const CAP_VENDOR: u8 = 0x09;
const CAP_EXPRESS: u8 = 0x10;
const LINK_CONTROL: u16 = 0x10;
const ASPM: u16 = 3;
const CAP_MSIX: u8 = 0x11;
/// The bytes of configuration space a function has, and one of PCI Express.
const CONFIG_SMALL: usize = 256;
const CONFIG_LARGE: usize = 4096;
/// The control register of MSI: on, how many messages the function may use,
/// and whether its address has 64 bits.
const MSI_ENABLE: u16 = 1 << 0;
const MSI_GRANTED: u16 = 0b111 << 4;
const MSI_64_BIT: u16 = 1 << 7;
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

impl Address {
    /// All of it in one number, in the same order.
    fn number(self) -> u32 {
        let Self {
            segment,
            bus,
            device,
            function,
        } = self;
        let on_bus = u32::from(device) << 3 | u32::from(function);
        u32::from(segment) << 16 | u32::from(bus) << 8 | on_bus
    }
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
    /// The class, subclass and programming interface, from the high byte
    /// down.
    pub class: u32,
    /// The vendor and device number of the card the function is on.
    pub subsystem: (u16, u16),
    /// The bytes of its configuration space.
    pub config_len: usize,
    /// The function that bridges to its bus, unless that is a root's.
    pub bridge: Option<Address>,
    pub regions: [Region; BARS],
    /// Its device number and those of the bridges above it, added up without
    /// the carry.
    places: u8,
    /// Whether it might reach memory when it was found, before anything here
    /// changed that.
    pub was_bus_master: bool,
    config: usize,
}

impl Function {
    /// A function that a test plays, with `config` for its configuration
    /// space. It can raise one interrupt.
    #[cfg(feature = "ktest")]
    pub fn simulated(config: &'static crate::dma::Shared) -> Function {
        const MSI: u8 = 0x40;
        config.store(STATUS.into(), STATUS_CAPABILITIES);
        config.store(CAPABILITIES.into(), MSI);
        config.store(MSI.into(), CAP_MSI);
        config.store(usize::from(MSI) + 2, MSI_64_BIT);
        config.store(COMMAND.into(), COMMAND_MEMORY | COMMAND_BUS_MASTER);
        Function {
            address: Address {
                segment: 0,
                bus: 0,
                device: 31,
                function: 7,
            },
            vendor: VENDOR_NONE,
            device: 0,
            class: 0,
            subsystem: (0, 0),
            config_len: CONFIG_SMALL,
            bridge: None,
            regions: [Region::default(); BARS],
            places: 31,
            was_bus_master: true,
            config: PhysAddr::new(config.address(0)).to_virt().as_u64() as usize,
        }
    }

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

    pub fn write32(&self, offset: u16, value: u32) {
        unsafe { mmio::write::<u32>(self.config + usize::from(offset & 0xffc), value) }
    }

    /// Turns on memory decoding and bus mastering, so the device answers
    /// at its BARs and may reach memory, with its interrupt pin off.
    pub fn enable(&self) {
        let command = self.read16(COMMAND);
        self.write16(
            COMMAND,
            command | COMMAND_MEMORY | COMMAND_BUS_MASTER | COMMAND_INTX_DISABLE,
        );
    }

    /// Clear L0s and L1 on this end of a PCI Express link.
    pub fn disable_aspm(&self) {
        if let Some((_, cap)) = self
            .capabilities()
            .into_iter()
            .find(|&(id, _)| id == CAP_EXPRESS)
        {
            let link = cap + LINK_CONTROL;
            self.write16(link, self.read16(link) & !ASPM);
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.read16(COMMAND) & COMMAND_MEMORY != 0
    }

    /// Keeps the device from reaching memory.
    pub fn disable_bus_master(&self) {
        self.write16(COMMAND, self.read16(COMMAND) & !COMMAND_BUS_MASTER);
    }

    /// Whether the device may reach memory.
    pub fn is_bus_master(&self) -> bool {
        self.read16(COMMAND) & COMMAND_BUS_MASTER != 0
    }

    /// Whether it is there to pass on what others send, as a bridge is.
    pub fn is_passing_on(&self) -> bool {
        const BRIDGE: u32 = 0x06;
        self.class >> 16 == BRIDGE
    }

    pub fn revision(&self) -> u8 {
        self.read8(CLASS)
    }

    /// The line of its legacy interrupt, as the firmware set it.
    pub fn interrupt_line(&self) -> u8 {
        self.read8(INTERRUPT_LINE)
    }

    /// Which of the four interrupt pins of the root's bus its own leads to, if
    /// it has one. Each bus on the way turns them by the place of a device.
    fn root_pin(&self) -> Option<u8> {
        let pin = self.read8(INTERRUPT_PIN).checked_sub(1)?;
        (pin < 4).then(|| pin.wrapping_add(self.places) % 4)
    }

    /// Has `handler` run on the first CPU while the function has its interrupt
    /// pin up. It runs for other functions as well, as these share where their
    /// pins lead.
    pub fn interrupt_by_pin(
        &self,
        device: &'static str,
        handler: LineHandler,
    ) -> Result<(), &'static str> {
        let pin = self.root_pin().ok_or("no interrupt pin")?;
        CurrentArch::serve_pin(pin, self.interrupt_line(), device, handler)?;
        self.write16(COMMAND, self.read16(COMMAND) & !COMMAND_INTX_DISABLE);
        Ok(())
    }

    /// Turns its interrupt pin off. One that stays up without a handler would
    /// cost the others their line.
    fn quiet_pin(&self) {
        self.write16(COMMAND, self.read16(COMMAND) | COMMAND_INTX_DISABLE);
    }

    /// Keeps what its registers say it is. That never changes, and each read
    /// goes to the device or leaves the virtual machine.
    fn identify(&mut self) {
        self.vendor = self.read16(0);
        self.device = self.read16(2);
        self.class = self.read32(CLASS) >> 8;
        if !self.is_bridge() {
            self.subsystem = (self.read16(SUBSYSTEM), self.read16(SUBSYSTEM + 2));
        }
        if self.capabilities().iter().any(|&(id, _)| id == CAP_EXPRESS) {
            self.config_len = CONFIG_LARGE;
        }
    }

    /// Whether it leads to another PCI bus.
    pub fn is_bridge(&self) -> bool {
        self.read8(HEADER_TYPE) & !HEADER_MULTIFUNCTION == HEADER_BRIDGE
    }

    /// Finds out where its BARs are and how much each covers. The last kernel
    /// may have `left` that. If not, this takes the function off its addresses for
    /// the moment: no driver may have it yet.
    fn find_regions(&mut self, left: &[PciFunction]) {
        let count = match self.read8(HEADER_TYPE) & !HEADER_MULTIFUNCTION {
            0 => BARS,
            HEADER_BRIDGE => BARS_OF_BRIDGE,
            _ => return,
        };
        if let Some(regions) = self.regions_as_left(left, count) {
            self.regions = regions;
            return;
        }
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
            let len = bits.isolate_lowest_one();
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

    /// The regions of the first `count` BARs if they are where the last kernel
    /// had them, and are of the same function.
    fn regions_as_left(&self, left: &[PciFunction], count: usize) -> Option<[Region; BARS]> {
        let at = left.binary_search_by_key(&self.address.number(), |own| own.address);
        let own = &left[at.ok()?];
        if own.model != self.model() {
            return None;
        }
        let mut regions = [Region::default(); BARS];
        let mut index = 0;
        while index < count {
            let at = index as u32;
            let value = self.read32(BAR0 + index as u16 * 4);
            let kind = value & if value & 1 != 0 { 0b11 } else { 0b1111 };
            let mut start = u64::from(value & !kind);
            if kind & 0b111 == 0b100 && index + 1 < count {
                index += 1;
                start |= u64::from(self.read32(BAR0 + index as u16 * 4)) << 32;
            }
            if start != 0 {
                let len = own.len_of(at, start, kind)?;
                regions[at as usize] = Region { start, len, kind };
            }
            index += 1;
        }
        Some(regions)
    }

    /// How long the regions are that the last kernel `left`, for tests.
    #[cfg(feature = "ktest")]
    pub fn lens_as_left(&self, left: &[PciFunction]) -> Option<[u64; BARS]> {
        let regions = self.regions_as_left(left, BARS)?;
        Some(regions.map(|region| region.len))
    }

    /// What the next kernel needs to have its regions at once.
    fn left(&self) -> Result<PciFunction, Errno> {
        let mut regions = list_of(BARS)?;
        let own = self.regions.iter().zip(0..);
        let own = own.filter(|(region, _)| region.len != 0);
        regions.extend(own.map(|(region, register)| PciRegion {
            register,
            start: region.start,
            len: region.len,
            kind: region.kind,
        }));
        Ok(PciFunction {
            address: self.address.number(),
            model: self.model(),
            regions,
        })
    }

    fn model(&self) -> u32 {
        u32::from(self.device) << 16 | u32::from(self.vendor)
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

    /// The `len` bytes of registers at `offset` of memory BAR `index`.
    pub fn registers(&self, index: u8, offset: u64, len: usize) -> Result<Registers, &'static str> {
        let base = self.bar(index).ok_or("an unassigned BAR")?;
        let region = self.regions[usize::from(index)];
        match offset.checked_add(len as u64) {
            Some(end) if end <= region.len => {}
            _ => return Err("registers past the end of a BAR"),
        }
        // SAFETY: the firmware gave the addresses to the function.
        unsafe { Registers::map(PhysAddr::new(base + offset), len) }
    }

    /// How many interrupts the function can tell apart, 0 if it raises none by
    /// message.
    pub fn vectors(&self) -> usize {
        let has_msi = |&(id, _): &(u8, u16)| id == CAP_MSI;
        match self.msix_entries() {
            0 => self.capabilities().iter().any(has_msi).into(),
            entries => entries,
        }
    }

    /// Has the function interrupt the CPU of each of `targets`, whose handler
    /// runs there. The function knows them by their place in the list. Of
    /// those that [`Function::vectors`] counts, each can have one.
    pub fn interrupt(&self, targets: Vec<(usize, Handler)>) -> Result<(), &'static str> {
        if targets.len() > self.vectors() {
            return Err("more handlers than the function has interrupts");
        }
        let messages = irq::allocate_msi(self.requester_id(), targets)?;
        match self.msix_entries() {
            0 => self.enable_msi(messages.first().ok_or("no interrupt")?),
            _ => self.enable_msix(&messages),
        }
    }

    /// Has the function raise all its interrupts by `message`.
    fn enable_msi(&self, message: &Msi) -> Result<(), &'static str> {
        let (_, cap) = self
            .capabilities()
            .into_iter()
            .find(|&(id, _)| id == CAP_MSI)
            .ok_or("no MSI capability")?;
        let data = u16::try_from(message.data).map_err(|_| "a message too long for MSI")?;
        let control = self.read16(cap + 2) & !(MSI_ENABLE | MSI_GRANTED);
        self.write16(cap + 2, control);
        self.write32(cap + 4, message.address as u32);
        let high = (message.address >> 32) as u32;
        if control & MSI_64_BIT != 0 {
            self.write32(cap + 8, high);
            self.write16(cap + 12, data);
        } else if high == 0 {
            self.write16(cap + 8, data);
        } else {
            return Err("a message out of reach for MSI");
        }
        self.write16(cap + 2, control | MSI_ENABLE);
        Ok(())
    }

    /// Points the first `messages.len()` MSI-X table entries at `messages`,
    /// masks the rest, and turns MSI-X on.
    fn enable_msix(&self, messages: &[Msi]) -> Result<(), &'static str> {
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
        let registers = self.registers(
            (table & 0b111) as u8,
            u64::from(table & !0b111),
            entries * MSIX_ENTRY,
        )?;
        self.write16(cap + 2, control | MSIX_ENABLE | MSIX_FUNCTION_MASK);
        for index in 0..entries {
            let entry = index * MSIX_ENTRY;
            let (words, control) = match messages.get(index) {
                Some(msi) => (
                    [msi.address as u32, (msi.address >> 32) as u32, msi.data],
                    0,
                ),
                None => ([0; 3], MSIX_VECTOR_MASKED),
            };
            for (word, value) in words.into_iter().enumerate() {
                registers.write::<u32>(entry + word * 4, value);
            }
            registers.write::<u32>(entry + 12, control);
        }
        self.write16(cap + 2, (control | MSIX_ENABLE) & !MSIX_FUNCTION_MASK);
        Ok(())
    }
}

/// Every function on every bus the MCFG covers, found by walking down from
/// each window's first bus through bridges: a bridge comes before those
/// behind it. Before any driver has one. `left` is what the last kernel found, in
/// the order of the addresses.
pub fn functions(left: &[PciFunction]) -> Vec<Function> {
    let mut found = Vec::new();
    for window in WINDOWS.get().into_iter().flatten() {
        let mut buses = alloc::vec![(window.first_bus, None, 0u8)];
        let mut seen = [false; 256];
        while let Some((bus, bridge, places)) = buses.pop() {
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
                    found_function.places = places.wrapping_add(device);
                    found_function.quiet_pin();
                    found_function.find_regions(left);
                    let header = found_function.read8(HEADER_TYPE);
                    if found_function.is_bridge() {
                        let secondary = found_function.read8(SECONDARY_BUS);
                        if (window.first_bus..=window.last_bus).contains(&secondary)
                            && secondary > bus
                        {
                            // Firmware may leave out the bus mastering, and a
                            // kernel before this one took it away. Without it
                            // nothing behind the bridge reaches memory.
                            found_function.enable();
                            buses.push((secondary, Some(address), found_function.places));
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

/// The function at that place on the first bus, which stays as it is.
#[cfg(target_arch = "x86_64")]
pub fn on_first_bus(device: u8, function: u8) -> Option<Function> {
    let window = WINDOWS.get()?.first()?;
    let address = Address {
        segment: window.segment,
        bus: window.first_bus,
        device,
        function,
    };
    probe(window, address)
}

/// What the next kernel gets of the functions that are there, in the order of
/// their addresses.
pub(crate) fn recorded() -> Result<Vec<PciFunction>, Errno> {
    let mut all = Vec::new();
    for device in device::all().iter() {
        if let What::Pci(function) = &device.what {
            push(&mut all, function.left()?)?;
        }
    }
    sort_by_key(&mut all, |own| own.address);
    Ok(all)
}

/// The configuration space of a function that is not there, for tests: it
/// reads as ones and keeps nothing.
#[cfg(feature = "ktest")]
pub fn nowhere() -> Option<Registers> {
    let window = WINDOWS.get()?.first()?;
    let address = (0..32).map(|device| Address {
        segment: window.segment,
        bus: window.first_bus,
        device,
        function: 0,
    });
    let absent = address
        .into_iter()
        .find(|&at| probe(window, at).is_none())?;
    let start = window.base + (u64::from(absent.device) << 15);
    // SAFETY: configuration space is no memory of the kernel's.
    unsafe { Registers::map(PhysAddr::new(start), CONFIG_LARGE) }.ok()
}

fn probe(window: &EcamWindow, address: Address) -> Option<Function> {
    let bus_config = bus_config(window, address.bus)?;
    let config =
        bus_config + (usize::from(address.device) << 15) + (usize::from(address.function) << 12);
    let mut function = Function {
        address,
        vendor: 0,
        device: 0,
        class: 0,
        subsystem: (0, 0),
        config_len: CONFIG_SMALL,
        bridge: None,
        regions: Default::default(),
        places: address.device,
        was_bus_master: false,
        config,
    };
    if function.read16(0) == VENDOR_NONE {
        return None;
    }
    function.identify();
    function.was_bus_master = function.is_bus_master();
    Some(function)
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
