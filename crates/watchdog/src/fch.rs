//! The watchdog of AMD's Fusion Controller Hub (FCH), which counts seconds.

use crate::{Function, Machine, Memory, Unusable};

const AMD: u16 = 0x1022;
const HYGON: u16 = 0x1d94;
/// The SMBus controllers of the FCH, whose revision tells the chipsets apart.
const HUDSON2: u16 = 0x780b;
const KERNCZ: u16 = 0x790b;

pub(crate) const MOST: u32 = 0xffff;

/// How to reach the registers of power management (PM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// Through a port for the number and one for the value.
    Ports,
    /// In memory only.
    Memory,
}

pub(crate) fn access(function: &Function) -> Option<Access> {
    if !matches!(function.vendor, AMD | HYGON) {
        return None;
    }
    match (function.id, function.revision) {
        (KERNCZ, 0x51..) => Some(Access::Memory),
        (KERNCZ, 0x49..) | (HUDSON2, 0x41..) => Some(Access::Ports),
        _ => None,
    }
}

const PM_INDEX: u16 = 0xcd6;
const PM_DATA: u16 = 0xcd7;
const ACPI_MMIO: u64 = 0xfed8_0000;
const PM: u64 = ACPI_MMIO + 0x300;

/// Among the registers of PM: has the timer work, and decodes its registers at
/// [`TIMER`].
const DECODE_EN: u8 = 0x00;
const WDT_TMR_EN: u8 = 1 << 7;
/// The step of the timer in the lowest two bits, one second if both are set,
/// and two bits that disable it.
const DECODE_EN3: u8 = 0x03;
const SECONDS: u8 = 0b11;
const WDT_DISABLE: u8 = 0b11 << 2;
/// Decodes [`ACPI_MMIO`].
const ISA_CONTROL: u8 = 0x04;
const MMIO_EN: u8 = 1 << 1;

const TIMER: u64 = 0xfeb0_0000;
/// The same registers.
const TIMER_IN_ACPI_MMIO: u64 = ACPI_MMIO + 0xb00;
const TIMER_LEN: usize = 8;

const CONTROL: usize = 0;
const RUN: u32 = 1 << 0;
/// It ran out. A 1 clears it.
const FIRED: u32 = 1 << 1;
/// It turns the machine off, and does not reset it.
const POWER_OFF: u32 = 1 << 2;
const DISABLED: u32 = 1 << 3;
/// Starts the count over.
const TRIGGER: u32 = 1 << 7;
const COUNT: usize = 4;

enum Pm<'a, M: Machine> {
    Ports(&'a M),
    Memory(M::Memory),
}

impl<M: Machine> Pm<'_, M> {
    fn read(&self, register: u8) -> u8 {
        match self {
            Self::Ports(machine) => {
                machine.write_port8(PM_INDEX, register);
                machine.read_port8(PM_DATA)
            }
            Self::Memory(memory) => memory.read8(register.into()),
        }
    }

    fn change(&self, register: u8, clear: u8, set: u8) {
        let value = self.read(register) & !clear | set;
        match self {
            Self::Ports(machine) => machine.write_port8(PM_DATA, value),
            Self::Memory(memory) => memory.write8(register.into(), value),
        }
    }
}

pub struct Fch<R: Memory> {
    registers: R,
}

impl<R: Memory> Fch<R> {
    pub(crate) fn new<M: Machine<Memory = R>>(
        access: Access,
        machine: &M,
    ) -> Result<Self, Unusable> {
        let pm = match access {
            Access::Ports => Pm::Ports(machine),
            Access::Memory => Pm::Memory(machine.map(PM, 8).ok_or(Unusable::NoRegisters)?),
        };
        pm.change(DECODE_EN, 0, WDT_TMR_EN);
        // Firmware may have put something else at the first place.
        let start = match pm.read(ISA_CONTROL) & MMIO_EN {
            0 => TIMER,
            _ => TIMER_IN_ACPI_MMIO,
        };
        let registers = machine.map(start, TIMER_LEN);
        pm.change(DECODE_EN3, WDT_DISABLE, SECONDS);
        let fch = Self {
            registers: registers.ok_or(Unusable::NoRegisters)?,
        };
        match fch.registers.read32(CONTROL) & DISABLED {
            0 => Ok(fch),
            _ => Err(Unusable::Disabled),
        }
    }
    /// The control register, for a write that changes only what is changed.
    fn control(&self) -> u32 {
        self.registers.read32(CONTROL) & !(FIRED | TRIGGER)
    }

    pub(crate) fn set(&self, seconds: u32) {
        self.registers.write32(COUNT, seconds);
        let control = self.control() & !POWER_OFF | RUN;
        // It takes the start of the count only once it runs.
        self.registers.write32(CONTROL, control);
        self.registers.write32(CONTROL, control | TRIGGER);
    }

    pub(crate) fn stop(&self) {
        self.registers.write32(CONTROL, self.control() & !RUN);
    }

    pub(crate) fn is_running(&self) -> bool {
        self.registers.read32(CONTROL) & RUN != 0
    }

    pub(crate) fn take_expired(&self) -> bool {
        let is_expired = self.registers.read32(CONTROL) & FIRED != 0;
        if is_expired {
            self.registers.write32(CONTROL, self.control() | FIRED);
        }
        is_expired
    }
}
