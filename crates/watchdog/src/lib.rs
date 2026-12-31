//! The timers in the chipsets of Intel and AMD that reset the machine once
//! they run out: Intel's TCO timer, from the ICH9 on, and the watchdog of
//! AMD's FCH.
//!
//! This is what their registers mean. How to reach them is up to a
//! [`Machine`], and when to set the time to whoever holds the [`Watchdog`].
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod fch;
mod tco;

use core::fmt;

pub use fch::Fch;
pub use tco::Tco;

/// A PCI function, as far as it says which timer is behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub vendor: u16,
    pub id: u16,
    pub revision: u8,
    /// Its base class and its subclass.
    pub class: u16,
    /// Its place on the first bus.
    pub device: u8,
    pub function: u8,
}

/// What leads to the registers.
pub trait Machine {
    type Memory: Memory;

    /// The registers in the `len` bytes of memory from `start` on.
    fn map(&self, start: u64, len: usize) -> Option<Self::Memory>;

    fn read_port8(&self, port: u16) -> u8;
    fn write_port8(&self, port: u16, value: u8);
    fn read_port16(&self, port: u16) -> u16;
    fn write_port16(&self, port: u16, value: u16);
    fn read_port32(&self, port: u16) -> u32;

    /// The first port of the events of ACPI's fixed hardware, by the FADT.
    fn event_port(&self) -> Option<u16>;
}

/// Registers in memory.
pub trait Memory {
    fn read8(&self, offset: usize) -> u8;
    fn write8(&self, offset: usize, value: u8);
    fn read32(&self, offset: usize) -> u32;
    fn write32(&self, offset: usize, value: u32);
}

/// Why a timer that is there is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// The firmware left its registers without an address.
    NoRegisters,
    /// The board or the firmware keeps it from a reset.
    NoReset,
    /// The firmware switched it off for good.
    Disabled,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRegisters => "the firmware gave its registers no address",
            Self::NoReset => "the board or the firmware keeps it from resetting the machine",
            Self::Disabled => "the firmware has it disabled",
        })
    }
}

/// A timer that resets the machine.
pub enum Watchdog<M: Machine> {
    Tco(Tco<M>),
    Fch(Fch<M::Memory>),
}

impl<M: Machine> Watchdog<M> {
    /// The timer behind `function`, whose configuration space `config` reads a
    /// word at a time, or `None` if there is none that is known. One that runs
    /// goes on.
    pub fn find(
        function: &Function,
        config: impl Fn(u16) -> u32,
        machine: M,
    ) -> Option<Result<Self, Unusable>> {
        if let Some(kind) = tco::kind(function) {
            return Some(Tco::new(kind, config, machine).map(Self::Tco));
        }
        let access = fch::access(function)?;
        Some(Fch::new(access, &machine).map(Self::Fch))
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Tco(_) => "Intel's TCO timer",
            Self::Fch(_) => "AMD's FCH watchdog",
        }
    }

    /// The most seconds it counts.
    pub fn most(&self) -> u32 {
        match self {
            Self::Tco(tco) => tco.most(),
            Self::Fch(_) => fch::MOST,
        }
    }

    /// Has it reset the machine in `seconds`, or in the most it counts, unless
    /// this is called again before. It is never early.
    pub fn set(&self, seconds: u32) -> Result<(), Unusable> {
        let seconds = seconds.clamp(1, self.most());
        match self {
            Self::Tco(tco) => tco.set(seconds),
            Self::Fch(fch) => {
                fch.set(seconds);
                Ok(())
            }
        }
    }

    pub fn stop(&self) {
        match self {
            Self::Tco(tco) => tco.stop(),
            Self::Fch(fch) => fch.stop(),
        }
    }

    pub fn is_running(&self) -> bool {
        match self {
            Self::Tco(tco) => tco.is_running(),
            Self::Fch(fch) => fch.is_running(),
        }
    }

    /// Whether it ran out since this was asked the last time, which outlasts
    /// the reset.
    pub fn take_expired(&self) -> bool {
        match self {
            Self::Tco(tco) => tco.take_expired(),
            Self::Fch(fch) => fch.take_expired(),
        }
    }
}
