//! The serial port that ACPI's SPCR table names. A machine without the table
//! has none that the kernel knows, and what goes out is dropped.

use spcr::{Kind, Port, Width};
use spin::Once;

use super::{
    gic,
    pl011::{self, Pl011},
};
use crate::{
    acpi,
    arch::{
        contract::serial::{self, Input, Names},
        ns16550::{self, Ns16550},
    },
    mm::PhysAddr,
    mmio::Registers,
};

pub struct SerialPort(Once<Found>);

struct Found {
    chip: Chip,
    interrupt: Option<u32>,
}

enum Chip {
    Pl011(Pl011),
    Ns16550(Ns16550<Spaced>),
}

/// Does the same with either chip, as `$port`.
macro_rules! with {
    ($chip:expr, $port:ident => $do:expr) => {
        match $chip {
            Chip::Pl011($port) => $do,
            Chip::Ns16550($port) => $do,
        }
    };
}

/// The registers of a 16550 in memory.
pub(super) struct Spaced {
    pub(super) registers: Registers,
    pub(super) width: Width,
}

impl ns16550::Registers for Spaced {
    fn read(&self, register: u16) -> u8 {
        let offset = usize::from(register) * self.width as usize;
        match self.width {
            Width::Byte => self.registers.read(offset),
            Width::Half => self.registers.read::<u16>(offset) as u8,
            Width::Word => self.registers.read::<u32>(offset) as u8,
        }
    }

    fn write(&self, register: u16, value: u8) {
        let offset = usize::from(register) * self.width as usize;
        match self.width {
            Width::Byte => self.registers.write(offset, value),
            Width::Half => self.registers.write(offset, u16::from(value)),
            Width::Word => self.registers.write(offset, u32::from(value)),
        }
    }
}

static SERIAL: SerialPort = SerialPort(Once::new());

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    /// Has the interrupt come to this CPU, if the port has one.
    pub(super) fn enable_receive_interrupt(&self) {
        let Some(port) = self.0.get() else {
            return;
        };
        if let Some(interrupt) = port.interrupt {
            with!(&port.chip, chip => chip.enable_receive_interrupt());
            gic::enable_console_interrupt(interrupt);
        }
    }

    fn chip(&self) -> Option<&Chip> {
        self.0.get().map(|port| &port.chip)
    }
}

fn find(rsdp: u64) -> Option<Found> {
    // No board that the tests have is without a port.
    #[cfg(feature = "ktest")]
    if crate::cmdline::options().any(|option| option == "no-serial") {
        return None;
    }
    let Port {
        kind,
        address,
        interrupt,
    } = spcr::parse(acpi::serial_console(rsdp)?)?;
    let len = match kind {
        Kind::Pl011 | Kind::Sbsa => pl011::REGISTERS,
        Kind::Ns16550(width) => ns16550::REGISTERS * width as usize,
    };
    // SAFETY: the firmware says that a serial port has its registers there.
    let registers = unsafe { Registers::map(PhysAddr::new(address), len) }.ok()?;
    let chip = match kind {
        Kind::Pl011 => Chip::Pl011(Pl011::new(registers, true)),
        Kind::Sbsa => Chip::Pl011(Pl011::new(registers, false)),
        Kind::Ns16550(width) => {
            let port = Ns16550::new(Spaced { registers, width });
            if !port.is_there() {
                return None;
            }
            Chip::Ns16550(port)
        }
    };
    Some(Found { chip, interrupt })
}

impl serial::Serial for SerialPort {
    fn names(&self) -> Option<&'static Names> {
        Some(match self.chip()? {
            Chip::Pl011(_) => &Names {
                terminal: "ttyAMA0",
                number: (204, 64),
                port: "ARMH0011:00",
                driver: "uart-pl011",
                modalias: "acpi:ARMH0011:",
            },
            Chip::Ns16550(_) => &Names {
                terminal: "ttyS0",
                number: (4, 64),
                port: "PNP0501:00",
                driver: "serial8250",
                modalias: "acpi:PNP0501:",
            },
        })
    }

    /// The table names the port that the firmware has its own console on.
    fn is_console(&self) -> bool {
        self.chip().is_some()
    }

    fn init(&self, rsdp: u64) {
        if let Some(port) = find(rsdp) {
            self.0.call_once(|| port);
        }
    }

    fn room(&self) -> usize {
        self.chip()
            .map_or(usize::MAX, |chip| with!(chip, port => port.room()))
    }

    fn put(&self, byte: u8) {
        if let Some(chip) = self.chip() {
            with!(chip, port => port.put(byte));
        }
    }

    fn fifo(&self) -> usize {
        self.chip()
            .map_or(1, |chip| with!(chip, port => port.fifo()))
    }

    fn is_idle(&self) -> bool {
        self.chip()
            .is_none_or(|chip| with!(chip, port => port.is_idle()))
    }

    fn can_interrupt(&self) -> bool {
        self.0.get().is_some_and(|port| port.interrupt.is_some())
    }

    fn start_sending(&self) -> bool {
        self.chip()
            .is_none_or(|chip| with!(chip, port => port.start_sending()))
    }

    fn stop_sending(&self) {
        if let Some(chip) = self.chip() {
            with!(chip, port => port.stop_sending());
        }
    }

    fn served(&self, more: bool) {
        if let Some(chip) = self.chip() {
            with!(chip, port => port.served(more));
        }
    }

    fn read(&self) -> Option<Input> {
        with!(self.chip()?, port => port.receive())
    }
}
