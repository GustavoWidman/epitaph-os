//! The ways to the registers of the chipset's timer that resets the machine.

use watchdog::{Machine, Memory};

use super::cpu;
use crate::{acpi, mm::PhysAddr, mmio::Registers, power};

pub(crate) struct Chipset;

impl Machine for Chipset {
    type Memory = Registers;

    fn map(&self, start: u64, len: usize) -> Option<Registers> {
        // SAFETY: the chipset has these registers at an address that it says
        // itself or that is the same in all of its kind.
        unsafe { Registers::map(PhysAddr::new(start), len) }.ok()
    }

    fn read_port8(&self, port: u16) -> u8 {
        cpu::inb(port)
    }

    fn write_port8(&self, port: u16, value: u8) {
        cpu::outb(port, value);
    }

    fn read_port16(&self, port: u16) -> u16 {
        cpu::inw(port)
    }

    fn write_port16(&self, port: u16, value: u16) {
        cpu::outw(port, value);
    }

    fn read_port32(&self, port: u16) -> u32 {
        cpu::inl(port)
    }

    fn event_port(&self) -> Option<u16> {
        acpi::event_port(power::rsdp())
    }
}

impl Memory for Registers {
    fn read8(&self, offset: usize) -> u8 {
        self.read(offset)
    }

    fn write8(&self, offset: usize, value: u8) {
        self.write(offset, value);
    }

    fn read32(&self, offset: usize) -> u32 {
        self.read(offset)
    }

    fn write32(&self, offset: usize, value: u32) {
        self.write(offset, value);
    }
}
