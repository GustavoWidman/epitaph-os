//! The 16550, the serial port of PCs and of some other machines. Where its
//! registers are is up to the machine.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::contract::serial::Input;

/// Reads and writes the registers of a port by their numbers.
pub(super) trait Registers {
    fn read(&self, register: u16) -> u8;
    fn write(&self, register: u16, value: u8);
}

pub(super) struct Ns16550<R> {
    registers: R,
    /// How many bytes the transmitter takes at once: one without its FIFO.
    fifo: AtomicUsize,
}

const DATA: u16 = 0;
const INTERRUPT_ENABLE: u16 = 1;
/// Written. What identifies the interrupt is read at the same address.
const FIFO_CONTROL: u16 = 2;
const INTERRUPT_IDENTIFICATION: u16 = 2;
const MODEM_CONTROL: u16 = 4;
const LINE_STATUS: u16 = 5;
/// How many registers there are.
#[cfg(target_arch = "aarch64")]
pub(super) const REGISTERS: usize = 8;

const RECEIVED_DATA_INTERRUPT: u8 = 0x01;
/// The interrupt for a transmitter that has become empty, or is empty when
/// this is turned on.
const TRANSMITTER_EMPTY_INTERRUPT: u8 = 0x02;
/// Enable and clear both FIFOs, interrupt on every received byte.
const FIFO_ENABLE_CLEAR: u8 = 0x07;
/// Both are set only if the FIFOs are on and work.
const FIFO_WORKS: u8 = 0xc0;
const FIFO: usize = 16;
/// DTR, RTS, and OUT2, which gates the IRQ line on PC hardware.
const MODEM_DTR_RTS_OUT2: u8 = 0x0b;
const LINE_DATA_READY: u8 = 0x01;
const LINE_BREAK: u8 = 0x10;
/// The FIFO is empty.
const LINE_TRANSMIT_EMPTY: u8 = 0x20;
/// And the last byte is on the line.
const LINE_IDLE: u8 = 0x40;
/// What every register of a port that the machine does not have reads as. It
/// takes all that is written.
const ABSENT: u8 = 0xff;

impl<R: Registers> Ns16550<R> {
    pub(super) const fn new(registers: R) -> Self {
        Self {
            registers,
            fifo: AtomicUsize::new(1),
        }
    }

    fn status(&self) -> u8 {
        self.registers.read(LINE_STATUS)
    }

    pub(super) fn is_there(&self) -> bool {
        self.status() != ABSENT
    }

    pub(super) fn enable_receive_interrupt(&self) {
        // Clearing the FIFO would take the last bytes with it. This counts
        // reads, as time may not run yet.
        for _ in 0..100_000 {
            if self.is_idle() {
                break;
            }
            core::hint::spin_loop();
        }
        self.registers.write(FIFO_CONTROL, FIFO_ENABLE_CLEAR);
        if self.registers.read(INTERRUPT_IDENTIFICATION) & FIFO_WORKS == FIFO_WORKS {
            self.fifo.store(FIFO, Ordering::Relaxed);
        }
        self.registers.write(MODEM_CONTROL, MODEM_DTR_RTS_OUT2);
        self.stop_sending();
    }

    pub(super) fn room(&self) -> usize {
        match self.status() {
            ABSENT => usize::MAX,
            status if status & LINE_TRANSMIT_EMPTY != 0 => self.fifo(),
            _ => 0,
        }
    }

    pub(super) fn put(&self, byte: u8) {
        self.registers.write(DATA, byte);
    }

    pub(super) fn fifo(&self) -> usize {
        self.fifo.load(Ordering::Relaxed)
    }

    pub(super) fn is_idle(&self) -> bool {
        self.status() & LINE_IDLE != 0
    }

    pub(super) fn start_sending(&self) -> bool {
        self.registers.write(
            INTERRUPT_ENABLE,
            RECEIVED_DATA_INTERRUPT | TRANSMITTER_EMPTY_INTERRUPT,
        );
        true
    }

    pub(super) fn stop_sending(&self) {
        self.registers
            .write(INTERRUPT_ENABLE, RECEIVED_DATA_INTERRUPT);
    }

    /// The I/O APIC sees the edges of the line alone, which stays up as long
    /// as either interrupt has a reason. With both off for a moment it goes
    /// down, and any reason that is left raises it again.
    pub(super) fn served(&self, more: bool) {
        self.registers.write(INTERRUPT_ENABLE, 0);
        match more {
            true => _ = self.start_sending(),
            false => self.stop_sending(),
        }
    }

    pub(super) fn receive(&self) -> Option<Input> {
        let status = self.status();
        if status & LINE_DATA_READY == 0 || status == ABSENT {
            return None;
        }
        // A break comes with a byte of zeros.
        let byte = self.registers.read(DATA);
        Some(match status & LINE_BREAK {
            0 => Input::Byte(byte),
            _ => Input::Break,
        })
    }
}
